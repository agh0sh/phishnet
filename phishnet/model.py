"""PhishNet URL classifier: training, persistence, and explained scoring."""
from __future__ import annotations

import base64
import io
import json
import lzma
import pickle
from dataclasses import dataclass, field
from pathlib import Path

from .features import FEATURE_NAMES, extract_features, feature_vector

MODEL_DIR = Path(__file__).parent / "artifacts"
MODEL_PATH = MODEL_DIR / "model.pkl.xz"
LEGACY_MODEL_PATH = MODEL_DIR / "model.pkl"
# Base64 copy of the xz model: lets the artifact travel through text-only
# channels (and diffs stay reviewable as "binary changed"). Loader prefers
# the raw .xz when present.
MODEL_B64_PATH = MODEL_DIR / "model.pkl.xz.b64"
METRICS_PATH = MODEL_DIR / "metrics.json"

# Plain-English explanations for signals, keyed by feature name.
SIGNAL_DESCRIPTIONS = {
    "is_ip_host": "Host is a raw IP address instead of a domain name",
    "has_at_symbol": "URL contains '@', which can hide the real destination",
    "suspicious_tld": "Top-level domain is frequently abused for phishing",
    "is_shortener": "URL shortener hides the final destination",
    "brand_impersonation_count": "Brand name appears in the URL but is not the actual domain",
    "lure_keyword_count": "Credential/urgency lure words in the URL (login, verify, secure…)",
    "has_punycode": "Punycode (xn--) host — possible homograph impersonation",
    "mixed_script_host": "Host mixes alphabets — possible homograph impersonation",
    "subdomain_count": "Unusually many subdomains",
    "hyphen_count_host": "Many hyphens in the hostname",
    "url_length": "Very long URL",
    "host_entropy": "Hostname looks randomly generated (high entropy)",
    "domain_entropy": "Domain label looks randomly generated (high entropy)",
    "digit_ratio": "High proportion of digits",
    "has_https": "No HTTPS",
    "double_slash_in_path": "Double slash in path (possible open redirect)",
    "redirect_param": "Redirect parameter in the query string",
    "has_port": "Non-standard port in URL",
    "percent_count": "Heavy percent-encoding (obfuscation)",
    "path_length": "Very long path",
    "query_param_count": "Many query parameters",
}


@dataclass
class Verdict:
    url: str
    risk_score: int            # 0-100, higher = more likely phishing
    band: str                  # safe | suspicious | phishing
    probability: float         # model P(phishing)
    signals: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "risk_score": self.risk_score,
            "band": self.band,
            "probability": round(self.probability, 4),
            "signals": self.signals,
        }


# Well-known registrable domains. Lexical models can't know github.com is
# legitimate from string structure alone; production systems solve this with
# a top-domains allowlist (e.g. Tranco). This curated subset covers common
# cases; see README roadmap. Only applied when the URL has no '@' trickery.
TRUSTED_DOMAINS = {
    "google.com", "github.com", "wikipedia.org", "amazon.com", "apple.com",
    "microsoft.com", "paypal.com", "netflix.com", "facebook.com",
    "instagram.com", "linkedin.com", "youtube.com", "ufl.edu", "mit.edu",
    "stanford.edu", "harvard.edu", "nytimes.com", "bbc.com", "bbc.co.uk",
    "cloudflare.com", "mozilla.org", "python.org", "stackoverflow.com",
    "reddit.com", "twitter.com", "x.com", "chase.com", "bankofamerica.com",
    "wellsfargo.com", "irs.gov", "usa.gov", "nih.gov", "cdc.gov",
}


def model_exists() -> bool:
    return (MODEL_PATH.exists() or MODEL_B64_PATH.exists()
            or LEGACY_MODEL_PATH.exists())


def band_for(score: int) -> str:
    if score >= 70:
        return "phishing"
    if score >= 40:
        return "suspicious"
    return "safe"


class PhishNetModel:
    def __init__(self, estimator=None, feature_importances=None):
        self.estimator = estimator
        self.feature_importances = feature_importances or {}

    # ---- persistence -------------------------------------------------
    @classmethod
    def load(cls, path: Path = MODEL_PATH) -> "PhishNetModel":
        # Shipped model is xz-compressed (~2.4 MB vs ~25 MB raw) so it can
        # live in git and deploy serverlessly; fall back to a legacy
        # uncompressed model.pkl from older local training runs.
        if not Path(path).exists():
            if MODEL_B64_PATH.exists():
                raw = base64.b64decode(MODEL_B64_PATH.read_bytes())
                payload = pickle.loads(lzma.decompress(raw))
                return cls(payload["estimator"], payload["feature_importances"])
            if LEGACY_MODEL_PATH.exists():
                path = LEGACY_MODEL_PATH
        opener = lzma.open if str(path).endswith(".xz") else open
        with opener(path, "rb") as fh:
            payload = pickle.load(fh)
        return cls(payload["estimator"], payload["feature_importances"])

    def save(self, path: Path = MODEL_PATH) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        opener = lzma.open if str(path).endswith(".xz") else open
        with opener(path, "wb", preset=6) as fh:
            pickle.dump({"estimator": self.estimator,
                         "feature_importances": self.feature_importances}, fh)

    # ---- scoring ------------------------------------------------------
    def _rule_signals(self, url: str, feats: dict) -> list[dict]:
        """Human-readable signals that actually fired for this URL."""
        fired = []
        checks = [
            ("is_ip_host", feats["is_ip_host"] == 1),
            ("has_at_symbol", feats["has_at_symbol"] == 1),
            ("suspicious_tld", feats["suspicious_tld"] == 1),
            ("is_shortener", feats["is_shortener"] == 1),
            ("brand_impersonation_count", feats["brand_impersonation_count"] > 0),
            ("lure_keyword_count", feats["lure_keyword_count"] > 0),
            ("has_punycode", feats["has_punycode"] == 1),
            ("mixed_script_host", feats["mixed_script_host"] == 1),
            ("subdomain_count", feats["subdomain_count"] >= 3),
            ("hyphen_count_host", feats["hyphen_count_host"] >= 3),
            ("url_length", feats["url_length"] > 75),
            ("host_entropy", feats["host_entropy"] > 4.0),
            ("digit_ratio", feats["digit_ratio"] > 0.25),
            ("has_https", feats["has_https"] == 0),
            ("double_slash_in_path", feats["double_slash_in_path"] == 1),
            ("redirect_param", feats["redirect_param"] == 1),
            ("has_port", feats["has_port"] == 1),
            ("percent_count", feats["percent_count"] >= 3),
        ]
        for name, hit in checks:
            if hit:
                fired.append({
                    "feature": name,
                    "description": SIGNAL_DESCRIPTIONS[name],
                    "importance": round(float(self.feature_importances.get(name, 0.0)), 4),
                })
        fired.sort(key=lambda s: s["importance"], reverse=True)
        return fired

    def score_url(self, url: str) -> Verdict:
        feats = extract_features(url)
        vec = [feats[name] for name in FEATURE_NAMES]
        prob = float(self.estimator.predict_proba([vec])[0][1])
        signals = self._rule_signals(url, feats)
        # Trusted-domain allowlist (see TRUSTED_DOMAINS note above).
        from urllib.parse import urlparse
        host = (urlparse(url if "://" in url else "http://" + url).hostname or "")
        parts = host.split(".")
        registrable = ".".join(parts[-2:]) if len(parts) >= 2 else host
        if registrable in TRUSTED_DOMAINS and feats["has_at_symbol"] == 0:
            prob = min(prob, 0.05)
            signals = [{"feature": "trusted_domain",
                        "description": f"{registrable} is a well-known trusted domain",
                        "importance": 1.0}] + [
                s for s in signals if s["feature"] not in
                ("lure_keyword_count", "brand_impersonation_count")]
        score = int(round(prob * 100))
        return Verdict(url=url, risk_score=score, band=band_for(score),
                       probability=prob, signals=signals)


def load_metrics() -> dict:
    if METRICS_PATH.exists():
        return json.loads(METRICS_PATH.read_text())
    return {}
