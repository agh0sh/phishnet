"""Email phishing analysis: headers, sender checks, language, links."""
from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email import policy
from email.utils import parseaddr

from .features import BRAND_KEYWORDS

URGENCY_PHRASES = [
    "urgent", "immediately", "act now", "within 24 hours", "expires",
    "suspended", "will be closed", "verify your account", "confirm your",
    "unusual activity", "unauthorized", "security alert", "action required",
    "final notice", "limited time", "click here", "update your payment",
    "your account has been", "locked", "restricted", "validate",
    "dear customer", "dear user", "valued customer", "kindly",
    "wire transfer", "gift card", "bitcoin", "password expires",
]

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


@dataclass
class EmailReport:
    risk_score: int
    band: str
    signals: list[dict] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"risk_score": self.risk_score, "band": self.band,
                "signals": self.signals, "links": self.links,
                "headers": self.headers}


def _domain(addr: str) -> str:
    _, parsed = parseaddr(addr or "")
    return parsed.rsplit("@", 1)[-1].lower() if "@" in parsed else ""


def _display_name(addr: str) -> str:
    name, _ = parseaddr(addr or "")
    return name or ""


def parse_email(raw: str) -> email.message.EmailMessage:
    return email.message_from_string(raw, policy=policy.default)


def _body_text(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
        return "\n".join(parts)
    try:
        return msg.get_content()
    except Exception:
        payload = msg.get_payload(decode=True)
        return payload.decode("utf-8", "ignore") if payload else str(msg.get_payload())


def analyze_email(raw: str, url_scorer=None) -> EmailReport:
    """Analyze a raw RFC822 email. `url_scorer(url)->Verdict` optional."""
    msg = parse_email(raw)
    signals: list[dict] = []
    score = 0

    def add(points: int, description: str):
        nonlocal score
        score += points
        signals.append({"points": points, "description": description})

    from_addr = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    subject = str(msg.get("Subject", ""))
    auth = str(msg.get("Authentication-Results", "")).lower()
    received_spf = str(msg.get("Received-SPF", "")).lower()
    dkim_sig = msg.get("DKIM-Signature")

    from_domain = _domain(from_addr)
    display = _display_name(from_addr)

    # --- authentication headers ---
    if auth:
        if "spf=fail" in auth or "spf=softfail" in auth:
            add(25, "SPF check failed in Authentication-Results")
        if "dkim=fail" in auth:
            add(25, "DKIM check failed in Authentication-Results")
        if "dmarc=fail" in auth:
            add(25, "DMARC check failed in Authentication-Results")
        if "spf=pass" in auth and "dkim=pass" in auth:
            add(-10, "SPF and DKIM both pass")
    else:
        add(10, "No Authentication-Results header (SPF/DKIM/DMARC unverifiable)")
    if "fail" in received_spf:
        add(20, "Received-SPF header reports failure")
    if not dkim_sig and "dkim=pass" not in auth:
        add(8, "No DKIM signature present")

    # --- sender mismatches ---
    if reply_to and _domain(reply_to) and _domain(reply_to) != from_domain:
        add(20, f"Reply-To domain ({_domain(reply_to)}) differs from From domain ({from_domain})")
    if return_path and _domain(return_path) and _domain(return_path) != from_domain:
        add(12, f"Return-Path domain ({_domain(return_path)}) differs from From domain ({from_domain})")

    # --- brand impersonation in display name ---
    for brand in BRAND_KEYWORDS:
        if brand in display.lower().replace(" ", "") and brand not in from_domain:
            add(25, f"Display name impersonates '{brand}' but sender domain is {from_domain or 'unknown'}")
            break

    # --- language ---
    body = _body_text(msg)
    text = (subject + "\n" + body).lower()
    hits = [p for p in URGENCY_PHRASES if p in text]
    if hits:
        add(min(5 * len(hits), 25),
            "Urgency/threat language: " + ", ".join(sorted(set(hits))[:5]))

    # --- links ---
    links = []
    for url in dict.fromkeys(URL_RE.findall(body)):
        entry = {"url": url}
        link_domain = re.sub(r"^https?://", "", url).split("/")[0].lower()
        if url_scorer is not None:
            verdict = url_scorer(url)
            entry.update({"risk_score": verdict.risk_score, "band": verdict.band})
            if verdict.band == "phishing":
                add(30, f"Link scored as phishing ({verdict.risk_score}/100): {url[:80]}")
            elif verdict.band == "suspicious":
                add(12, f"Link scored as suspicious ({verdict.risk_score}/100): {url[:80]}")
        # anchor-text mismatch is only visible in HTML; href domain vs sender:
        if from_domain and link_domain and from_domain not in link_domain \
                and any(b in link_domain for b in BRAND_KEYWORDS):
            add(15, f"Link domain {link_domain} impersonates a brand unrelated to sender")
        links.append(entry)

    score = max(0, min(100, score))
    band = "phishing" if score >= 60 else "suspicious" if score >= 30 else "safe"
    return EmailReport(
        risk_score=score, band=band, signals=signals, links=links,
        headers={"from": from_addr, "reply_to": reply_to,
                 "return_path": return_path, "subject": subject,
                 "authentication_results": str(msg.get("Authentication-Results", ""))},
    )
