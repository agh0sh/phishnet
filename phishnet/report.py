"""Structured threat-intel summary reports (markdown)."""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from .email_analysis import EmailReport
from .model import Verdict

_BAND_EMOJI = {"safe": "🟢", "suspicious": "🟡", "phishing": "🔴"}


def url_report(verdict: Verdict) -> str:
    host = urlparse(verdict.url if "://" in verdict.url
                    else "http://" + verdict.url).hostname or "unknown"
    lines = [
        f"# PhishNet Threat Report",
        "",
        f"- **Target:** `{verdict.url}`",
        f"- **Host:** `{host}`",
        f"- **Verdict:** {_BAND_EMOJI[verdict.band]} **{verdict.band.upper()}** "
        f"(risk {verdict.risk_score}/100, model P(phishing)={verdict.probability:.2f})",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
        "## Signals",
    ]
    if verdict.signals:
        for s in verdict.signals:
            lines.append(f"- {s['description']} (`{s['feature']}`)")
    else:
        lines.append("- No lexical red flags fired.")
    lines += [
        "",
        "## Assessment",
        {
            "phishing": "High-confidence phishing indicators. Do not visit, "
                        "do not enter credentials; report and block the host.",
            "suspicious": "Mixed indicators. Verify the destination through "
                          "an independent channel before interacting.",
            "safe": "No strong phishing indicators in the URL structure. "
                    "Lexical analysis only — this is not a guarantee.",
        }[verdict.band],
        "",
        "_PhishNet analyzes URL structure offline; it never fetches the target._",
    ]
    return "\n".join(lines)


def email_report(report: EmailReport) -> str:
    lines = [
        "# PhishNet Email Threat Report",
        "",
        f"- **From:** {report.headers.get('from', '')}",
        f"- **Subject:** {report.headers.get('subject', '')}",
        f"- **Verdict:** {_BAND_EMOJI[report.band]} **{report.band.upper()}** "
        f"(risk {report.risk_score}/100)",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
        "## Signals",
    ]
    if report.signals:
        for s in sorted(report.signals, key=lambda x: -x["points"]):
            lines.append(f"- (+{s['points']}) {s['description']}")
    else:
        lines.append("- No red flags fired.")
    if report.links:
        lines += ["", "## Links"]
        for link in report.links:
            extra = (f" — {link['band']} ({link['risk_score']}/100)"
                     if "band" in link else "")
            lines.append(f"- `{link['url']}`{extra}")
    return "\n".join(lines)
