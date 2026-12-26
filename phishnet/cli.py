"""PhishNet CLI: `phishnet check <url>` / `phishnet email <file>`."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .email_analysis import analyze_email
from .model import MODEL_PATH, PhishNetModel
from .report import email_report, url_report

_BAND_LABEL = {"safe": "🟢 SAFE", "suspicious": "🟡 SUSPICIOUS",
               "phishing": "🔴 PHISHING"}


def _load_model() -> PhishNetModel:
    if not MODEL_PATH.exists():
        sys.exit("Model not found. Train it first: python scripts/train.py")
    return PhishNetModel.load()


def cmd_check(args) -> int:
    model = _load_model()
    verdict = model.score_url(args.url)
    if args.report:
        print(url_report(verdict))
        return 0
    print(f"\n{_BAND_LABEL[verdict.band]}  risk {verdict.risk_score}/100"
          f"  (P(phishing)={verdict.probability:.2f})")
    print(f"URL: {verdict.url}")
    if verdict.signals:
        print("\nSignals:")
        for s in verdict.signals:
            print(f"  • {s['description']}")
    else:
        print("\nNo lexical red flags fired.")
    return 0


def cmd_email(args) -> int:
    raw = Path(args.file).read_text(errors="ignore")
    model = _load_model() if MODEL_PATH.exists() else None
    report = analyze_email(raw, url_scorer=model.score_url if model else None)
    if args.report:
        print(email_report(report))
        return 0
    print(f"\n{_BAND_LABEL[report.band]}  risk {report.risk_score}/100")
    print(f"From: {report.headers['from']}")
    print(f"Subject: {report.headers['subject']}")
    if report.signals:
        print("\nSignals:")
        for s in sorted(report.signals, key=lambda x: -x["points"]):
            print(f"  • (+{s['points']}) {s['description']}")
    if report.links:
        print("\nLinks:")
        for link in report.links:
            extra = (f"  [{link['band']} {link['risk_score']}/100]"
                     if "band" in link else "")
            print(f"  • {link['url']}{extra}")
    return 0


def cmd_serve(args) -> int:
    import uvicorn
    uvicorn.run("phishnet.api:app", host=args.host, port=args.port)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="phishnet",
                                     description="AI phishing/threat detection")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="Score a URL")
    p.add_argument("url")
    p.add_argument("--report", action="store_true",
                   help="Print full markdown threat report")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("email", help="Analyze a raw .eml file")
    p.add_argument("file")
    p.add_argument("--report", action="store_true",
                   help="Print full markdown threat report")
    p.set_defaults(fn=cmd_email)

    p = sub.add_parser("serve", help="Run the web UI + API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(fn=cmd_serve)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
