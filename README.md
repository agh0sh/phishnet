# PhishNet 🎣🛡️

**AI phishing & threat detection with explained verdicts.** Paste a URL or a raw email; PhishNet returns a risk score (0–100), a verdict band (safe / suspicious / phishing), and the plain-English signals behind it.

Built by [Aaron Ghosh](https://github.com/agh0sh) — CS @ University of Florida, working at the intersection of AI and cybersecurity. This is a clean-room rebuild of an earlier prototype, rebuilt properly: real dataset, honest evaluation, tests, CLI, API, and web UI.

## Live demo

**Try it:** https://phishnet-agh0sh.vercel.app (Vercel deployment — paste a URL or raw email, get an explained verdict)

The trained model ships in the repo as `phishnet/artifacts/model.pkl.xz` (~2.4 MB xz-compressed, down from ~25 MB raw — same 200-tree RandomForest, same metrics below), so the demo and a fresh clone work with no training step.


## Why

Phishing is still the #1 initial-access vector, and most "AI detectors" are black boxes. PhishNet is deliberately **offline and explainable**: it never fetches the target URL (fetching a malicious link to check it is its own risk), and every verdict lists the signals that fired — brand impersonation, abused TLD, IP host, homograph/punycode, lure keywords, SPF/DKIM/DMARC failures, sender mismatches, urgency language.

## Features

- **URL classifier** — RandomForest over 40 lexical features extracted from the URL string alone (entropy, subdomain/hyphen/digit structure, suspicious TLDs, shorteners, brand-impersonation and lure keywords, punycode/mixed-script homograph checks, redirect params, …)
- **Email analysis** — Authentication-Results parsing (SPF/DKIM/DMARC), From/Reply-To/Return-Path domain mismatches, display-name brand impersonation, urgency/threat language scoring, and every embedded link scored by the URL model
- **Explained verdicts** — risk score, band, model probability, and ranked human-readable signals on every result
- **Threat reports** — one flag turns any verdict into a structured markdown report
- **Trusted-domain allowlist** — lexical models can't know `github.com` is legitimate from string structure; like production systems, PhishNet caps risk for well-known domains (curated list, Tranco integration on the roadmap)
- **CLI + REST API + web UI**, 18 tests, MIT licensed

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        U[URL]
        E[Raw email .eml]
    end
    U --> F[Lexical feature extraction<br/>40 features, offline]
    F --> M[RandomForest classifier]
    M --> V[Verdict: score + band<br/>+ explained signals]
    E --> H[Header auth checks<br/>SPF / DKIM / DMARC]
    E --> L[Language + sender<br/>mismatch analysis]
    E --> K[Link extraction] --> F
    H --> V
    L --> V
    V --> CLI[CLI]
    V --> API[FastAPI + web UI]
    V --> R[Markdown threat report]
```

## Evaluation

Trained on the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI Machine Learning Repository #967, CC BY 4.0; 235,795 URLs: 100,945 phishing / 134,850 legitimate). PhishNet extracts its own features from the raw URLs and ignores the dataset's precomputed features, so the shipped model depends only on the URL string.

**A dataset-bias catch worth documenting:** PhiUSIIL legitimate URLs are almost all bare homepages (`https://www.example.com`) while phishing URLs have deep paths — a naive model learns "has a path = phishing" and flags `github.com/agh0sh` and `en.wikipedia.org/wiki/Phishing` at 100/100. (It also scores 99.8% on a held-out split, which is exactly why that number alone means little.) PhishNet augments legitimate URLs with common realistic paths (`/login`, `/products`, `/search?q=…`) during training to break that spurious correlation.

Held-out test results (stratified 80/20 split, 39,999 sampled rows, augmented distribution):

| Metric | Score |
|---|---|
| Accuracy | 0.9935 |
| Precision | 0.9956 |
| Recall | 0.9892 |
| F1 | 0.9924 |

Confusion matrix (rows = actual legitimate/phishing): `[[4560, 15], [37, 3388]]`

Read these numbers honestly: they measure performance on this dataset's distribution, not the open internet. See Limitations.

## Quickstart

```bash
git clone https://github.com/agh0sh/phishnet.git
cd phishnet
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Model ships in-repo (model.pkl.xz) — no training needed.
# To retrain from scratch: pip install -r requirements-train.txt && python scripts/train.py
```

Then:

```bash
# CLI
python -m phishnet.cli check "http://paypal-secure-login.verify-account.xyz/signin"
python -m phishnet.cli check "https://github.com/agh0sh"
python -m phishnet.cli email examples/phishing-email.eml
python -m phishnet.cli check "<url>" --report   # markdown threat report

# Web UI + API (http://127.0.0.1:8000; needs uvicorn from requirements-train.txt)
python -m phishnet.cli serve
```

Example output:

```
🔴 PHISHING  risk 89/100  (P(phishing)=0.89)
URL: http://paypal-secure-login.verify-account.xyz/signin

Signals:
  • No HTTPS
  • Hostname looks randomly generated (high entropy)
  • Many hyphens in the hostname
  • Top-level domain is frequently abused for phishing
  • Brand name appears in the URL but is not the actual domain
  • Credential/urgency lure words in the URL (login, verify, secure…)
```

API:

```bash
curl -X POST localhost:8000/api/check-url \
  -H 'Content-Type: application/json' \
  -d '{"url": "http://192.168.4.21/bank/login.php"}'

curl -X POST localhost:8000/api/check-email \
  -H 'Content-Type: application/json' \
  -d '{"raw": "From: ...\nSubject: ...\n\n..."}'
```

## Tests

```bash
pip install pytest httpx
pytest -q   # 18 tests: features, email parsing, model sanity, API
```

## Project layout

```
phishnet/
  features.py        # 40 lexical URL features (offline, no fetching)
  model.py           # classifier, explained scoring, trusted domains
  email_analysis.py  # SPF/DKIM/DMARC, sender checks, language, links
  report.py          # markdown threat reports
  cli.py             # phishnet check / email / serve
  api.py             # FastAPI backend
  static/index.html  # single-page web UI, no build step
api/index.py         # Vercel serverless entrypoint (exposes FastAPI app)
vercel.json          # rewrites all routes to the Python function
scripts/train.py     # dataset download + training + evaluation
tests/               # pytest suite
examples/            # sample phishing email
```

## Deployment (Vercel)

The repo deploys as-is on Vercel's Python runtime: `api/index.py` exposes the FastAPI app, `vercel.json` rewrites every route to it (FastAPI serves the UI at `/` and the API under `/api/*`), `requirements.txt` carries runtime deps only (scikit-learn + FastAPI; pandas/uvicorn are training/local-only in `requirements-train.txt`), and the xz-compressed model (~2.4 MB) is included via `includeFiles`. No build command, root directory = repo root, framework preset = Other.

## Limitations (honest ones)

- **Lexical only.** No page content, WHOIS/domain age, TLS cert, or DNS signals yet — a clean-looking URL on a fresh domain can still be malicious, and vice versa.
- **Dataset bias.** PhiUSIIL's legitimate set skews to homepages and its phishing set to one era of lures; augmentation mitigates but doesn't eliminate this. Real-world accuracy will be lower than the table above.
- **Allowlist is curated, not comprehensive.** Unknown legitimate domains get judged purely on structure.
- This is a research/portfolio tool, not a replacement for a mail gateway or browser Safe Browsing.

## Roadmap

- [ ] Tranco top-domains allowlist + domain-age/WHOIS features
- [ ] Character n-gram model over hostnames, ensembled with lexical RF
- [ ] Live feed ingestion (PhishTank / URLhaus) for continual retraining
- [ ] Browser extension using the same API
- [ ] WiFi threat-detection module (from the original PhishNet concept)

## Dataset & license

Code: MIT. Dataset: Prasad & Chandra (2024), *PhiUSIIL Phishing URL Dataset*, UCI Machine Learning Repository, CC BY 4.0 — downloaded at training time, not redistributed here.
