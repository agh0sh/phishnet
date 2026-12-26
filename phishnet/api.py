"""FastAPI backend + single-page web UI for PhishNet."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .email_analysis import analyze_email
from .model import LEGACY_MODEL_PATH, MODEL_PATH, PhishNetModel, load_metrics
from .report import email_report, url_report

app = FastAPI(title="PhishNet", description="AI phishing/threat detection",
              version="1.0.0")
_STATIC = Path(__file__).parent / "static"
_model: PhishNetModel | None = None


def get_model() -> PhishNetModel:
    global _model
    if _model is None:
        if not (MODEL_PATH.exists() or LEGACY_MODEL_PATH.exists()):
            raise HTTPException(503, "Model not trained yet. "
                                     "Run: python scripts/train.py")
        _model = PhishNetModel.load()
    return _model


class URLRequest(BaseModel):
    url: str


class EmailRequest(BaseModel):
    raw: str


@app.get("/")
def index():
    return FileResponse(_STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "model_trained": MODEL_PATH.exists() or LEGACY_MODEL_PATH.exists()}


@app.get("/api/metrics")
def metrics():
    return load_metrics()


@app.post("/api/check-url")
def check_url(req: URLRequest):
    verdict = get_model().score_url(req.url.strip())
    result = verdict.to_dict()
    result["report_markdown"] = url_report(verdict)
    return result


@app.post("/api/check-email")
def check_email(req: EmailRequest):
    model = get_model()
    report = analyze_email(req.raw, url_scorer=model.score_url)
    result = report.to_dict()
    result["report_markdown"] = email_report(report)
    return result
