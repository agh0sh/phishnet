"""Vercel serverless entrypoint: exposes the FastAPI app.

Vercel's Python runtime serves the ASGI `app` object from this file;
vercel.json rewrites all routes here and FastAPI handles /, /api/*,
and the static UI.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishnet.api import app  # noqa: E402,F401
