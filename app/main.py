"""Vercel FastAPI entrypoint."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishnet.api import app  # noqa: E402,F401
