"""Vercel Function entrypoint: serves the FastAPI app for every /api/* path
(see the rewrite in vercel.json). Static UI files come from public/."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import app  # noqa: E402,F401
