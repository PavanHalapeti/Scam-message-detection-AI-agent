"""Vercel Python Serverless Function entrypoint for Scam Detector V3.0.

Exports the FastAPI ASGI `app` from `backend.main` so all `/api/*` requests
execute the rule-based Python Security Agent natively on Vercel without any
database or external AI APIs.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app  # noqa: E402, F401
