"""Vercel Python Function entrypoint: serves the Sandframe FastAPI app for every /api/* route."""

import os
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND))
# The engine runs capa and the emulator in child processes; they must import the same packages.
os.environ["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)

from sandframe.app import app  # noqa: E402,F401
