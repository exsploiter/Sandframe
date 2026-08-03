"""Sandframe — Centralized configuration via environment variables."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ── Paths ──────────────────────────────────────────────────────────────
DATA_DIR = Path(os.getenv("SANDFRAME_DATA_DIR", str(BASE_DIR / "data")))
SAMPLE_STORE = DATA_DIR / "samples"
ARTIFACT_STORE = DATA_DIR / "artifacts"
YARA_RULES_DIR = Path(os.getenv("SANDFRAME_YARA_RULES", str(BASE_DIR / "yara_rules")))
ATTCK_RULES_DIR = Path(
    os.getenv("SANDFRAME_ATTCK_RULES", str(Path(__file__).resolve().parent / "attck" / "rules"))
)
REPORT_TEMPLATES_DIR = Path(__file__).resolve().parent / "reporting" / "templates"
SCORING_WEIGHTS_PATH = Path(
    os.getenv("SANDFRAME_SCORING_WEIGHTS", str(BASE_DIR / "scoring_weights.yaml"))
)

# ── Database ───────────────────────────────────────────────────────────
DATABASE_URL = os.getenv("SANDFRAME_DB_URL", f"sqlite+aiosqlite:///{DATA_DIR / 'sandframe.db'}")

# ── Redis / Queue ──────────────────────────────────────────────────────
REDIS_URL = os.getenv("SANDFRAME_REDIS_URL", "")  # empty → in-memory fallback
QUEUE_NAME = "sandframe:jobs"

# ── Auth ───────────────────────────────────────────────────────────────
SECRET_KEY = os.getenv("SANDFRAME_SECRET_KEY", "change-me-in-production-please")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("SANDFRAME_TOKEN_EXPIRE", "480"))
DEFAULT_ADMIN_USER = os.getenv("SANDFRAME_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASS = os.getenv("SANDFRAME_ADMIN_PASS", "sandframe")

# ── Orchestrator ───────────────────────────────────────────────────────
ORCHESTRATOR_MODE = os.getenv("SANDFRAME_ORCHESTRATOR", "mock")  # "mock" | "libvirt"
DEFAULT_EXECUTION_SECONDS = int(os.getenv("SANDFRAME_EXEC_SECONDS", "180"))
GUEST_POOL_WINDOWS = int(os.getenv("SANDFRAME_POOL_WIN", "2"))
GUEST_POOL_LINUX = int(os.getenv("SANDFRAME_POOL_LINUX", "2"))

# ── Misc ───────────────────────────────────────────────────────────────
MAX_UPLOAD_SIZE_MB = int(os.getenv("SANDFRAME_MAX_UPLOAD_MB", "100"))
VT_API_KEY = os.getenv("SANDFRAME_VT_API_KEY", "")

# Ensure directories exist
for d in (DATA_DIR, SAMPLE_STORE, ARTIFACT_STORE, YARA_RULES_DIR):
    d.mkdir(parents=True, exist_ok=True)
