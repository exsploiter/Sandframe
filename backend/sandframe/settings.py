"""Runtime configuration from environment variables (Vercel env / local .env)."""

from __future__ import annotations

import os
from pathlib import Path


def _load_dotenv() -> None:
    """Local development convenience: read ../.env if present (never on Vercel)."""
    if os.getenv("VERCEL"):
        return
    for candidate in (Path(__file__).resolve().parents[2] / ".env", Path.cwd() / ".env"):
        if candidate.exists():
            for line in candidate.read_text(encoding="utf-8").splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip())
            break


_load_dotenv()


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def env_int(name: str, default: int) -> int:
    try:
        return int(env(name, str(default)))
    except ValueError:
        return default


SUPABASE_URL = env("SUPABASE_URL").rstrip("/")
SUPABASE_PUBLISHABLE_KEY = env("SUPABASE_PUBLISHABLE_KEY") or env("SUPABASE_ANON_KEY")
SUPABASE_SECRET_KEY = env("SUPABASE_SECRET_KEY") or env("SUPABASE_SERVICE_ROLE_KEY")
DATABASE_URL = env("DATABASE_URL")
STORAGE_BUCKET = "samples"

CRON_SECRET = env("SANDFRAME_CRON_SECRET") or env("CRON_SECRET")
PUBLIC_APP_URL = env("PUBLIC_APP_URL", "https://sandframe.vercel.app").rstrip("/")

# Limits (guest = anonymous Supabase user)
MAX_UPLOAD_MB = env_int("SANDFRAME_MAX_UPLOAD_MB", 32)
GUEST_ANALYSES_PER_HOUR = env_int("SANDFRAME_GUEST_PER_HOUR", 10)
USER_ANALYSES_PER_HOUR = env_int("SANDFRAME_USER_PER_HOUR", 40)
GLOBAL_ANALYSES_PER_HOUR = env_int("SANDFRAME_GLOBAL_PER_HOUR", 400)
AI_PER_USER_PER_DAY = env_int("SANDFRAME_AI_PER_USER_PER_DAY", 15)

# AI analyst (OpenAI-compatible; Groq by default)
LLM_API_KEY = env("LLM_API_KEY") or env("GROQ_API_KEY")
LLM_BASE_URL = (env("LLM_BASE_URL") or "https://api.groq.com/openai/v1").rstrip("/")
LLM_MODELS = [m for m in (env("LLM_MODEL") or "openai/gpt-oss-120b,llama-3.3-70b-versatile,openai/gpt-oss-20b")
              .split(",") if m.strip()]

FUNCTION_BUDGET = env_int("SANDFRAME_FUNCTION_BUDGET", 280)  # seconds of a 300 s Vercel function we may use
