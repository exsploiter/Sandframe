"""Settings and orchestrator configuration API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from sandframe import config
from sandframe.auth import get_current_user

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


class SettingsUpdate(BaseModel):
    win_pool: int = 2
    linux_pool: int = 2
    default_window_seconds: int = 120
    entropy_threshold: float = 7.2
    vt_api_key: str = ""
    orchestrator_mode: str = "mock"


@router.get("")
async def get_settings(user: str = Depends(get_current_user)):
    """Retrieve active backend configuration."""
    return {
        "guest_pool_windows": config.GUEST_POOL_WINDOWS,
        "guest_pool_linux": config.GUEST_POOL_LINUX,
        "default_execution_seconds": config.DEFAULT_EXECUTION_SECONDS,
        "orchestrator_mode": config.ORCHESTRATOR_MODE,
        "max_upload_size_mb": config.MAX_UPLOAD_SIZE_MB,
        "vt_api_key_configured": bool(config.VT_API_KEY),
        "entropy_threshold": 7.2,
        "backend_status": "operational",
    }


@router.post("")
async def update_settings(req: SettingsUpdate, user: str = Depends(get_current_user)):
    """Update active backend orchestration configuration."""
    config.GUEST_POOL_WINDOWS = req.win_pool
    config.GUEST_POOL_LINUX = req.linux_pool
    config.DEFAULT_EXECUTION_SECONDS = req.default_window_seconds
    if req.vt_api_key:
        config.VT_API_KEY = req.vt_api_key
    if req.orchestrator_mode in ("mock", "libvirt"):
        config.ORCHESTRATOR_MODE = req.orchestrator_mode

    return {
        "status": "updated",
        "guest_pool_windows": config.GUEST_POOL_WINDOWS,
        "guest_pool_linux": config.GUEST_POOL_LINUX,
        "default_execution_seconds": config.DEFAULT_EXECUTION_SECONDS,
        "orchestrator_mode": config.ORCHESTRATOR_MODE,
        "vt_api_key_configured": bool(config.VT_API_KEY),
    }
