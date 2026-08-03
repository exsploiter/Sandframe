"""Canonical normalized event schema — Pydantic models (§6.1)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class EventType(str, Enum):
    PROCESS_CREATE = "process_create"
    PROCESS_EXIT = "process_exit"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    REGISTRY_SET = "registry_set"
    NETWORK_CONNECT = "network_connect"
    IMAGE_LOAD = "image_load"
    MODULE_LOAD = "module_load"
    CREDENTIAL_ACCESS_ATTEMPT = "credential_access_attempt"


class ProcessInfo(BaseModel):
    pid: int
    ppid: int = 0
    name: str = ""
    command_line: str = ""
    user: str = ""
    hashes: dict[str, str] = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    """OS-agnostic canonical event — the architectural core of Sandframe."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    job_id: str = ""
    timestamp: str = ""  # ISO8601 with milliseconds
    source_os: str = "windows"  # "windows" | "linux"
    event_type: EventType
    process: ProcessInfo = Field(default_factory=ProcessInfo)
    detail: dict[str, Any] = Field(default_factory=dict)
    raw_source_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")
