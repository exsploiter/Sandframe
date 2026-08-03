"""Linux telemetry parser — converts eBPF/auditd JSON → normalized events."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sandframe.normalization.schema import EventType, NormalizedEvent, ProcessInfo

# auditd SYSCALL → EventType
AUDITD_SYSCALL_MAP: dict[str, EventType] = {
    "execve": EventType.PROCESS_CREATE,
    "fork": EventType.PROCESS_CREATE,
    "clone": EventType.PROCESS_CREATE,
    "exit_group": EventType.PROCESS_EXIT,
    "open": EventType.FILE_WRITE,
    "openat": EventType.FILE_WRITE,
    "write": EventType.FILE_WRITE,
    "unlink": EventType.FILE_DELETE,
    "unlinkat": EventType.FILE_DELETE,
    "connect": EventType.NETWORK_CONNECT,
    "bind": EventType.NETWORK_CONNECT,
}


def parse_ebpf_json(events: list[dict[str, Any]], job_id: str) -> list[NormalizedEvent]:
    """Parse eBPF-captured events (JSON format) into normalized events."""
    normalized: list[NormalizedEvent] = []

    for evt in events:
        event_name = evt.get("event", evt.get("syscall", "")).lower()
        event_type = _map_ebpf_event(event_name)
        if event_type is None:
            continue

        process = ProcessInfo(
            pid=int(evt.get("pid", 0)),
            ppid=int(evt.get("ppid", 0)),
            name=evt.get("comm", evt.get("process_name", "")),
            command_line=evt.get("cmdline", evt.get("argv", "")),
            user=evt.get("uid_name", evt.get("user", str(evt.get("uid", "")))),
        )

        detail: dict[str, Any] = {}
        if event_type == EventType.NETWORK_CONNECT:
            detail = {
                "remote_ip": evt.get("daddr", evt.get("dest_ip", "")),
                "remote_port": int(evt.get("dport", evt.get("dest_port", 0))),
                "protocol": evt.get("protocol", "tcp"),
            }
        elif event_type in (EventType.FILE_WRITE, EventType.FILE_DELETE):
            detail = {"target_path": evt.get("filename", evt.get("path", ""))}
        elif event_type == EventType.PROCESS_CREATE:
            detail = {"argv": evt.get("argv", [])}

        timestamp = evt.get("timestamp", evt.get("time", datetime.utcnow().isoformat()))
        if isinstance(timestamp, (int, float)):
            timestamp = datetime.utcfromtimestamp(timestamp).isoformat()

        normalized.append(NormalizedEvent(
            job_id=job_id,
            timestamp=str(timestamp),
            source_os="linux",
            event_type=event_type,
            process=process,
            detail=detail,
            raw_source_ref=str(evt.get("event_id", evt.get("serial", ""))),
        ))

    return normalized


def parse_auditd_json(events: list[dict[str, Any]], job_id: str) -> list[NormalizedEvent]:
    """Parse auditd events (in JSON format, e.g., from ausearch --format json)."""
    normalized: list[NormalizedEvent] = []

    for evt in events:
        syscall = evt.get("syscall", evt.get("SYSCALL", "")).lower()
        event_type = AUDITD_SYSCALL_MAP.get(syscall)
        if event_type is None:
            continue

        process = ProcessInfo(
            pid=int(evt.get("pid", 0)),
            ppid=int(evt.get("ppid", 0)),
            name=evt.get("comm", evt.get("exe", "")).split("/")[-1],
            command_line=evt.get("proctitle", evt.get("cmdline", "")),
            user=evt.get("auid_name", evt.get("uid_name", str(evt.get("auid", "")))),
        )

        detail: dict[str, Any] = {}
        if event_type == EventType.NETWORK_CONNECT:
            detail = {
                "remote_ip": evt.get("addr", ""),
                "remote_port": int(evt.get("port", 0)),
            }
        elif event_type in (EventType.FILE_WRITE, EventType.FILE_DELETE):
            detail = {"target_path": evt.get("name", evt.get("path", ""))}

        timestamp = evt.get("timestamp", datetime.utcnow().isoformat())

        normalized.append(NormalizedEvent(
            job_id=job_id,
            timestamp=str(timestamp),
            source_os="linux",
            event_type=event_type,
            process=process,
            detail=detail,
            raw_source_ref=str(evt.get("serial", evt.get("event_id", ""))),
        ))

    return normalized


def _map_ebpf_event(event_name: str) -> EventType | None:
    """Map eBPF event name to normalized EventType."""
    mapping = {
        "exec": EventType.PROCESS_CREATE,
        "execve": EventType.PROCESS_CREATE,
        "fork": EventType.PROCESS_CREATE,
        "clone": EventType.PROCESS_CREATE,
        "exit": EventType.PROCESS_EXIT,
        "open": EventType.FILE_WRITE,
        "openat": EventType.FILE_WRITE,
        "write": EventType.FILE_WRITE,
        "unlink": EventType.FILE_DELETE,
        "connect": EventType.NETWORK_CONNECT,
        "bind": EventType.NETWORK_CONNECT,
        "tcp_connect": EventType.NETWORK_CONNECT,
    }
    for key, val in mapping.items():
        if key in event_name:
            return val
    return None
