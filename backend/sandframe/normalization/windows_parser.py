"""Windows telemetry parser — converts Sysmon EVTX/XML/JSON → normalized events."""

from __future__ import annotations

import uuid
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any

from sandframe.normalization.schema import EventType, NormalizedEvent, ProcessInfo

# Sysmon Event ID → our EventType mapping
SYSMON_EVENT_MAP: dict[int, EventType] = {
    1: EventType.PROCESS_CREATE,
    3: EventType.NETWORK_CONNECT,
    5: EventType.PROCESS_EXIT,
    7: EventType.IMAGE_LOAD,
    10: EventType.CREDENTIAL_ACCESS_ATTEMPT,
    11: EventType.FILE_WRITE,
    12: EventType.REGISTRY_SET,
    13: EventType.REGISTRY_SET,
    14: EventType.REGISTRY_SET,
}


def parse_sysmon_xml(xml_str: str, job_id: str) -> list[NormalizedEvent]:
    """Parse Sysmon XML export into normalized events."""
    events: list[NormalizedEvent] = []
    try:
        root = ET.fromstring(f"<Events>{xml_str}</Events>")
    except ET.ParseError:
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return events

    for event_elem in root.iter("Event"):
        try:
            events.append(_parse_single_sysmon_event(event_elem, job_id))
        except Exception:
            continue

    return events


def _parse_single_sysmon_event(event_elem: ET.Element, job_id: str) -> NormalizedEvent:
    """Parse a single Sysmon XML event element."""
    # Extract System data
    system = event_elem.find("System") or event_elem
    event_id_elem = system.find("EventID")
    sysmon_id = int(event_id_elem.text) if event_id_elem is not None and event_id_elem.text else 0

    time_elem = system.find("TimeCreated")
    timestamp = time_elem.get("SystemTime", "") if time_elem is not None else ""

    record_id_elem = system.find("EventRecordID")
    raw_ref = record_id_elem.text if record_id_elem is not None and record_id_elem.text else ""

    # Extract EventData fields into a dict
    data: dict[str, str] = {}
    event_data = event_elem.find("EventData")
    if event_data is not None:
        for d in event_data.findall("Data"):
            name = d.get("Name", "")
            data[name] = d.text or ""

    event_type = SYSMON_EVENT_MAP.get(sysmon_id, EventType.PROCESS_CREATE)

    process = ProcessInfo(
        pid=int(data.get("ProcessId", "0") or "0"),
        ppid=int(data.get("ParentProcessId", "0") or "0"),
        name=data.get("Image", "").split("\\")[-1],
        command_line=data.get("CommandLine", ""),
        user=data.get("User", ""),
        hashes=_parse_sysmon_hashes(data.get("Hashes", "")),
    )

    detail: dict[str, Any] = {}
    if event_type == EventType.NETWORK_CONNECT:
        detail = {
            "remote_ip": data.get("DestinationIp", ""),
            "remote_port": int(data.get("DestinationPort", "0") or "0"),
            "protocol": data.get("Protocol", ""),
        }
    elif event_type == EventType.FILE_WRITE:
        detail = {"target_path": data.get("TargetFilename", "")}
    elif event_type == EventType.REGISTRY_SET:
        detail = {
            "key": data.get("TargetObject", ""),
            "value": data.get("Details", ""),
        }
    elif event_type == EventType.IMAGE_LOAD:
        detail = {"image_path": data.get("ImageLoaded", "")}
    elif event_type == EventType.CREDENTIAL_ACCESS_ATTEMPT:
        detail = {
            "target_process": data.get("TargetImage", ""),
            "granted_access": data.get("GrantedAccess", ""),
        }

    return NormalizedEvent(
        job_id=job_id,
        timestamp=timestamp or datetime.utcnow().isoformat(),
        source_os="windows",
        event_type=event_type,
        process=process,
        detail=detail,
        raw_source_ref=raw_ref,
    )


def _parse_sysmon_hashes(hashes_str: str) -> dict[str, str]:
    """Parse Sysmon hash string 'SHA256=abc,MD5=def' → dict."""
    result: dict[str, str] = {}
    if not hashes_str:
        return result
    for part in hashes_str.split(","):
        if "=" in part:
            algo, val = part.split("=", 1)
            result[algo.strip().lower()] = val.strip()
    return result


def parse_sysmon_json(events: list[dict[str, Any]], job_id: str) -> list[NormalizedEvent]:
    """Parse Sysmon events already in JSON format (e.g., from evtx_dump)."""
    normalized: list[NormalizedEvent] = []
    for evt in events:
        sysmon_id = evt.get("EventID", evt.get("event_id", 0))
        if isinstance(sysmon_id, str):
            sysmon_id = int(sysmon_id)

        event_type = SYSMON_EVENT_MAP.get(sysmon_id, EventType.PROCESS_CREATE)
        data = evt.get("EventData", evt)

        process = ProcessInfo(
            pid=int(data.get("ProcessId", 0)),
            ppid=int(data.get("ParentProcessId", 0)),
            name=str(data.get("Image", "")).split("\\")[-1],
            command_line=data.get("CommandLine", ""),
            user=data.get("User", ""),
        )

        detail: dict[str, Any] = {}
        if event_type == EventType.NETWORK_CONNECT:
            detail = {
                "remote_ip": data.get("DestinationIp", ""),
                "remote_port": int(data.get("DestinationPort", 0)),
            }
        elif event_type == EventType.FILE_WRITE:
            detail = {"target_path": data.get("TargetFilename", "")}
        elif event_type == EventType.REGISTRY_SET:
            detail = {"key": data.get("TargetObject", ""), "value": data.get("Details", "")}

        normalized.append(NormalizedEvent(
            job_id=job_id,
            timestamp=data.get("UtcTime", datetime.utcnow().isoformat()),
            source_os="windows",
            event_type=event_type,
            process=process,
            detail=detail,
            raw_source_ref=str(evt.get("EventRecordID", "")),
        ))

    return normalized
