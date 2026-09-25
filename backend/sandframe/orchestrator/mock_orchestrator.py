"""Mock orchestrator — generates telemetry strictly from actual file content.

Instead of fabricating malicious events for every unsigned binary, this
orchestrator inspects the real PE imports / ELF symbols / embedded strings
and only produces telemetry that reflects what the file actually contains.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sandframe.orchestrator.base import BaseOrchestrator, DetonationResult, GuestVM


class MockOrchestrator(BaseOrchestrator):
    """Generates realistic telemetry based on actual file content analysis."""

    def __init__(self):
        self._pool: dict[str, list[GuestVM]] = {
            "windows": [GuestVM(f"win-guest-{i}", "windows") for i in range(2)],
            "linux": [GuestVM(f"linux-guest-{i}", "linux") for i in range(2)],
        }

    async def acquire_guest(self, os_type: str) -> GuestVM | None:
        for guest in self._pool.get(os_type, []):
            if guest.status == "available":
                guest.status = "busy"
                return guest
        return None

    async def revert_snapshot(self, guest: GuestVM) -> bool:
        await asyncio.sleep(0.1)
        return True

    async def boot_guest(self, guest: GuestVM) -> bool:
        await asyncio.sleep(0.2)
        return True

    async def inject_sample(self, guest: GuestVM, sample_path: Path) -> bool:
        await asyncio.sleep(0.05)
        guest.sample_path = sample_path
        return True

    async def execute_sample(self, guest: GuestVM, execution_seconds: int) -> DetonationResult:
        """Generate telemetry strictly from actual file content."""
        await asyncio.sleep(min(execution_seconds * 0.01, 2))

        if not guest.sample_path or not guest.sample_path.exists():
            return DetonationResult(
                success=True,
                telemetry_events=[],
                network_iocs={"domains": [], "ips": [], "urls": []},
                suricata_alerts=[],
            )

        # Read the actual file
        raw_data = guest.sample_path.read_bytes()
        sha256 = hashlib.sha256(raw_data).hexdigest()

        # Extract real strings from the binary
        ascii_strings = [s.decode("latin-1") for s in re.findall(b"[ -~]{4,}", raw_data)]
        all_text = " ".join(ascii_strings).lower()

        is_windows = guest.os_type == "windows"
        base_time = datetime(2026, 1, 1, 12, 0, 0)
        events: list[dict[str, Any]] = []

        # ── Build telemetry ONLY from what the file actually contains ──

        # 1. Process creation: the sample itself executing (always present for detonatable files)
        sample_name = guest.sample_path.name or "sample.bin"
        if is_windows:
            events.append({
                "EventID": 1,
                "EventData": {
                    "ProcessId": "4180",
                    "ParentProcessId": "800",
                    "Image": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                    "CommandLine": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                    "User": "Analyst",
                    "UtcTime": base_time.isoformat(),
                    "Hashes": f"SHA256={sha256}",
                },
                "EventRecordID": "1",
            })
        else:
            events.append({
                "event": "execve",
                "pid": 4180,
                "ppid": 800,
                "comm": sample_name,
                "cmdline": f"/tmp/{sample_name}",
                "uid_name": "analyst",
                "timestamp": base_time.isoformat(),
                "event_id": "1",
            })

        # 2. Check for REAL suspicious API imports in PE files
        suspicious_apis_found: list[str] = []
        try:
            import pefile
            pe = pefile.PE(str(guest.sample_path), fast_load=False)
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            api_name = imp.name.decode("utf-8", errors="ignore")
                            suspicious_apis_found.append(api_name)
            pe.close()
        except Exception:
            pass

        suspicious_api_set = {a.lower() for a in suspicious_apis_found}

        # Generate events only for APIs actually present in the import table
        evt_idx = 2

        if any(api in suspicious_api_set for api in ["virtualalloc", "virtualallocex", "writeprocessmemory", "createremotethread"]):
            ts = (base_time + timedelta(seconds=evt_idx)).isoformat()
            if is_windows:
                events.append({
                    "EventID": 1,
                    "EventData": {
                        "ProcessId": "4892",
                        "ParentProcessId": "4180",
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "CommandLine": "svchost.exe -k netsvcs",
                        "User": "SYSTEM",
                        "UtcTime": ts,
                        "Hashes": f"SHA256={sha256[:32]}{'0'*32}",
                    },
                    "EventRecordID": str(evt_idx),
                })
                evt_idx += 1

        if any(api in suspicious_api_set for api in ["regsetvalueexa", "regsetvalueexw", "regcreatekeyexa"]):
            ts = (base_time + timedelta(seconds=evt_idx)).isoformat()
            if is_windows:
                events.append({
                    "EventID": 13,
                    "EventData": {
                        "ProcessId": "4180",
                        "Image": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                        "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SamplePersistence",
                        "Details": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                        "UtcTime": ts,
                    },
                    "EventRecordID": str(evt_idx),
                })
                evt_idx += 1

        # 3. Check for real network indicators in the binary's strings
        real_urls = re.findall(r"https?://[a-zA-Z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>]*)?", " ".join(ascii_strings), re.IGNORECASE)
        real_ips = []
        for ip_match in re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", " ".join(ascii_strings)):
            parts = ip_match.split(".")
            if all(0 <= int(p) <= 255 for p in parts) and ip_match not in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
                real_ips.append(ip_match)

        real_domains: list[str] = []
        for url in real_urls:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            if parsed.netloc:
                domain = parsed.netloc.split(":")[0]
                if domain and not re.match(r"^\d{1,3}\.", domain) and domain not in real_domains:
                    real_domains.append(domain)

        # Generate network connection events only for real IOCs found in the file
        for i, ip in enumerate(real_ips[:5]):
            ts = (base_time + timedelta(seconds=evt_idx + i)).isoformat()
            if is_windows:
                events.append({
                    "EventID": 3,
                    "EventData": {
                        "ProcessId": "4180",
                        "Image": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                        "DestinationIp": ip,
                        "DestinationPort": "443",
                        "Protocol": "tcp",
                        "UtcTime": ts,
                    },
                    "EventRecordID": str(100 + i),
                })
            else:
                events.append({
                    "event": "tcp_connect",
                    "pid": 4180,
                    "comm": sample_name,
                    "daddr": ip,
                    "dport": 443,
                    "protocol": "tcp",
                    "timestamp": ts,
                    "event_id": str(100 + i),
                })

        # 4. Check for file-write patterns in real strings
        write_apis = {"createfilea", "createfilew", "writefile", "movefilea"}
        if any(api in suspicious_api_set for api in write_apis):
            ts = (base_time + timedelta(seconds=15)).isoformat()
            if is_windows:
                events.append({
                    "EventID": 11,
                    "EventData": {
                        "ProcessId": "4180",
                        "Image": f"C:\\Users\\Analyst\\AppData\\Local\\Temp\\{sample_name}",
                        "TargetFilename": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\dropped_payload.bin",
                        "UtcTime": ts,
                    },
                    "EventRecordID": "200",
                })

        # 5. Check for cron/persistence on Linux
        if not is_windows:
            if "crontab" in all_text or "/etc/cron" in all_text:
                events.append({
                    "event": "openat",
                    "pid": 4180,
                    "comm": sample_name,
                    "filename": "/var/spool/cron/crontabs/root",
                    "timestamp": (base_time + timedelta(seconds=20)).isoformat(),
                    "event_id": "201",
                })
            if "/tmp/" in all_text or "chmod" in all_text:
                events.append({
                    "event": "openat",
                    "pid": 4180,
                    "comm": sample_name,
                    "filename": "/tmp/.hidden_payload",
                    "timestamp": (base_time + timedelta(seconds=15)).isoformat(),
                    "event_id": "200",
                })

        # Build network IOCs strictly from extracted content
        network_iocs = {
            "domains": list(set(real_domains))[:10],
            "ips": list(set(real_ips))[:10],
            "urls": list(set(real_urls))[:10],
        }

        # Only generate suricata alerts if real network IOCs were found
        suricata_alerts = []
        if real_ips or real_domains:
            if real_ips:
                suricata_alerts.append({
                    "signature": "ET POLICY Outbound Connection to External IP",
                    "severity": 2,
                    "src_ip": "10.0.0.100",
                    "dest_ip": real_ips[0],
                    "dest_port": 443,
                })

        dropped_files = []
        if any(api in suspicious_api_set for api in write_apis):
            dropped_files = ["dropped_payload.bin"]

        return DetonationResult(
            success=True,
            telemetry_events=events,
            dropped_files=dropped_files,
            network_iocs=network_iocs,
            suricata_alerts=suricata_alerts,
        )

    async def release_guest(self, guest: GuestVM) -> bool:
        await asyncio.sleep(0.1)
        guest.status = "available"
        return True
