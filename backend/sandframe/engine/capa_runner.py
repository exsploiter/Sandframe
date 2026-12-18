"""Mandiant capa capability detection (static: vivisect for native code, dnfile for .NET).

capa is run in a subprocess so a hard timeout can stop it; its JSON output is condensed to the
capabilities, their ATT&CK / MBC mappings and a few match addresses.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence

ROOT = Path(__file__).resolve().parents[2]
RULES = Path(os.getenv("SANDFRAME_CAPA_RULES", ROOT / "rules" / "capa"))
SIGS = Path(os.getenv("SANDFRAME_CAPA_SIGS", ROOT / "rules" / "capa-sigs"))

# Namespace prefix → severity of a single capability in that area.
NAMESPACE_SEVERITY: list[tuple[str, int]] = [
    ("host-interaction/process/inject", 45),
    ("load-code/shellcode", 40),
    ("load-code/pe", 8),
    ("load-code/dotnet", 25),
    ("anti-analysis/anti-vm", 30),
    ("anti-analysis/anti-debugging", 10),
    ("anti-analysis/anti-av", 40),
    ("anti-analysis/anti-forensic", 35),
    ("anti-analysis/obfuscation", 20),
    ("anti-analysis/packer", 25),
    ("anti-analysis", 15),
    ("persistence", 35),
    ("collection/keylog", 45),
    ("collection/screenshot", 20),
    ("collection/browser", 50),
    ("collection/credit-card", 50),
    ("collection", 15),
    ("communication/c2", 40),
    ("communication/socket", 8),
    ("communication/http", 8),
    ("communication", 5),
    ("impact/inhibit-system-recovery", 60),
    ("impact/wipe-disk", 60),
    ("impact", 40),
    ("host-interaction/file-system/delete", 5),
    ("host-interaction/service", 15),
    ("host-interaction/registry", 5),
    ("host-interaction/process/create", 3),
    ("host-interaction/driver", 25),
    ("host-interaction/hardware", 5),
    ("host-interaction/firewall", 35),
    ("host-interaction/user", 15),
    ("host-interaction", 3),
    ("data-manipulation/encryption", 8),
    ("data-manipulation/encoding", 5),
    ("data-manipulation", 3),
    ("executable", 3),
    ("linking/runtime-linking", 8),
    ("targeting", 10),
    ("nursery", 5),
    ("internal", 0),
]

CREDENTIAL_NAMES = ("steal", "credential", "password", "cookie", "keylog", "lsass")
INJECTION_NAMES = ("inject", "reflective", "hollow", "shellcode", "load pe from memory", "manual map")


def _severity(namespace: str, name: str) -> int:
    ns = namespace or ""
    low = name.lower()
    sev = next((s for prefix, s in NAMESPACE_SEVERITY if ns.startswith(prefix)), 5)
    if any(k in low for k in CREDENTIAL_NAMES):
        sev = max(sev, 40)
    if any(k in low for k in INJECTION_NAMES):
        sev = max(sev, 45)
    return sev


def available() -> bool:
    return RULES.exists() and any(RULES.rglob("*.yml"))


def run(ctx: AnalysisContext, timeout: int) -> dict[str, Any]:
    if not available():
        return {"status": "unavailable", "reason": "capa rules not installed"}
    is_dotnet = bool(ctx.file_type.get("dotnet"))
    fmt = "dotnet" if is_dotnet else "auto"
    with tempfile.TemporaryDirectory() as td:
        sample = Path(td) / "sample.bin"
        sample.write_bytes(ctx.data)
        cmd = [sys.executable, "-m", "capa.main", "-q", "-j", "-r", str(RULES), "-f", fmt]
        if SIGS.exists() and not is_dotnet:
            cmd += ["-s", str(SIGS)]
        cmd.append(str(sample))
        env = dict(os.environ)
        env.setdefault("CAPA_CACHE_DIR", str(Path(tempfile.gettempdir()) / "capa-cache"))
        env["XDG_CACHE_HOME"] = str(Path(tempfile.gettempdir()) / "xdg-cache")
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "reason": f"capa did not finish within {timeout}s"}
        if proc.returncode != 0 or not proc.stdout.strip():
            err = proc.stderr.decode("utf-8", "ignore").strip().splitlines()
            return {"status": "error", "reason": (err[-1] if err else f"exit {proc.returncode}")[:300]}
        try:
            doc = json.loads(proc.stdout)
        except json.JSONDecodeError as e:
            return {"status": "error", "reason": f"bad capa JSON: {e}"}
    return summarize(ctx, doc)


def summarize(ctx: AnalysisContext, doc: dict[str, Any]) -> dict[str, Any]:
    caps = []
    for name, r in doc.get("rules", {}).items():
        m = r.get("meta", {})
        if m.get("lib") or m.get("is_subscope_rule"):
            continue
        matches = r.get("matches", [])
        addrs = []
        for entry in matches[:5]:
            addr = entry[0] if isinstance(entry, list) and entry else None
            if isinstance(addr, dict) and "value" in addr:
                v = addr["value"]
                addrs.append(hex(v) if isinstance(v, int) else str(v))
        attack = [{"id": a.get("id"), "tactic": a.get("tactic"), "technique": a.get("technique"),
                   "subtechnique": a.get("subtechnique")} for a in m.get("attack", [])]
        mbc = [{"id": b.get("id"), "objective": b.get("objective"), "behavior": b.get("behavior"),
                "method": b.get("method")} for b in m.get("mbc", [])]
        caps.append({
            "name": m.get("name", name),
            "namespace": m.get("namespace", ""),
            "attack": attack,
            "mbc": mbc,
            "matches": len(matches),
            "addresses": addrs,
            "severity": _severity(m.get("namespace", ""), m.get("name", name)),
            "description": m.get("description", "")[:300],
        })
    caps.sort(key=lambda c: (-c["severity"], c["namespace"], c["name"]))
    for c in caps:
        if c["severity"] >= 8:
            ctx.add(Evidence("capa", f"capa:{c['name']}", f"capa: {c['name']}", c["namespace"], c["severity"],
                             [a["id"] for a in c["attack"] if a.get("id")]))
    meta = doc.get("meta", {}).get("analysis", {})
    return {
        "status": "ok",
        "version": doc.get("meta", {}).get("version"),
        "format": meta.get("format"),
        "arch": meta.get("arch"),
        "os": meta.get("os"),
        "extractor": meta.get("extractor"),
        "capabilities": caps,
        "namespaces": sorted({c["namespace"].split("/")[0] for c in caps if c["namespace"]}),
    }
