"""Behavioral analysis through emulation (Mandiant speakeasy).

The sample's code really runs — instruction by instruction inside a CPU emulator with emulated
Windows APIs — so every API call, file/registry/network operation and unpacked code region in this
section was produced by the sample's own logic. Nothing touches a real OS or network: network
APIs get canned responses, the filesystem and registry are virtual.

Limits worth knowing (and shown in the report): emulated APIs are not a full Windows, so samples
that rely on unsupported APIs or detect the emulator stop early; .NET and scripts are not emulated.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence

MAX_API_EVENTS = 2500

PERSISTENCE_KEYS = [
    (r"\\software\\microsoft\\windows\\currentversion\\run(?:once|services)?(?:\\|$)", "Run key autostart",
     ["T1547.001"], 60),
    (r"\\software\\microsoft\\windows nt\\currentversion\\winlogon", "Winlogon key modification", ["T1547.004"], 60),
    (r"\\system\\currentcontrolset\\services\\", "Service registry key", ["T1543.003"], 45),
    (r"\\image file execution options\\", "IFEO debugger hijack", ["T1546.012"], 65),
    (r"\\software\\classes\\.*\\shell\\open\\command", "File association hijack", ["T1546.001"], 45),
    (r"\\software\\microsoft\\windows\\currentversion\\policies\\explorer\\run", "Policies Run key",
     ["T1547.001"], 60),
    (r"\\environment\\userinitmprlogonscript", "Logon script", ["T1037.001"], 55),
    (r"\\software\\microsoft\\windows defender", "Defender settings modification", ["T1562.001"], 60),
    (r"\\appinit_dlls", "AppInit_DLLs injection", ["T1546.010"], 60),
    (r"\\currentversion\\explorer\\shell folders\\startup", "Startup folder redirection", ["T1547.001"], 50),
]
ANTI_VM_KEYS = re.compile(r"vmware|virtualbox|vbox|qemu|xen|hyper-v|sandboxie|wine|parallels", re.I)

API_BEHAVIORS: dict[str, tuple[str, int, list[str]]] = {
    "isdebuggerpresent": ("Checks for a debugger", 8, ["T1622"]),
    "checkremotedebuggerpresent": ("Checks for a remote debugger", 12, ["T1622"]),
    "outputdebugstring": ("Debugger trick via OutputDebugString", 8, ["T1622"]),
    "urldownloadtofile": ("Downloads a file from a URL", 50, ["T1105"]),
    "internetopenurl": ("Opens a URL", 25, ["T1071.001"]),
    "winhttpsendrequest": ("Sends HTTP requests", 25, ["T1071.001"]),
    "httpsendrequest": ("Sends HTTP requests", 25, ["T1071.001"]),
    "setwindowshookex": ("Installs a Windows hook (keylogging/injection)", 40, ["T1056.001"]),
    "getasynckeystate": ("Polls keyboard state", 30, ["T1056.001"]),
    "createservice": ("Creates a service", 45, ["T1543.003"]),
    "startservice": ("Starts a service", 20, ["T1569.002"]),
    "adjusttokenprivileges": ("Adjusts token privileges", 15, ["T1134"]),
    "createtoolhelp32snapshot": ("Enumerates processes", 8, ["T1057"]),
    "getcomputername": ("Reads the computer name", 3, ["T1082"]),
    "getusername": ("Reads the user name", 3, ["T1033"]),
    "getadaptersinfo": ("Reads network adapter info", 8, ["T1016"]),
    "netuserenum": ("Enumerates user accounts", 20, ["T1087.001"]),
    "cryptencrypt": ("Encrypts data", 10, ["T1486"]),
    "bcryptencrypt": ("Encrypts data", 10, ["T1486"]),
    "cryptunprotectdata": ("Decrypts DPAPI-protected secrets", 40, ["T1555"]),
    "virtualallocex": ("Allocates memory in another process", 35, ["T1055"]),
    "writeprocessmemory": ("Writes another process's memory", 45, ["T1055"]),
    "createremotethread": ("Starts a thread in another process", 55, ["T1055"]),
    "ntunmapviewofsection": ("Unmaps a process image (hollowing)", 55, ["T1055.012"]),
    "setthreadcontext": ("Changes a thread's context", 30, ["T1055"]),
    "queueuserapc": ("Queues APC (injection)", 40, ["T1055.004"]),
    "shellexecute": ("Launches programs via ShellExecute", 15, ["T1106"]),
    "winexec": ("Launches programs via WinExec", 20, ["T1106"]),
    "regdeletekey": ("Deletes registry keys", 5, ["T1112"]),
    "findfirstfile": ("Searches for files", 3, ["T1083"]),
    "getclipboarddata": ("Reads the clipboard", 25, ["T1115"]),
    "bitblt": ("Captures the screen", 20, ["T1113"]),
    "gettickcount": ("Timing checks", 2, ["T1497.003"]),
    "sleep": ("Sleeps", 1, ["T1497.003"]),
    "getsystemfirmwaretable": ("Reads firmware tables (VM detection)", 25, ["T1497.001"]),
    "deviceiocontrol": ("Talks to device drivers", 5, []),
    "createmutex": ("Creates a mutex (single-instance marker)", 2, []),
    "openprocess": ("Opens other processes", 5, ["T1057"]),
    "minidumpwritedump": ("Writes a process memory dump", 55, ["T1003.001"]),
    "lookupprivilegevalue": ("Looks up privileges", 3, ["T1134"]),
    "wnetaddconnection2": ("Connects to network shares", 20, ["T1021.002"]),
    "netshareenum": ("Enumerates network shares", 20, ["T1135"]),
    "getlogicaldrives": ("Enumerates drives", 5, ["T1083"]),
    "systemparametersinfo": ("Changes system parameters (e.g. wallpaper)", 10, ["T1491.001"]),
    "exitwindowsex": ("Shuts down / logs off Windows", 20, ["T1529"]),
    "movefileex": ("Moves/deletes files at reboot", 10, ["T1070.004"]),
}


def _api_key(api_name: str) -> str:
    fn = api_name.split(".", 1)[-1].lower()
    for suffix in ("exa", "exw", "a", "w"):
        base = fn[: -len(suffix)]
        if fn.endswith(suffix) and base in API_BEHAVIORS:
            return base
    if fn.endswith("ex") and fn[:-2] in API_BEHAVIORS:
        return fn[:-2]
    return fn


def can_emulate(ctx: AnalysisContext) -> tuple[bool, str]:
    ft = ctx.file_type
    if ft.get("family") == "pe":
        if ft.get("dotnet"):
            return False, ".NET assemblies run on the CLR, which the emulator does not provide"
        if ft.get("arch") not in ("x86", "x64"):
            return False, f"architecture {ft.get('arch')} is not supported by the emulator"
        return True, ""
    if ft.get("family") == "unknown" and 64 <= len(ctx.data) <= 1_000_000:
        return True, "shellcode"
    return False, f"{ft.get('label', 'this file type')} is not emulated (Windows PE / shellcode only)"


def _artifact(report: dict, ref: str | None, cap: int = 8_000_000) -> bytes | None:
    if not ref:
        return None
    art = (report.get("data") or {}).get(ref)
    if not art:
        return None
    try:
        raw = base64.b64decode(art["data"])
        out = zlib.decompress(raw) if art.get("compression") == "zlib" else raw
        return out[:cap]
    except Exception:
        return None


def _run_worker(data: bytes, mode: str, arch: str, seconds: int) -> tuple[dict | None, str]:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sample.bin"
        p.write_bytes(data)
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "sandframe.engine.emulate_worker", str(p), mode, arch, str(seconds)],
                capture_output=True, timeout=seconds + 25, cwd=str(Path(__file__).resolve().parents[2]),
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )
        except subprocess.TimeoutExpired:
            return None, f"emulator did not stop within {seconds + 25}s"
    if proc.returncode != 0 or not proc.stdout.strip():
        err = proc.stderr.decode("utf-8", "ignore").strip().splitlines()
        tail = next((l for l in reversed(err) if "Stubbed unknown API" not in l), "") if err else ""
        return None, (tail or f"exit code {proc.returncode}")[:400]
    try:
        return json.loads(proc.stdout), ""
    except json.JSONDecodeError as e:
        return None, f"bad emulator output: {e}"


def run(ctx: AnalysisContext, seconds: int) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    """Returns (emulation section, extracted payloads [(label, bytes)] for follow-up scanning)."""
    ok, why = can_emulate(ctx)
    if not ok:
        return {"status": "skipped", "reason": why}, []
    if why == "shellcode":
        report, err = None, ""
        for arch in ("x86", "amd64"):
            r, e = _run_worker(ctx.data, "shellcode", arch, max(10, seconds // 3))
            if r and sum(run.get("api_call_count", 0) for run in r.get("runs", [])) > 0:
                report = r
                break
            err = e or "no API calls — not shellcode"
        if not report:
            return {"status": "skipped", "reason": f"not emulatable as shellcode ({err})"}, []
        mode = "shellcode"
    else:
        report, err = _run_worker(ctx.data, "pe", "", seconds)
        if not report:
            return {"status": "error", "reason": err}, []
        mode = "pe"
    return summarize(ctx, report, mode)


def summarize(ctx: AnalysisContext, rep: dict[str, Any], mode: str) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    apis: list[dict[str, Any]] = []
    api_counter: Counter[str] = Counter()
    processes, files, registry, network, injections, modules, dyn_code, dropped, errors, allocs = (
        [], [], [], [], [], [], [], [], [], [])
    payloads: list[tuple[str, bytes]] = []
    runs_out = []
    texts: list[str] = []

    for run_i, run in enumerate(rep.get("runs", [])):
        runs_out.append({
            "type": run.get("type"), "name": run.get("name"), "start": run.get("start_address"),
            "api_calls": run.get("api_call_count", 0), "return_value": run.get("return_value"),
            "error": (run.get("error") or {}).get("type") if run.get("error") else None,
            "error_detail": ((run.get("error") or {}).get("message") or (run.get("error") or {}).get("api_name")
                             if run.get("error") else None),
        })
        if run.get("error"):
            e = run["error"]
            errors.append({"run": run_i, "type": e.get("type"), "message": e.get("message"), "api": e.get("api_name"),
                           "last_api": e.get("last_api"), "pc": e.get("pc")})
        for ev in run.get("events", []):
            kind = ev.get("event")
            if kind == "api":
                name = ev.get("api_name", "")
                api_counter[name] += 1
                args = [a.get("display", "")[:200] for a in ev.get("args", [])]
                texts.extend(a for a in args if len(a) > 4 and not a.startswith("0x"))
                if len(apis) < MAX_API_EVENTS:
                    apis.append({"seq": (ev.get("pos") or {}).get("seq"), "run": run_i, "api": name, "args": args,
                                 "ret": ev.get("return_value"), "calls": ev.get("calls", 1)})
            elif kind == "process_create":
                processes.append({"path": ev.get("path"), "command_line": ev.get("command_line")})
                texts.append(ev.get("command_line") or "")
            elif kind in ("file_create", "file_open", "file_write", "file_delete", "file_read", "directory_create",
                          "directory_delete"):
                files.append({"op": kind.split("_", 1)[1] if kind.startswith("file") else kind, "path": ev.get("path"),
                              "size": ev.get("size")})
                texts.append(ev.get("path") or "")
            elif kind.startswith("reg_"):
                registry.append({"op": kind[4:], "path": ev.get("path"), "value": ev.get("value_name"),
                                 "size": ev.get("size"),
                                 "data": (_artifact(rep, ev.get("data_ref"), 2000) or b"").decode("utf-16le", "ignore")
                                 .strip("\x00")[:300] if kind == "reg_write_value" else None})
            elif kind.startswith("net_"):
                entry = {"type": kind[4:], "server": ev.get("server") or ev.get("query"), "port": ev.get("port"),
                         "proto": ev.get("proto"), "response": ev.get("response"), "headers": ev.get("headers"),
                         "method": ev.get("method")}
                network.append(entry)
                if entry["headers"]:
                    texts.append(entry["headers"])
            elif kind in ("thread_inject",):
                injections.append({"target": ev.get("path"), "start": ev.get("start_address"), "pid": ev.get("pid")})
            elif kind == "mem_write" and ev.get("pid") and ev.get("pid") != rep.get("pid"):
                injections.append({"target": ev.get("path"), "write_base": ev.get("base"), "size": ev.get("size"),
                                   "pid": ev.get("pid")})
            elif kind == "mem_alloc":
                if "x" in (ev.get("permissions") or "").lower():
                    allocs.append({"base": ev.get("base"), "size": ev.get("size"), "perms": ev.get("permissions"),
                                   "target": ev.get("path")})
            elif kind == "module_load":
                modules.append(ev.get("name") or ev.get("path"))
        for dc in run.get("dynamic_code", []) or []:
            entry = {"region": dc.get("region"), "size": dc.get("size"), "tag": dc.get("tag"), "snapshots": []}
            for c in (dc.get("contents") or [])[:3]:
                blob = _artifact(rep, c.get("data_ref"))
                if blob:
                    sha = hashlib.sha256(blob).hexdigest()
                    entry["snapshots"].append({"sha256": sha, "size": len(blob), "mz": blob[:2] == b"MZ"})
                    if len(payloads) < 6:
                        payloads.append((f"unpacked code @ {dc.get('region')}", blob))
            dyn_code.append(entry)
        for df in run.get("dropped_files", []) or []:
            blob = _artifact(rep, df.get("data_ref"))
            entry = {"path": df.get("path"), "size": df.get("size"),
                     "sha256": hashlib.sha256(blob).hexdigest() if blob else None,
                     "magic": blob[:4].hex() if blob else None}
            dropped.append(entry)
            if blob and len(payloads) < 10:
                payloads.append((f"dropped {df.get('path')}", blob))

    strings_mem = ((rep.get("strings") or {}).get("in_memory") or {})
    decoded = (strings_mem.get("ansi") or [])[:3000] + (strings_mem.get("unicode") or [])[:3000]
    texts.extend(decoded)

    total_calls = sum(r["api_calls"] for r in runs_out)
    section = {
        "status": "ok",
        "engine": "speakeasy",
        "mode": mode,
        "arch": rep.get("arch"),
        "runtime_seconds": rep.get("emulation_total_runtime"),
        "runs": runs_out,
        "api_call_count": total_calls,
        "api_summary": [{"api": k, "count": v} for k, v in api_counter.most_common(80)],
        "api_trace": apis,
        "processes": processes[:100],
        "files": _dedupe(files, ("op", "path"))[:300],
        "registry": _dedupe(registry, ("op", "path", "value"))[:300],
        "network": _dedupe(network, ("type", "server", "port"))[:200],
        "injections": injections[:50],
        "executable_allocations": allocs[:50],
        "modules_loaded": sorted(set(m for m in modules if m))[:100],
        "dynamic_code": dyn_code[:30],
        "dropped_files": dropped[:50],
        "decoded_strings": [s for s in decoded if 6 <= len(s) <= 300][:400],
        "errors": errors[:20],
        "trace_truncated": sum(api_counter.values()) > MAX_API_EVENTS,
    }
    ctx.report.setdefault("_extra_text", []).append("\n".join(texts)[:2_000_000])
    _evidence(ctx, section, api_counter)
    return section, payloads


def _dedupe(items: list[dict], keys: tuple[str, ...]) -> list[dict]:
    seen = set()
    out = []
    for it in items:
        k = tuple(str(it.get(x)) for x in keys)
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _evidence(ctx: AnalysisContext, s: dict[str, Any], apis: Counter[str]) -> None:
    src = "emulation"
    if s["api_call_count"] == 0:
        return
    seen_keys: set[str] = set()
    for api, _n in apis.items():
        key = _api_key(api)
        if key in API_BEHAVIORS and key not in seen_keys:
            seen_keys.add(key)
            title, sev, attck = API_BEHAVIORS[key]
            if sev >= 8:
                ctx.add(Evidence(src, f"emu_api:{key}", f"Called {api.split('.', 1)[-1]}: {title.lower()}",
                                 f"{apis[api]} call(s) during emulation", sev, attck))
    for p in s["processes"][:10]:
        cmd = (p.get("command_line") or p.get("path") or "")
        low = cmd.lower()
        sev = 25
        attck = ["T1106"]
        if any(x in low for x in ("powershell", "pwsh")):
            sev, attck = 50, ["T1059.001"]
        elif "cmd" in low and "/c" in low:
            sev, attck = 40, ["T1059.003"]
        elif any(x in low for x in ("schtasks", "reg add", "sc create", "vssadmin", "bcdedit", "wmic")):
            sev, attck = 55, ["T1059.003"]
        ctx.add(Evidence(src, "emu_process", "Starts a process", cmd[:300], sev, attck))
    for inj in s["injections"][:5]:
        ctx.add(Evidence(src, "emu_injection", "Injects code into another process",
                         f"target {inj.get('target')}", 65, ["T1055"]))
    reg_writes = [r for r in s["registry"] if r["op"] in ("write_value", "create_key")]
    for r in reg_writes:
        path = (r.get("path") or "").lower()
        for rx, title, attck, sev in PERSISTENCE_KEYS:
            if re.search(rx, path):
                ctx.add(Evidence(src, "emu_registry_persistence", title,
                                 f"{r.get('path')}\\{r.get('value') or ''} = {r.get('data') or ''}"[:300], sev, attck))
                break
    vm_reads = [r for r in s["registry"] if ANTI_VM_KEYS.search(r.get("path") or "")]
    vm_files = [f for f in s["files"] if ANTI_VM_KEYS.search(f.get("path") or "")]
    if vm_reads or vm_files:
        what = (vm_reads[0]["path"] if vm_reads else vm_files[0]["path"]) or ""
        ctx.add(Evidence(src, "emu_anti_vm", "Looks for virtual machine artifacts", what[:300], 30, ["T1497.001"]))
    writes = [f for f in s["files"] if f["op"] in ("write", "create")]
    startup = [f for f in writes if "\\startup\\" in (f.get("path") or "").lower()]
    if startup:
        ctx.add(Evidence(src, "emu_startup_file", "Writes into the Startup folder", startup[0]["path"], 60,
                         ["T1547.001"]))
    exe_drops = [f for f in writes if re.search(r"\.(exe|dll|scr|sys|ps1|vbs|bat|cmd|js|hta)$",
                                                (f.get("path") or "").lower())]
    if exe_drops:
        ctx.add(Evidence(src, "emu_drops_executable", f"Writes {len(exe_drops)} executable file(s)",
                         ", ".join(f["path"] for f in exe_drops[:4])[:300], 40, ["T1105"]))
    sys_writes = [f for f in writes if re.search(r"\\windows\\(system32|syswow64)\\", (f.get("path") or "").lower())]
    if sys_writes:
        ctx.add(Evidence(src, "emu_system_write", "Writes into the Windows system directory",
                         sys_writes[0]["path"], 35, ["T1036.005"]))
    deletes = [f for f in s["files"] if f["op"] == "delete"]
    if len(deletes) > 20:
        ctx.add(Evidence(src, "emu_mass_delete", f"Deletes {len(deletes)} files", deletes[0]["path"], 40, ["T1485"]))
    if len(writes) > 50 and apis and any(_api_key(a) in ("cryptencrypt", "bcryptencrypt") for a in apis):
        ctx.add(Evidence(src, "emu_mass_encrypt", "Encrypts and rewrites many files", f"{len(writes)} writes", 70,
                         ["T1486"]))
    net = s["network"]
    if net:
        hosts = sorted({n["server"] for n in net if n.get("server")})
        ctx.add(Evidence(src, "emu_network", f"Network activity to {len(hosts)} host(s)",
                         ", ".join(hosts[:6])[:300], 25, ["T1071"]))
    if s["dynamic_code"]:
        mz = any(snap.get("mz") for d in s["dynamic_code"] for snap in d["snapshots"])
        ctx.add(Evidence(src, "emu_dynamic_code",
                         "Runs code it unpacked into memory" + (" (a full PE image)" if mz else ""),
                         f"{len(s['dynamic_code'])} dynamic code region(s)", 45 if mz else 35, ["T1027.002", "T1620"]))
    if s["executable_allocations"] and not s["dynamic_code"]:
        ctx.add(Evidence(src, "emu_rwx_alloc", "Allocates executable memory",
                         f"{len(s['executable_allocations'])} allocation(s)", 15, ["T1620"]))
    if s["dropped_files"]:
        ctx.add(Evidence(src, "emu_dropped", f"Dropped {len(s['dropped_files'])} file(s)",
                         ", ".join(d["path"] for d in s["dropped_files"][:4])[:300], 20, ["T1105"]))
