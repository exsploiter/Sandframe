"""ELF and Mach-O analysis (LIEF)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence
from sandframe.engine.hashing import entropy_fast

ELF_SUSPICIOUS_SYMBOLS: dict[str, tuple[str, int, list[str]]] = {
    "ptrace": ("ptrace (anti-debug or process injection)", 15, ["T1055.008", "T1622"]),
    "process_vm_writev": ("Writes another process's memory", 35, ["T1055"]),
    "memfd_create": ("Fileless execution via memfd_create", 35, ["T1620"]),
    "fexecve": ("Executes from a file descriptor", 20, ["T1620"]),
    "execve": ("Executes programs", 2, ["T1059.004"]),
    "system": ("Runs shell commands via system()", 5, ["T1059.004"]),
    "popen": ("Runs shell commands via popen()", 5, ["T1059.004"]),
    "prctl": ("prctl (process renaming / hiding)", 5, ["T1036"]),
    "setsid": ("Daemonizes (setsid)", 3, []),
    "dlopen": ("Loads libraries at runtime", 3, ["T1129"]),
    "inotify_add_watch": ("Watches the filesystem", 3, []),
    "init_module": ("Loads a kernel module", 45, ["T1547.006"]),
    "finit_module": ("Loads a kernel module", 45, ["T1547.006"]),
    "unlink": ("Deletes files", 1, []),
    "getdents64": ("Directory listing (rootkits hook this)", 5, ["T1014"]),
    "readdir": ("Directory listing", 1, ["T1083"]),
    "socket": ("Network sockets", 2, ["T1071"]),
    "connect": ("Outbound connections", 2, ["T1071"]),
    "bind": ("Listens for connections", 5, ["T1571"]),
    "SSL_connect": ("TLS client", 2, ["T1573"]),
}


def _sections(binary) -> list[dict[str, Any]]:
    out = []
    for s in list(binary.sections)[:80]:
        try:
            content = bytes(s.content)
        except Exception:
            content = b""
        out.append({
            "name": s.name,
            "size": s.size,
            "entropy": round(entropy_fast(content), 3) if content else 0.0,
            "md5": hashlib.md5(content).hexdigest() if content else None,
        })
    return out


def analyze_elf(ctx: AnalysisContext) -> dict[str, Any]:
    try:
        import lief
        lief.logging.disable()
    except ImportError:
        return {"error": "lief not installed"}
    binary = lief.ELF.parse(list(ctx.data))
    if binary is None:
        ctx.add(Evidence("static", "elf_malformed", "Malformed ELF header", "", 20, ["T1027"]))
        return {"error": "ELF parse failed"}

    hdr = binary.header
    dyn_syms = [s.name for s in binary.dynamic_symbols if s.name]
    imported = sorted({s.name for s in binary.imported_symbols if s.name})
    exported = sorted({s.name for s in binary.exported_symbols if s.name})[:300]
    libs = list(binary.libraries)
    interp = binary.interpreter if binary.has_interpreter else None
    sections = _sections(binary)
    out: dict[str, Any] = {
        "header": {
            "class": str(hdr.identity_class).split(".")[-1],
            "machine": str(hdr.machine_type).split(".")[-1],
            "type": str(hdr.file_type).split(".")[-1],
            "entry_point": hex(hdr.entrypoint),
            "os_abi": str(hdr.identity_os_abi).split(".")[-1],
        },
        "interpreter": interp,
        "libraries": libs,
        "static": not libs and not interp,
        "stripped": not any(True for _ in binary.symtab_symbols) if hasattr(binary, "symtab_symbols") else None,
        "pie": binary.is_pie,
        "nx": binary.has_nx,
        "sections": sections,
        "segments": [{"type": str(s.type).split(".")[-1], "flags": str(s.flags).split(".")[-1],
                      "size": s.physical_size} for s in list(binary.segments)[:40]],
        "imported_symbols": imported[:400],
        "exported_symbols": exported,
        "import_count": len(imported),
    }
    try:
        out["build_id"] = next((bytes(n.description).hex() for n in binary.notes
                                if str(n.type).endswith("BUILD_ID")), None)
    except Exception:
        out["build_id"] = None

    data = ctx.data
    packers = []
    if b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data:
        packers.append("UPX")
    if not sections and len(data) > 4096:
        packers.append("No section headers (stripped/packed)")
    out["packers"] = packers
    out["toolchain"] = sorted({label for rx, label in (
        (rb"Go build ID: \"|runtime\.gopanic", "Go"), (rb"/rustc/[0-9a-f]{40}", "Rust"),
        (rb"GCC: \(", "GCC"), (rb"clang version", "Clang"), (rb"PyInstaller|_MEIPASS", "PyInstaller"),
    ) if re.search(rx, data[:20_000_000])})

    # Evidence
    if "UPX" in packers:
        ctx.add(Evidence("static", "packer", "Packed with UPX", "UPX signature in header", 30, ["T1027.002"]))
    elif packers:
        ctx.add(Evidence("static", "elf_no_sections", "ELF without section headers",
                         "Section table stripped — common in packed/malicious ELF", 20, ["T1027"]))
    names = set(imported) | set(dyn_syms)
    for sym, (title, sev, attck) in ELF_SUSPICIOUS_SYMBOLS.items():
        if sym in names and sev >= 15:
            ctx.add(Evidence("static", f"elf_{sym}", title, f"imports {sym}", sev, attck))
    if out["static"] and out["header"]["type"] == "EXEC" and len(data) < 3_000_000 and not out["toolchain"]:
        ctx.add(Evidence("static", "elf_static_small", "Small statically-linked ELF",
                         "Common for IoT botnets / droppers", 10, []))
    hi = [s for s in sections if s["entropy"] > 7.3 and s["size"] > 2048]
    if hi and not packers:
        ctx.add(Evidence("static", "high_entropy_code", "High-entropy ELF section",
                         ", ".join(f"{s['name']} ({s['entropy']})" for s in hi[:4]), 20, ["T1027"]))
    return out


def analyze_macho(ctx: AnalysisContext) -> dict[str, Any]:
    try:
        import lief
        lief.logging.disable()
    except ImportError:
        return {"error": "lief not installed"}
    fat = lief.MachO.parse(list(ctx.data))
    if fat is None or fat.size == 0:
        ctx.add(Evidence("static", "macho_malformed", "Malformed Mach-O", "", 20, ["T1027"]))
        return {"error": "Mach-O parse failed"}
    slices = []
    for binary in fat:
        h = binary.header
        imported = sorted({s.name for s in binary.imported_symbols if s.name})
        sig = None
        try:
            sig = {"present": binary.has_code_signature}
        except Exception:
            pass
        slices.append({
            "cpu": str(h.cpu_type).split(".")[-1],
            "file_type": str(h.file_type).split(".")[-1],
            "libraries": [lib.name for lib in binary.libraries][:80],
            "imported_symbols": imported[:400],
            "sections": _sections(binary),
            "code_signature": sig,
            "entitlements": None,
            "pie": binary.is_pie,
        })
    out = {"slices": slices}
    names = {n for s in slices for n in s["imported_symbols"]}
    if not any(s["code_signature"] and s["code_signature"].get("present") for s in slices):
        ctx.add(Evidence("static", "macho_unsigned", "Mach-O is not code-signed",
                         "Gatekeeper blocks unsigned binaries by default", 10, ["T1553.001"]))
    for sym, title, sev, attck in (
        ("_ptrace", "ptrace (anti-debug)", 15, ["T1622"]),
        ("_task_for_pid", "Gets another process's task port", 30, ["T1055"]),
        ("_NSCreateObjectFileImageFromMemory", "Loads code from memory", 40, ["T1620"]),
        ("_CGEventTapCreate", "Keyboard/mouse event tap", 30, ["T1056.001"]),
        ("_CGWindowListCreateImage", "Screen capture", 15, ["T1113"]),
        ("_SecKeychainFindGenericPassword", "Reads Keychain passwords", 35, ["T1555.001"]),
        ("_AuthorizationExecuteWithPrivileges", "Requests root via deprecated API", 30, ["T1548.004"]),
    ):
        if sym in names:
            ctx.add(Evidence("static", f"macho{sym}", title, f"imports {sym}", sev, attck))
    return out
