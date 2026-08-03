"""Static analysis module — PE/ELF parsing, entropy, hashing."""

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from sandframe.analysis.file_type import detect_file_type


# ── Hashing ────────────────────────────────────────────────────────────

def compute_hashes(file_path: Path) -> dict[str, str]:
    """Compute MD5, SHA1, SHA256 of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


# ── Entropy ────────────────────────────────────────────────────────────

def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte sequence (0.0–8.0)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq if c > 0)


def file_entropy(file_path: Path) -> float:
    with open(file_path, "rb") as f:
        return shannon_entropy(f.read())


# ── PE Analysis ────────────────────────────────────────────────────────

def analyze_pe(file_path: Path) -> dict[str, Any]:
    """Parse PE file headers, sections, imports, entropy."""
    try:
        import pefile
    except ImportError:
        return {"error": "pefile not installed"}

    try:
        pe = pefile.PE(str(file_path))
    except Exception as e:
        return {"error": f"PE parse failed: {e}"}

    sections = []
    for s in pe.sections:
        name = s.Name.decode("utf-8", errors="replace").rstrip("\x00")
        ent = shannon_entropy(s.get_data())
        sections.append({
            "name": name,
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "entropy": round(ent, 4),
        })

    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace")
            funcs = [imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                     for imp in entry.imports]
            imports[dll] = funcs

    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exports.append(exp.name.decode("utf-8", errors="replace") if exp.name else f"ord_{exp.ordinal}")

    compile_time = None
    try:
        import datetime as dt
        compile_time = dt.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat()
    except Exception:
        pass

    has_signature = hasattr(pe, "DIRECTORY_ENTRY_SECURITY")

    pe.close()
    return {
        "type": "pe",
        "machine": hex(pe.FILE_HEADER.Machine) if hasattr(pe, "FILE_HEADER") else None,
        "compile_timestamp": compile_time,
        "has_digital_signature": has_signature,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "num_imports": sum(len(v) for v in imports.values()),
    }


# ── ELF Analysis ──────────────────────────────────────────────────────

def analyze_elf(file_path: Path) -> dict[str, Any]:
    """Parse ELF file headers, sections, symbols, entropy."""
    try:
        import lief
    except ImportError:
        return {"error": "lief not installed"}

    try:
        binary = lief.parse(str(file_path))
    except Exception as e:
        return {"error": f"ELF parse failed: {e}"}

    if binary is None:
        return {"error": "LIEF returned None"}

    sections = []
    for s in binary.sections:
        data = bytes(s.content) if hasattr(s, "content") else b""
        ent = shannon_entropy(data) if data else 0.0
        sections.append({
            "name": s.name,
            "size": s.size,
            "entropy": round(ent, 4),
        })

    dynamic_symbols = []
    if hasattr(binary, "dynamic_symbols"):
        for sym in binary.dynamic_symbols:
            if sym.name:
                dynamic_symbols.append(sym.name)

    return {
        "type": "elf",
        "machine_type": str(binary.header.machine_type).split(".")[-1] if hasattr(binary.header, "machine_type") else None,
        "sections": sections,
        "dynamic_symbols": dynamic_symbols[:200],  # cap for sanity
        "num_dynamic_symbols": len(dynamic_symbols),
    }


# ── Full Static Analysis ──────────────────────────────────────────────

def run_static_analysis(file_path: Path) -> dict[str, Any]:
    """Run complete static analysis on a file. Returns JSON-serializable dict."""
    hashes = compute_hashes(file_path)
    file_type, suggested_os = detect_file_type(file_path)
    ent = file_entropy(file_path)
    packed = ent > 7.2

    result: dict[str, Any] = {
        "hashes": hashes,
        "file_type": file_type,
        "suggested_os": suggested_os,
        "size_bytes": file_path.stat().st_size,
        "entropy": round(ent, 4),
        "packed_suspected": packed,
        "pe_or_elf_metadata": {},
        "yara_matches": [],
    }

    # PE analysis
    if file_type.startswith("pe"):
        result["pe_or_elf_metadata"] = analyze_pe(file_path)

    # ELF analysis
    elif file_type == "elf":
        result["pe_or_elf_metadata"] = analyze_elf(file_path)

    # YARA scanning (imported lazily)
    try:
        from sandframe.analysis.yara_scanner import scan_with_yara
        result["yara_matches"] = scan_with_yara(file_path)
    except Exception:
        result["yara_matches"] = []

    return result
