"""File type detection via magic bytes."""

import struct
from pathlib import Path
from typing import Optional

# Magic byte signatures → (file_type, target_os)
SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"MZ", "pe", "windows"),
    (b"\x7fELF", "elf", "linux"),
    (b"PK\x03\x04", "zip_archive", "windows"),  # could be either
    (b"\xd0\xcf\x11\xe0", "ole_document", "windows"),  # OLE2 (doc, xls, etc.)
    (b"%PDF", "pdf", "windows"),
    (b"#!", "script", "linux"),
]


def detect_file_type(file_path: Path) -> tuple[str, str]:
    """Return (file_type, suggested_os). Falls back to ('unknown', 'linux')."""
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
    except OSError:
        return ("unknown", "linux")

    for magic, ftype, os_hint in SIGNATURES:
        if header[: len(magic)] == magic:
            # Refine PE type
            if ftype == "pe":
                ftype = _refine_pe(file_path)
            return (ftype, os_hint)

    # Check for text-based scripts
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            first_line = f.readline(256)
        if first_line.startswith("#!"):
            return ("script", "linux")
        # Powershell / batch heuristic
        lower = first_line.lower()
        if any(kw in lower for kw in ["@echo", "powershell", "param(", "function "]):
            return ("script", "windows")
    except Exception:
        pass

    return ("unknown", "linux")


def _refine_pe(file_path: Path) -> str:
    """Distinguish PE32 vs PE32+ by optional header magic."""
    try:
        with open(file_path, "rb") as f:
            f.seek(0x3C)
            pe_offset = struct.unpack("<I", f.read(4))[0]
            f.seek(pe_offset + 24)
            oh_magic = struct.unpack("<H", f.read(2))[0]
            return "pe32_plus" if oh_magic == 0x20B else "pe32"
    except Exception:
        return "pe"
