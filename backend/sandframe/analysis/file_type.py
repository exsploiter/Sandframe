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

    # Check extension first for known documentation and plain text formats
    ext = file_path.suffix.lower().lstrip(".")
    text_extensions = {"md", "txt", "json", "csv", "log", "yaml", "yml", "xml", "rst", "html", "css", "ini", "conf", "sql"}
    if ext in text_extensions:
        return ("text", "linux")

    script_extensions = {"ps1", "psm1", "bat", "cmd", "vbs", "js", "sh", "bash"}
    if ext in script_extensions:
        return ("script", "windows" if ext in {"ps1", "psm1", "bat", "cmd", "vbs"} else "linux")

    # Check for text-based scripts if no binary magic matched
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            first_line = f.readline(256)
        if first_line.startswith("#!"):
            return ("script", "linux")
        elif all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in first_line[:64]) and len(first_line) > 0:
            return ("text", "linux")
    except Exception:
        pass

    return ("unknown", "linux")


def is_detonatable(file_type: str, file_path: Optional[Path] = None, static_meta: Optional[dict] = None) -> bool:
    """Return True only if file is an executable or detonatable payload.
    Plain text, markdown, static documents without macros, and media files are NOT detonatable.
    """
    if file_path:
        ext = file_path.suffix.lower().lstrip(".")
        non_exec_extensions = {
            "md", "txt", "json", "csv", "log", "yaml", "yml", "xml", "rst",
            "html", "css", "ini", "conf", "sql", "png", "jpg", "jpeg", "gif",
            "mp3", "mp4", "wav", "svg", "ico"
        }
        if ext in non_exec_extensions:
            # Only detonatable if magic bytes reveal an executable masquerading as text/media
            if file_type.startswith("pe") or file_type == "elf":
                return True
            return False

        if ext in {"exe", "dll", "sys", "scr", "com", "elf"}:
            return True
        if ext in {"ps1", "bat", "cmd", "vbs", "js", "sh", "bash"}:
            return True

    if file_type.startswith("pe") or file_type == "elf":
        return True

    if file_type == "script":
        return True

    if file_type == "zip_archive":
        # Only detonatable if archive contains nested executables
        if static_meta and static_meta.get("nested_executables"):
            return True
        return False

    return False


def detect_extension_spoofing(file_path: Path, detected_type: str) -> tuple[bool, str]:
    """Detect extension spoofing / type mismatch (PRD v1.1 VR-10 / FR-9)."""
    ext = file_path.suffix.lower().lstrip(".")
    is_spoofed = False
    spoof_detail = ""

    exec_exts = {"exe", "dll", "scr", "com", "sys"}
    if ext in exec_exts and not detected_type.startswith("pe") and detected_type != "elf":
        is_spoofed = True
        spoof_detail = f"EXTENSION SPOOFING: Declared .{ext} but magic bytes indicate {detected_type}"
    elif ext in {"txt", "jpg", "jpeg", "png", "gif", "mp3", "pdf"} and detected_type.startswith("pe"):
        is_spoofed = True
        spoof_detail = f"CRITICAL MASQUERADING: PE executable concealed under benign .{ext} extension"

    return (is_spoofed, spoof_detail)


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
