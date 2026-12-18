"""File identification from content (magic bytes + structure), never from the name alone.

Returns a dict:
  family      routing key for analyzers: pe | elf | macho | ole | ooxml | rtf | pdf | script |
              lnk | archive | apk | jar | html | text | image | media | unknown
  label       human description ("PE32+ executable (DLL) x86-64")
  mime        best-guess MIME type
  os          windows | linux | macos | android | any
  arch        x86 | x64 | arm | arm64 | ... | None
  executable  True if this can run on its own (binary, script, LNK, installer)
  subtype     finer detail (dll, exe, sys, docx, xlsm, zip, 7z, ps1, ...)
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from pathlib import PurePath
from typing import Any

PE_MACHINES = {
    0x14C: "x86", 0x8664: "x64", 0x1C0: "arm", 0x1C4: "arm", 0xAA64: "arm64", 0x200: "ia64",
}
ELF_MACHINES = {
    0x03: "x86", 0x3E: "x64", 0x28: "arm", 0xB7: "arm64", 0x08: "mips", 0x14: "ppc", 0x15: "ppc64",
    0xF3: "riscv", 0x2B: "sparc", 0x16: "s390",
}
MACHO_CPUS = {7: "x86", 0x01000007: "x64", 12: "arm", 0x0100000C: "arm64", 18: "ppc"}

SCRIPT_EXTS = {
    "ps1": "powershell", "psm1": "powershell", "psd1": "powershell",
    "js": "javascript", "jse": "javascript", "mjs": "javascript",
    "vbs": "vbscript", "vbe": "vbscript", "wsf": "wsf", "hta": "hta",
    "bat": "batch", "cmd": "batch", "sh": "shell", "bash": "shell", "zsh": "shell",
    "py": "python", "pl": "perl", "rb": "ruby", "php": "php", "applescript": "applescript",
}

TEXT_EXTS = {
    "txt", "md", "csv", "log", "json", "yaml", "yml", "xml", "ini", "conf", "cfg", "toml", "rst", "sql",
}

EXECUTABLE_EXTS = {
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "elf", "so", "bin", "dylib",
    "app", "apk", "jar", "lnk", "hta", *SCRIPT_EXTS.keys(),
}
BENIGN_LOOKING_EXTS = {
    "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "bmp",
    "mp3", "mp4", "wav", "avi", "mov", "csv", "log", "md", "rtf", "zip", "html", "htm", "json",
}


def _ext(filename: str) -> str:
    return PurePath(filename).suffix.lower().lstrip(".") if filename else ""


def _result(family: str, label: str, mime: str, os: str = "any", arch: str | None = None,
            executable: bool = False, subtype: str = "") -> dict[str, Any]:
    return {
        "family": family, "label": label, "mime": mime, "os": os, "arch": arch,
        "executable": executable, "subtype": subtype or family,
    }


def _identify_pe(data: bytes) -> dict[str, Any] | None:
    if len(data) < 0x40:
        return None
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return _result("unknown", "MS-DOS executable (no PE header)", "application/x-dosexec",
                       os="windows", executable=True, subtype="mz")
    machine, _nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    bits = "PE32+" if magic == 0x20B else "PE32"
    arch = PE_MACHINES.get(machine, hex(machine))
    is_dll = bool(chars & 0x2000)
    subsystem = 0
    try:
        sub_off = opt_off + 68
        subsystem = struct.unpack_from("<H", data, sub_off)[0]
    except struct.error:
        pass
    subtype = "dll" if is_dll else ("sys" if subsystem == 1 else "exe")
    # .NET: CLR runtime header data directory (index 14)
    is_dotnet = False
    try:
        dd_off = opt_off + (112 if magic == 0x20B else 96)
        clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
        is_dotnet = clr_rva != 0 and clr_size != 0
    except struct.error:
        pass
    kind = {"dll": "DLL", "sys": "driver", "exe": "executable"}[subtype]
    sub_name = {1: "native", 2: "GUI", 3: "console", 10: "EFI", 11: "EFI", 12: "EFI"}.get(subsystem, "")
    label = f"{bits} {kind}{' (' + sub_name + ')' if sub_name else ''} {arch}"
    if is_dotnet:
        label += " .NET assembly"
    r = _result("pe", label, "application/vnd.microsoft.portable-executable", os="windows", arch=arch,
                executable=True, subtype=subtype)
    r["dotnet"] = is_dotnet
    r["bits"] = 64 if magic == 0x20B else 32
    return r


def _identify_zip(data: bytes, ext: str) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            encrypted = any(i.flag_bits & 0x1 for i in zf.infolist())
    except Exception:
        return _result("archive", "ZIP archive (corrupt or unsupported)", "application/zip", subtype="zip")
    lower = [n.lower() for n in names]
    if "[content_types].xml" in lower:
        has_macros = any(n.endswith("vbaproject.bin") for n in lower)
        if any(n.startswith("word/") for n in lower):
            sub, label = ("docm" if has_macros else "docx"), "Word document (OOXML)"
        elif any(n.startswith("xl/") for n in lower):
            sub, label = ("xlsm" if has_macros else "xlsx"), "Excel workbook (OOXML)"
        elif any(n.startswith("ppt/") for n in lower):
            sub, label = ("pptm" if has_macros else "pptx"), "PowerPoint presentation (OOXML)"
        else:
            sub, label = "ooxml", "Office Open XML document"
        if has_macros:
            label += " with VBA macros"
        r = _result("ooxml", label, "application/vnd.openxmlformats-officedocument", os="windows", subtype=sub)
        r["macros"] = has_macros
        return r
    if "androidmanifest.xml" in lower and any(n.endswith(".dex") for n in lower):
        return _result("apk", "Android application package (APK)", "application/vnd.android.package-archive",
                       os="android", executable=True, subtype="apk")
    if "meta-inf/manifest.mf" in lower and any(n.endswith(".class") for n in lower):
        return _result("jar", "Java archive (JAR)", "application/java-archive", executable=True, subtype="jar")
    label = "ZIP archive" + (" (encrypted)" if encrypted else "")
    r = _result("archive", label, "application/zip", subtype="zip")
    r["encrypted"] = encrypted
    return r


_SHEBANG = re.compile(rb"^#!\s*(\S+)(?:\s+(\S+))?")


def _identify_text(data: bytes, ext: str) -> dict[str, Any] | None:
    head = data[:4096]
    # Strip UTF-8 / UTF-16 BOMs for the text check.
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        try:
            head = head.decode("utf-16").encode("utf-8", "ignore")
        except Exception:
            return None
    elif head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if not head:
        return _result("text", "Empty file", "text/plain", subtype="empty")
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13)) + sum(1 for b in head if b >= 0x80)
    if printable / len(head) < 0.95 or b"\x00" in head:
        return None

    m = _SHEBANG.match(head)
    if m:
        interp = PurePath(m.group(1).decode("latin-1")).name
        if interp == "env" and m.group(2):
            interp = m.group(2).decode("latin-1")
        lang = {"sh": "shell", "bash": "shell", "zsh": "shell", "dash": "shell", "python": "python",
                "python3": "python", "perl": "perl", "ruby": "ruby", "node": "javascript", "php": "php"}
        lang_name = lang.get(interp, interp)
        return _result("script", f"{lang_name} script (shebang)", "text/x-script", os="linux",
                       executable=True, subtype=lang_name)

    if ext in SCRIPT_EXTS:
        lang = SCRIPT_EXTS[ext]
        os_ = "windows" if lang in {"powershell", "vbscript", "batch", "wsf", "hta", "javascript"} else "linux"
        if lang == "javascript":
            os_ = "any"
        return _result("script", f"{lang} script", "text/x-script", os=os_, executable=True, subtype=lang)

    low = head.lower()
    # Content sniffing for scripts that arrived without a telling extension.
    if re.search(rb"<\s*(html|!doctype html|script|body|head)\b", low):
        if b"<hta:application" in low:
            return _result("script", "HTML application (HTA)", "application/hta", os="windows",
                           executable=True, subtype="hta")
        return _result("html", "HTML document", "text/html", subtype="html")
    if re.search(rb"\b(invoke-expression|iex\s*\(|new-object\s+net\.webclient|\$env:|-encodedcommand|"
                 rb"set-executionpolicy|\[system\.convert\]::frombase64string)", low):
        return _result("script", "PowerShell script (content)", "text/x-powershell", os="windows",
                       executable=True, subtype="powershell")
    if re.search(rb"\b(createobject\s*\(|wscript\.shell|dim\s+\w+|sub\s+\w+\s*\(|end\s+sub)\b", low):
        return _result("script", "VBScript (content)", "text/vbscript", os="windows", executable=True,
                       subtype="vbscript")
    if re.search(rb"^\s*@?echo\s+off|^\s*(set|goto|call)\s+\S", low, re.M) and ext not in TEXT_EXTS:
        return _result("script", "Batch script (content)", "text/x-bat", os="windows", executable=True,
                       subtype="batch")
    if head.startswith(b"{\\rtf"):
        return _result("rtf", "Rich Text Format document", "application/rtf", os="windows", subtype="rtf")
    if head.lstrip().startswith((b"{", b"[")) and ext in {"json", ""}:
        return _result("text", "JSON data", "application/json", subtype="json")
    return _result("text", "Text document", "text/plain", subtype=ext or "text")


def identify(data: bytes, filename: str = "") -> dict[str, Any]:
    ext = _ext(filename)
    h = data[:64]

    if h[:2] == b"MZ":
        r = _identify_pe(data)
        if r:
            return r
    if h[:4] == b"\x7fELF":
        cls = "64-bit" if len(h) > 4 and h[4] == 2 else "32-bit"
        endian = "<" if len(h) > 5 and h[5] == 1 else ">"
        etype, machine = struct.unpack_from(endian + "HH", data, 16) if len(data) >= 20 else (0, 0)
        kind = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core dump"}.get(etype, "object")
        arch = ELF_MACHINES.get(machine, hex(machine))
        return _result("elf", f"ELF {cls} {kind} {arch}", "application/x-elf", os="linux", arch=arch,
                       executable=etype in (2, 3), subtype={3: "so", 1: "o"}.get(etype, "exe"))
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        le = h[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        cpu = struct.unpack_from("<I" if le else ">I", data, 4)[0]
        arch = MACHO_CPUS.get(cpu, hex(cpu))
        return _result("macho", f"Mach-O binary {arch}", "application/x-mach-binary", os="macos", arch=arch,
                       executable=True, subtype="macho")
    if h[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8 and struct.unpack_from(">I", data, 4)[0] < 32:
        return _result("macho", "Mach-O universal binary", "application/x-mach-binary", os="macos",
                       executable=True, subtype="fat")
    if h[:4] == b"\xca\xfe\xba\xbe":
        return _result("jar", "Java class file", "application/java-vm", executable=True, subtype="class")
    if h[:4] == b"dex\n":
        return _result("apk", "Android DEX bytecode", "application/x-dex", os="android", executable=True,
                       subtype="dex")
    if h[:4] == b"PK\x03\x04" or h[:4] == b"PK\x05\x06":
        return _identify_zip(data, ext)
    if h[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        sub = {"doc": "doc", "xls": "xls", "ppt": "ppt", "msi": "msi", "msg": "msg"}.get(ext, "ole")
        try:
            import olefile
            ole = olefile.OleFileIO(io.BytesIO(data))
            streams = ["/".join(s).lower() for s in ole.listdir()]
            ole.close()
            if any(s.startswith("worddocument") for s in streams):
                sub = "doc"
            elif any(s.startswith("workbook") or s.startswith("book") for s in streams):
                sub = "xls"
            elif any(s.startswith("powerpoint document") for s in streams):
                sub = "ppt"
            elif any("__substg1.0_" in s for s in streams):
                sub = "msg"
        except Exception:
            pass
        label = {"doc": "Word 97-2003 document", "xls": "Excel 97-2003 workbook",
                 "ppt": "PowerPoint 97-2003 presentation", "msi": "Windows Installer package (MSI)",
                 "msg": "Outlook message"}.get(sub, "OLE2 compound document")
        return _result("ole", label, "application/x-ole-storage", os="windows", executable=sub == "msi",
                       subtype=sub)
    if h[:5] == b"%PDF-" or b"%PDF-" in data[:1024]:
        return _result("pdf", "PDF document", "application/pdf", subtype="pdf")
    if h[:20] == b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F":
        return _result("lnk", "Windows shortcut (LNK)", "application/x-ms-shortcut", os="windows",
                       executable=True, subtype="lnk")
    if h[:6] == b"7z\xbc\xaf\x27\x1c":
        return _result("archive", "7-Zip archive", "application/x-7z-compressed", subtype="7z")
    if h[:7] == b"Rar!\x1a\x07\x00" or h[:8] == b"Rar!\x1a\x07\x01\x00":
        return _result("archive", "RAR archive", "application/vnd.rar", subtype="rar")
    if h[:2] == b"\x1f\x8b":
        return _result("archive", "gzip compressed data", "application/gzip", subtype="gz")
    if h[:3] == b"BZh":
        return _result("archive", "bzip2 compressed data", "application/x-bzip2", subtype="bz2")
    if h[:6] == b"\xfd7zXZ\x00":
        return _result("archive", "xz compressed data", "application/x-xz", subtype="xz")
    if h[:4] == b"MSCF":
        return _result("archive", "Microsoft Cabinet archive", "application/vnd.ms-cab-compressed", os="windows",
                       subtype="cab")
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return _result("archive", "ISO 9660 disk image", "application/x-iso9660-image", subtype="iso")
    if len(data) > 262 and data[257:262] == b"ustar":
        return _result("archive", "tar archive", "application/x-tar", subtype="tar")
    if h[:8] == b"\x89PNG\r\n\x1a\n":
        return _result("image", "PNG image", "image/png", subtype="png")
    if h[:3] == b"\xff\xd8\xff":
        return _result("image", "JPEG image", "image/jpeg", subtype="jpg")
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return _result("image", "GIF image", "image/gif", subtype="gif")
    if h[:2] == b"BM" and len(data) > 14:
        return _result("image", "BMP image", "image/bmp", subtype="bmp")
    if h[:4] == b"RIFF" and h[8:12] in (b"WAVE", b"AVI ", b"WEBP"):
        return _result("media", f"RIFF {h[8:12].decode().strip()} media", "application/octet-stream",
                       subtype=h[8:12].decode().strip().lower())
    if h[4:8] == b"ftyp":
        return _result("media", "MP4/QuickTime media", "video/mp4", subtype="mp4")
    if h[:3] == b"ID3" or h[:2] == b"\xff\xfb":
        return _result("media", "MP3 audio", "audio/mpeg", subtype="mp3")

    t = _identify_text(data, ext)
    if t:
        return t
    return _result("unknown", "Unrecognized binary data", "application/octet-stream", subtype="bin")


def extension_mismatch(file_type: dict[str, Any], filename: str) -> dict[str, Any] | None:
    """Detect when the declared extension hides what the content really is (ATT&CK T1036)."""
    ext = _ext(filename)
    if not ext:
        return None
    fam = file_type.get("family")
    sub = file_type.get("subtype")
    binary_exec = fam in {"pe", "elf", "macho"}

    if binary_exec and ext in BENIGN_LOOKING_EXTS:
        return {
            "severity": "critical",
            "detail": f"{file_type['label']} disguised with a .{ext} extension",
        }
    if fam == "pe" and ext in {"elf", "so", "dylib"}:
        return {"severity": "high", "detail": f"Windows PE named as .{ext}"}
    if ext in {"exe", "dll", "scr", "sys", "cpl"} and fam not in {"pe", "unknown"}:
        return {"severity": "medium", "detail": f"Declared .{ext} but content is {file_type['label']}"}
    if fam == "lnk" and ext != "lnk":
        return {"severity": "high", "detail": f"Windows shortcut disguised as .{ext}"}
    if fam == "script" and ext in BENIGN_LOOKING_EXTS - {"html", "htm"} and sub in {"powershell", "vbscript", "hta",
                                                                                      "batch"}:
        return {"severity": "high", "detail": f"{file_type['label']} disguised as .{ext}"}
    return None


def has_double_extension(filename: str) -> str | None:
    """e.g. invoice.pdf.exe — classic lure."""
    parts = PurePath(filename).name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXTS and parts[-2] in BENIGN_LOOKING_EXTS:
        return f".{parts[-2]}.{parts[-1]}"
    # Right-to-left override character used to reverse displayed extension.
    if "\u202e" in filename:
        return "RTLO (U+202E) in filename"
    return None
