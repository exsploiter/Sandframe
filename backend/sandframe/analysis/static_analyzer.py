"""Static analysis module — PE/ELF parsing, entropy, hashing."""

import hashlib
import json
import math
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from sandframe.analysis.file_type import detect_extension_spoofing, detect_file_type

# ── Authenticode Trusted Publishers (used only as magnitude discriminator) ──────
# NOTE: This list is only consulted AFTER signtool /pa has already returned exit 0.
# It determines suppression magnitude (40 vs 20 pts), NOT whether suppression applies.
TRUSTED_PUBLISHERS: frozenset[str] = frozenset({
    "Microsoft Corporation", "Microsoft Windows", "Microsoft Code Signing PCA",
    "Google LLC", "Apple Inc.", "Mozilla Corporation",
    "Oracle America, Inc.", "Adobe Inc.",
})


# ── Hashing ────────────────────────────────────────────────────────────

B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def compute_ssdeep(data: bytes) -> str:
    """Compute Context Triggered Piecewise Hash (CTPH / SSDEEP)."""
    try:
        import ssdeep
        return ssdeep.hash(data)
    except Exception:
        pass

    if len(data) < 32:
        return "3::"

    block_size = 3
    while block_size * 64 < len(data) and block_size < 3145728:
        block_size *= 2

    def hash_at_block_size(bs: int) -> str:
        roll_h1 = 0
        roll_h2 = 0
        window = [0] * 7
        win_idx = 0
        piece_h = 0x2802
        res = []

        for i, b in enumerate(data):
            old_b = window[win_idx]
            window[win_idx] = b
            win_idx = (win_idx + 1) % 7

            roll_h1 = (roll_h1 + b - old_b) & 0xFFFF
            roll_h2 = (roll_h2 + roll_h1 - (old_b * 7)) & 0xFFFF
            roll = (roll_h1 + (roll_h2 << 16)) & 0xFFFFFFFF

            piece_h = (((piece_h * 16777619) ^ b) & 0xFFFFFFFF)

            if (roll % bs) == (bs - 1) or i == len(data) - 1:
                res.append(B64_CHARS[piece_h % 64])
                piece_h = 0x2802
                if len(res) >= 64:
                    break

        return "".join(res)

    s1 = hash_at_block_size(block_size)
    s2 = hash_at_block_size(block_size * 2)
    return f"{block_size}:{s1}:{s2}"


def compute_hashes(file_path: Path) -> dict[str, str]:
    """Compute MD5, SHA1, SHA256, and SSDEEP of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        data = f.read()
    md5.update(data)
    sha1.update(data)
    sha256.update(data)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "ssdeep": compute_ssdeep(data),
    }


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


# ── Authenticode / Codesign Verification ─────────────────────────────

def _find_signtool_in_sdk() -> str | None:
    """Search common Windows SDK installation paths for signtool.exe."""
    sdk_roots = [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ]
    for root in sdk_roots:
        if not os.path.isdir(root):
            continue
        try:
            for version in sorted(os.listdir(root), reverse=True):
                candidate = os.path.join(root, version, "x64", "signtool.exe")
                if os.path.isfile(candidate):
                    return candidate
        except OSError:
            continue
    return None


def _cn_from_rfc4514(rfc: str) -> str:
    """Extract CN= value from an RFC4514 distinguished name string."""
    for part in rfc.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:].strip()
    return rfc


def verify_authenticode(file_path: Path) -> dict:
    """
    Verify Authenticode signature using signtool.exe.

    SECURITY CONTRACT
    -----------------
    - ``trusted`` is ONLY True when ``signtool verify /pa`` exits with code 0.
    - subject/issuer strings are extracted separately (via the ``cryptography``
      library) for display purposes ONLY and are NEVER used in the trust decision.
    - If signtool is not installed, not found, or times out, trusted=False.
    - Self-signed certs with forged subject strings cannot set trusted=True.
    """
    result: dict[str, Any] = {
        "signed": False,
        "trusted": False,          # Cryptographic chain valid (signtool exit 0 only)
        "subject": "",             # Display only — NOT used for trust decision
        "issuer": "",              # Display only — NOT used for trust decision
        "validation_tool": None,
        "validation_error": None,
    }

    # ── Step 1: Bail-out check via pefile (no trust decision here) ─────────────
    try:
        import pefile
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        )
        has_sig_table = hasattr(pe, "DIRECTORY_ENTRY_SECURITY") and \
                        len(pe.DIRECTORY_ENTRY_SECURITY) > 0
        pe.close()
        if not has_sig_table:
            result["validation_error"] = "No Authenticode WIN_CERTIFICATE table present"
            return result
        result["signed"] = True  # Has a sig table — may or may not chain-validate
    except Exception as e:
        result["validation_error"] = f"pefile bail-out check failed: {e}"
        return result

    # ── Step 2: Cryptographic chain validation ──────────────────────────────
    # THIS IS THE ONLY PATH TO trusted=True.
    # signtool /pa verifies against the system's trusted root CA store.
    signtool_path = shutil.which("signtool") or _find_signtool_in_sdk()
    if not signtool_path:
        result["validation_error"] = (
            "signtool.exe not found — chain validation skipped; trusted remains False"
        )
        return result  # signed=True, trusted stays False

    try:
        proc = subprocess.run(
            [signtool_path, "verify", "/pa", "/q", str(file_path)],
            capture_output=True,
            text=True,
            timeout=15,            # Hard timeout — never stall the pipeline
            creationflags=0x08000000,  # CREATE_NO_WINDOW — Windows only, silently
                                       # ignored on Linux/macOS (flag value = 0)
        )
        result["validation_tool"] = f"signtool verify /pa (exit={proc.returncode})"
        if proc.returncode == 0:
            result["trusted"] = True   # ← The ONLY assignment of trusted=True
        else:
            result["validation_error"] = (
                proc.stderr.strip() or proc.stdout.strip()
                or f"signtool exited {proc.returncode} (chain invalid or cert expired)"
            )
    except subprocess.TimeoutExpired:
        result["validation_error"] = "signtool timed out after 15s"
    except OSError as exc:
        result["validation_error"] = f"signtool execution failed: {exc}"

    # ── Step 3: Extract subject/issuer for DISPLAY ONLY ──────────────────────
    # Analysts want to see who (claims to have) signed it — even for untrusted certs.
    # These strings have ZERO effect on the trust decision.
    try:
        import pefile
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        )
        for sec in getattr(pe, "DIRECTORY_ENTRY_SECURITY", []):
            try:
                cert_data = bytes(sec.Certificate.Data)
                from cryptography.hazmat.primitives.serialization import pkcs7
                certs = pkcs7.load_der_pkcs7_certificates(cert_data)
                if certs:
                    result["subject"] = _cn_from_rfc4514(
                        certs[0].subject.rfc4514_string()
                    )
                    result["issuer"] = _cn_from_rfc4514(
                        certs[0].issuer.rfc4514_string()
                    )
                break  # Only need the first (leaf) cert for display
            except Exception:
                pass   # cryptography lib not installed or parse failed — display blank
        pe.close()
    except Exception:
        pass  # Display fields stay empty — safe to ignore

    return result


# ── PE Analysis ────────────────────────────────────────────────────────

def analyze_pe(file_path: Path) -> dict[str, Any]:
    """Parse PE file headers, sections, imports, entropy, and Authenticode signature."""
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

    # Run Authenticode chain validation (signtool /pa)
    codesign = verify_authenticode(file_path)

    return {
        "type": "pe",
        "machine": hex(pe.FILE_HEADER.Machine) if hasattr(pe, "FILE_HEADER") else None,
        "compile_timestamp": compile_time,
        "has_digital_signature": has_signature,
        "codesign": codesign,   # {signed, trusted, subject, issuer, validation_tool, validation_error}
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
    is_spoofed, spoof_detail = detect_extension_spoofing(file_path, file_type)
    ent = file_entropy(file_path)
    
    # High entropy is normal for archives; only flag packing for binaries/scripts
    is_archive = file_type == "zip_archive"
    packed = ent > 7.2 and not is_archive

    archive_contents = []
    nested_executables = []
    if is_archive:
        import zipfile
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                for info in zf.infolist():
                    archive_contents.append({
                        "filename": info.filename,
                        "file_size": info.file_size,
                        "compress_size": info.compress_size,
                        "is_dir": info.is_dir(),
                    })
                    name_lower = info.filename.lower()
                    if any(name_lower.endswith(ext) for ext in [".exe", ".dll", ".bat", ".ps1", ".scr", ".vbs"]):
                        nested_executables.append(info.filename)
        except Exception:
            pass

    result: dict[str, Any] = {
        "hashes": hashes,
        "file_type": file_type,
        "suggested_os": suggested_os,
        "size_bytes": file_path.stat().st_size,
        "entropy": round(ent, 4),
        "packed_suspected": packed,
        "is_spoofed": is_spoofed,
        "spoof_detail": spoof_detail,
        "archive_contents": archive_contents,
        "nested_executables": nested_executables,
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
