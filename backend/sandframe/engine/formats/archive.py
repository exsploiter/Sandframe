"""Archive listing and safe extraction (zip, 7z, gz, bz2, xz, tar, iso, cab listing).

Extraction is bounded: member count, per-member size, total size and compression ratio
(zip-bomb guard). Encrypted archives are tried with the conventional sample passwords
("infected", "malware", "virus") plus one the submitter supplied.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence

MAX_MEMBERS = 25
MAX_MEMBER_SIZE = 40 * 1024 * 1024
MAX_TOTAL = 80 * 1024 * 1024
MAX_RATIO = 200
DEFAULT_PASSWORDS = ["infected", "malware", "virus", "password", "1234"]
EXEC_EXTS = (".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
             ".lnk", ".msi", ".jar", ".iso", ".img", ".vhd", ".vhdx", ".cpl", ".sh", ".elf", ".apk", ".docm", ".xlsm",
             ".one", ".chm", ".url", ".appx", ".msix")


def _zip(ctx: AnalysisContext, data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], dict]:
    listing: list[dict] = []
    members: list[tuple[str, bytes]] = []
    meta: dict[str, Any] = {}
    try:
        import pyzipper  # reads both ZipCrypto and AES-encrypted archives

        zf = pyzipper.AESZipFile(io.BytesIO(data))
    except ImportError:
        zf = zipfile.ZipFile(io.BytesIO(data))
    infos = zf.infolist()
    encrypted = any(i.flag_bits & 0x1 for i in infos)
    meta["encrypted"] = encrypted
    pw_used = None
    if encrypted:
        candidates = ([ctx.options.archive_password] if ctx.options.archive_password else []) + DEFAULT_PASSWORDS
        target = next((i for i in infos if not i.is_dir() and i.flag_bits & 0x1), None)
        for pw in candidates:
            try:
                zf.read(target, pwd=pw.encode())
                pw_used = pw
                break
            except Exception:
                continue
        meta["password_found"] = pw_used
    total = 0
    for i in infos:
        listing.append({"name": i.filename, "size": i.file_size, "compressed": i.compress_size,
                        "encrypted": bool(i.flag_bits & 0x1), "is_dir": i.is_dir(),
                        "modified": "%04d-%02d-%02d %02d:%02d" % i.date_time[:5]})
        if i.is_dir() or len(members) >= MAX_MEMBERS:
            continue
        if i.file_size > MAX_MEMBER_SIZE or total + i.file_size > MAX_TOTAL:
            listing[-1]["skipped"] = "too large"
            continue
        if i.compress_size and i.file_size / max(1, i.compress_size) > MAX_RATIO:
            listing[-1]["skipped"] = "compression ratio (zip bomb guard)"
            meta["zip_bomb_suspect"] = True
            continue
        if i.flag_bits & 0x1 and not pw_used:
            listing[-1]["skipped"] = "encrypted"
            continue
        try:
            blob = zf.read(i, pwd=pw_used.encode() if pw_used else None)
        except Exception as e:
            listing[-1]["skipped"] = f"read error: {e}"[:80]
            continue
        total += len(blob)
        members.append((i.filename, blob))
    return listing, members, meta


def _7z(ctx: AnalysisContext, data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], dict]:
    import py7zr

    listing: list[dict] = []
    members: list[tuple[str, bytes]] = []
    meta: dict[str, Any] = {}
    candidates = [None] + ([ctx.options.archive_password] if ctx.options.archive_password else []) + DEFAULT_PASSWORDS
    last_err = None
    for pw in candidates:
        try:
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r", password=pw) as z:
                meta["encrypted"] = z.needs_password()
                infos = z.list()
                for i in infos:
                    listing.append({"name": i.filename, "size": i.uncompressed, "compressed": i.compressed,
                                    "encrypted": meta["encrypted"], "is_dir": i.is_directory})
                total = sum(i.uncompressed or 0 for i in infos if not i.is_directory)
                if total > MAX_TOTAL:
                    meta["skipped"] = "archive too large to extract"
                    return listing, [], meta
                factory = _MemFactory()
                z.extractall(factory=factory)  # py7zr ≥0.21 in-memory extraction
                for name, blob in factory.files.items():
                    if len(members) < MAX_MEMBERS and len(blob) <= MAX_MEMBER_SIZE:
                        members.append((name, blob))
                if pw:
                    meta["password_found"] = pw
                return listing, members, meta
        except Exception as e:
            last_err = e
            listing = []
            continue
    meta["error"] = f"7z: {last_err}"[:200]
    return listing, members, meta


class _MemFactory:
    """py7zr WriterFactory that keeps files in memory."""

    def __init__(self):
        self.files: dict[str, bytes] = {}

    def create(self, filename: str):
        factory = self

        class W:
            def __init__(self):
                self.buf = io.BytesIO()

            def write(self, b):
                if self.buf.tell() + len(b) <= MAX_MEMBER_SIZE:
                    self.buf.write(b)
                return len(b)

            def read(self, size=-1):
                return b""

            def seek(self, offset, whence=0):
                return self.buf.seek(offset, whence)

            def flush(self):
                pass

            def close(self):
                factory.files[filename] = self.buf.getvalue()

            def size(self):
                return self.buf.tell()

        return W()


def _single(name: str, data: bytes, opener) -> tuple[list[dict], list[tuple[str, bytes]], dict]:
    with opener(io.BytesIO(data)) as f:
        blob = f.read(MAX_MEMBER_SIZE + 1)
    meta = {}
    if len(blob) > MAX_MEMBER_SIZE:
        meta["skipped"] = "decompressed size over limit"
        return [{"name": name, "size": len(blob), "skipped": "too large"}], [], meta
    return [{"name": name, "size": len(blob)}], [(name, blob)], meta


def _tar(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], dict]:
    listing, members = [], []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers()[:500]:
            listing.append({"name": m.name, "size": m.size, "is_dir": m.isdir(), "mode": oct(m.mode)})
            if m.isfile() and len(members) < MAX_MEMBERS and m.size <= MAX_MEMBER_SIZE and total + m.size <= MAX_TOTAL:
                f = tf.extractfile(m)
                if f:
                    blob = f.read()
                    total += len(blob)
                    members.append((m.name, blob))
    return listing, members, {}


def _iso(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]], dict]:
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(data))
    listing, members = [], []
    try:
        facade = iso.get_joliet_facade() if iso.has_joliet() else iso.get_iso9660_facade()
        for dirname, _dirs, files in facade.walk("/"):
            for fname in files:
                path = (dirname.rstrip("/") + "/" + fname)
                rec = facade.get_record(path)
                size = rec.get_data_length()
                listing.append({"name": path.lstrip("/").split(";")[0], "size": size})
                if len(members) < MAX_MEMBERS and size <= MAX_MEMBER_SIZE:
                    buf = io.BytesIO()
                    facade.get_file_from_iso_fp(buf, **({"joliet_path": path} if iso.has_joliet() else
                                                         {"iso_path": path}))
                    members.append((path.lstrip("/").split(";")[0], buf.getvalue()))
    finally:
        iso.close()
    return listing, members, {}


def extract(ctx: AnalysisContext) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    sub = ctx.file_type.get("subtype")
    data = ctx.data
    base = (ctx.filename or "sample").rsplit("/", 1)[-1]
    try:
        if sub in ("zip", "apk", "jar"):
            listing, members, meta = _zip(ctx, data)
        elif sub == "7z":
            listing, members, meta = _7z(ctx, data)
        elif sub == "gz":
            inner = base[:-3] if base.lower().endswith(".gz") else base + ".out"
            listing, members, meta = _single(inner, data, gzip.open)
            if members and len(members[0][1]) > 262 and members[0][1][257:262] == b"ustar":
                listing, members, meta = _tar(members[0][1])
        elif sub == "bz2":
            listing, members, meta = _single(base.removesuffix(".bz2") or "out", data, bz2.open)
        elif sub == "xz":
            listing, members, meta = _single(base.removesuffix(".xz") or "out", data, lzma.open)
        elif sub == "tar":
            listing, members, meta = _tar(data)
        elif sub == "iso":
            listing, members, meta = _iso(data)
        else:
            return {"format": sub, "listing": [], "note": f"{sub} listing/extraction is not supported"}, []
    except Exception as e:
        ctx.error("archive", f"{type(e).__name__}: {e}")
        return {"format": sub, "listing": [], "error": f"{type(e).__name__}: {e}"[:200]}, []

    out = {"format": sub, "listing": listing[:500], "member_count": len(listing), **meta}
    names = [m["name"].lower() for m in listing]
    exec_members = [m["name"] for m in listing if m["name"].lower().endswith(EXEC_EXTS)]
    out["executable_members"] = exec_members[:50]

    if meta.get("encrypted") and exec_members:
        ctx.add(Evidence("static", "encrypted_archive_exec", "Password-protected archive containing executables",
                         ", ".join(exec_members[:5]), 30, ["T1027.013"]))
    elif meta.get("encrypted"):
        ctx.add(Evidence("static", "encrypted_archive", "Password-protected archive",
                         "Hides contents from gateway scanners", 10, ["T1027.013"]))
    if sub == "iso" and exec_members:
        ctx.add(Evidence("static", "iso_exec", "Disk image delivering executables (Mark-of-the-Web bypass)",
                         ", ".join(exec_members[:5]), 35, ["T1553.005"]))
    if len(listing) == 1 and exec_members and sub in ("zip", "7z"):
        ctx.add(Evidence("static", "single_exec_archive", "Archive wraps a single executable",
                         exec_members[0], 10, ["T1204.002"]))
    if meta.get("zip_bomb_suspect"):
        ctx.add(Evidence("static", "zip_bomb", "Extreme compression ratio (zip bomb / scanner evasion)", "", 25,
                         ["T1499"]))
    if any(".." in n or n.startswith("/") for n in names):
        ctx.add(Evidence("static", "path_traversal", "Archive member paths escape the extraction folder",
                         next(n for n in names if ".." in n or n.startswith("/")), 40, ["T1203"]))
    return out, members
