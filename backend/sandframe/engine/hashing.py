"""Hashes and byte statistics."""

from __future__ import annotations

import hashlib
import math
from typing import Any


def compute_hashes(data: bytes) -> dict[str, str]:
    out = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
    }
    out["ssdeep"] = ssdeep_hash(data)
    return out


def ssdeep_hash(data: bytes) -> str:
    try:
        import ppdeep  # pure-Python, byte-compatible with the ssdeep C library

        return ppdeep.hash(data)
    except Exception:
        return ""


def ssdeep_compare(a: str, b: str) -> int:
    if not a or not b:
        return 0
    try:
        import ppdeep

        return int(ppdeep.compare(a, b))
    except Exception:
        return 0


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def entropy_fast(data: bytes) -> float:
    """Entropy using bytes.count — much faster than a Python loop on large buffers."""
    if not data:
        return 0.0
    n = len(data)
    ent = 0.0
    for i in range(256):
        c = data.count(i)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def entropy_profile(data: bytes, blocks: int = 64) -> list[float]:
    """Entropy of `blocks` equal slices — drawn as a strip chart in the UI."""
    if not data:
        return []
    size = max(256, len(data) // blocks)
    return [round(entropy_fast(data[i:i + size]), 3) for i in range(0, len(data), size)][:blocks + 1]


def byte_stats(data: bytes) -> dict[str, Any]:
    ent = entropy_fast(data)
    return {
        "entropy": round(ent, 4),
        "entropy_profile": entropy_profile(data),
        "null_ratio": round(data.count(0) / len(data), 4) if data else 0,
        "printable_ratio": round(sum(data.count(c) for c in range(32, 127)) / len(data), 4) if data else 0,
    }
