"""YARA scanning with YARA-Forge (community, curated) + Sandframe rules.

Compiling ~5k rules takes a few seconds, so the compiled ruleset is cached on disk (/tmp on
Vercel) keyed by the rule files' mtimes and sizes, and in memory for warm invocations.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence

RULES_DIR = Path(os.getenv("SANDFRAME_YARA_DIR", Path(__file__).resolve().parents[2] / "rules" / "yara"))
_lock = threading.Lock()
_rules = None
_rule_count = 0


def _signature() -> str:
    h = hashlib.sha1()
    for p in sorted(RULES_DIR.glob("*.yar")):
        st = p.stat()
        h.update(f"{p.name}:{st.st_size}:{int(st.st_mtime)}".encode())
    return h.hexdigest()[:16]


def get_rules():
    global _rules, _rule_count
    if _rules is not None:
        return _rules
    with _lock:
        if _rules is not None:
            return _rules
        import yara

        cache = Path(tempfile.gettempdir()) / f"sandframe-yara-{_signature()}.yarc"
        if cache.exists():
            try:
                _rules = yara.load(str(cache))
            except Exception:
                _rules = None
        if _rules is None:
            files = {p.stem: str(p) for p in sorted(RULES_DIR.glob("*.yar"))}
            _rules = yara.compile(filepaths=files)
            try:
                _rules.save(str(cache))
            except Exception:
                pass
        _rule_count = sum(1 for _ in _rules)
        return _rules


def rule_count() -> int:
    get_rules()
    return _rule_count


def _meta(m) -> dict[str, Any]:
    meta = dict(m.meta or {})
    return {k: (v if isinstance(v, (int, float, bool)) else str(v)[:300]) for k, v in meta.items()}


def scan(ctx: AnalysisContext, data: bytes | None = None, label: str = "file") -> list[dict[str, Any]]:
    try:
        rules = get_rules()
    except Exception as e:
        ctx.error("yara", f"rules failed to load: {e}")
        return []
    buf = data if data is not None else ctx.data
    try:
        matches = rules.match(data=buf, timeout=max(5, min(60, int(ctx.remaining() - 30))))
    except Exception as e:
        ctx.error("yara", f"scan failed: {e}")
        return []
    out = []
    for m in matches[:100]:
        meta = _meta(m)
        strings = []
        try:
            for s in m.strings[:8]:
                inst = s.instances[0] if s.instances else None
                if inst is not None:
                    strings.append({"id": s.identifier, "offset": inst.offset,
                                    "data": bytes(inst.matched_data[:80]).decode("latin-1")})
        except Exception:
            pass
        score = meta.get("score")
        try:
            score = int(score) if score is not None else 60
        except (TypeError, ValueError):
            score = 60
        attck = [t.strip() for t in str(meta.get("attck", "")).split(",") if t.strip().startswith("T")]
        entry = {
            "rule": m.rule,
            "namespace": m.namespace,
            "tags": list(m.tags),
            "score": score,
            "description": meta.get("description", ""),
            "author": meta.get("author", ""),
            "reference": meta.get("reference", ""),
            "family": meta.get("family") or meta.get("malware_family") or meta.get("malware") or "",
            "source": "Sandframe" if m.namespace == "sandframe" else "YARA-Forge",
            "repository": meta.get("source_url") or meta.get("repository") or "",
            "license": meta.get("license", ""),
            "attck": attck,
            "strings": strings,
            "scope": label,
        }
        out.append(entry)
        # YARA-Forge scores ~40-100. Scale to severity; generic/hunting rules weigh less.
        sev = score
        low = (m.rule + " " + entry["description"]).lower()
        if any(t in low for t in ("hunting", "susp_", "_susp", "generic", "anomaly", "indicator")):
            sev = min(sev, 45)
        ctx.add(Evidence("yara", f"yara:{m.rule}", f"YARA: {m.rule}",
                         entry["description"] or entry["family"] or "", min(95, sev), attck,
                         family=entry["family"]))
    return out
