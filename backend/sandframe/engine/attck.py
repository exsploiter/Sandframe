"""MITRE ATT&CK mapping built from evidence (every technique lists what produced it)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "data" / "attack.json"
SOURCE_STRENGTH = {"emulation": 3, "intel": 3, "yara": 2, "capa": 2, "static": 1}


@lru_cache(maxsize=1)
def catalog() -> dict[str, Any]:
    try:
        return json.loads(DATA.read_text(encoding="utf-8"))
    except OSError:
        return {"tactics": [], "techniques": {}}


def technique(tid: str) -> dict[str, Any]:
    t = catalog()["techniques"].get(tid)
    if t:
        return t
    parent = catalog()["techniques"].get(tid.split(".")[0])
    if parent:
        return {**parent, "name": parent["name"], "sub": False}
    return {"name": tid, "tactics": [], "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}


def build(evidence: list[dict[str, Any]], capa: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    techs: dict[str, dict[str, Any]] = {}

    def add(tid: str, source: str, title: str, severity: int) -> None:
        if not tid or not tid.startswith("T"):
            return
        info = technique(tid)
        t = techs.setdefault(tid, {
            "id": tid, "name": info["name"], "tactics": info.get("tactics", []), "url": info.get("url"),
            "sources": set(), "evidence": [], "max_severity": 0,
        })
        t["sources"].add(source)
        if title not in t["evidence"] and len(t["evidence"]) < 12:
            t["evidence"].append(title)
        t["max_severity"] = max(t["max_severity"], severity)

    for ev in evidence:
        if ev.get("benign"):
            continue
        for tid in ev.get("attck", []):
            add(tid, ev["source"], ev["title"], ev.get("severity", 0))

    out = []
    for t in techs.values():
        strength = sum(SOURCE_STRENGTH.get(s.split(":")[0], 1) for s in t["sources"])
        conf = "high" if strength >= 4 or t["max_severity"] >= 55 else "medium" if strength >= 2 or \
            t["max_severity"] >= 30 else "low"
        out.append({**t, "sources": sorted(t["sources"]), "confidence": conf})
    out.sort(key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x["confidence"]], -x["max_severity"], x["id"]))
    return out


def tactics_order() -> list[dict[str, Any]]:
    return catalog()["tactics"]
