"""Refresh bundled reference data. Run manually; outputs are committed.

  python scripts/fetch_data.py

- sandframe/data/tlds.txt        IANA top-level domains (for IOC extraction)
- sandframe/data/attack.json     compact MITRE ATT&CK Enterprise catalog {id: {name, tactics, url}}
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

DATA = Path(__file__).resolve().parent.parent / "sandframe" / "data"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"


def tlds() -> None:
    text = httpx.get(TLD_URL, timeout=60).text
    items = sorted(line.strip().lower() for line in text.splitlines() if line and not line.startswith("#"))
    (DATA / "tlds.txt").write_text("\n".join(items) + "\n", encoding="utf-8")
    print(f"tlds: {len(items)}")


def attack() -> None:
    bundle = httpx.get(ATTACK_URL, timeout=180, follow_redirects=True).json()
    tactic_order = []
    tactics = {}
    techniques = {}
    for obj in bundle["objects"]:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj["type"] == "x-mitre-tactic":
            short = obj["x_mitre_shortname"]
            ext = next(r for r in obj["external_references"] if r["source_name"] == "mitre-attack")
            tactics[short] = {"id": ext["external_id"], "name": obj["name"], "shortname": short}
        elif obj["type"] == "x-mitre-matrix":
            tactic_order = obj["tactic_refs"]
    id_by_ref = {}
    for obj in bundle["objects"]:
        if obj["type"] == "x-mitre-tactic":
            id_by_ref[obj["id"]] = obj["x_mitre_shortname"]
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj["external_references"] if r["source_name"] == "mitre-attack"), None)
        if not ext:
            continue
        phases = [p["phase_name"] for p in obj.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"]
        techniques[ext["external_id"]] = {
            "name": obj["name"],
            "tactics": phases,
            "url": ext.get("url", ""),
            "sub": bool(obj.get("x_mitre_is_subtechnique")),
        }
    out = {
        "tactics": [tactics[id_by_ref[r]] for r in tactic_order if r in id_by_ref],
        "techniques": techniques,
    }
    (DATA / "attack.json").write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print(f"attack: {len(out['tactics'])} tactics, {len(techniques)} techniques")


if __name__ == "__main__":
    DATA.mkdir(parents=True, exist_ok=True)
    tlds()
    attack()
