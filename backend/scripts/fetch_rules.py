"""Download third-party detection content into backend/rules/ (run at build time and locally).

  python scripts/fetch_rules.py            # capa rules + FLIRT signatures (skips if present)
  python scripts/fetch_rules.py --yara     # also refresh the YARA-Forge core package

capa rules/sigs are gitignored and fetched during the Vercel build; the YARA-Forge package is
committed so rule changes are reviewed in git.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
CAPA_VERSION = "10.0.0"
CAPA_RULES_URL = f"https://github.com/mandiant/capa-rules/archive/refs/tags/v{CAPA_VERSION}.zip"
CAPA_SRC_URL = f"https://github.com/mandiant/capa/archive/refs/tags/v{CAPA_VERSION}.zip"
YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"


def _get(url: str) -> bytes:
    r = httpx.get(url, follow_redirects=True, timeout=180)
    r.raise_for_status()
    return r.content


def capa_rules() -> None:
    dest = RULES / "capa"
    if dest.exists() and any(dest.rglob("*.yml")):
        print("capa rules present")
        return
    z = zipfile.ZipFile(io.BytesIO(_get(CAPA_RULES_URL)))
    prefix = f"capa-rules-{CAPA_VERSION}/"
    for name in z.namelist():
        if name.endswith(".yml") and name.startswith(prefix) and "/.github/" not in name:
            out = dest / name[len(prefix):]
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(z.read(name))
    print("capa rules:", sum(1 for _ in dest.rglob("*.yml")))


def capa_sigs() -> None:
    dest = RULES / "capa-sigs"
    if dest.exists() and any(dest.glob("*.sig")):
        print("capa sigs present")
        return
    dest.mkdir(parents=True, exist_ok=True)
    z = zipfile.ZipFile(io.BytesIO(_get(CAPA_SRC_URL)))
    for name in z.namelist():
        if name.startswith(f"capa-{CAPA_VERSION}/sigs/") and name.endswith(".sig"):
            (dest / Path(name).name).write_bytes(z.read(name))
    print("capa sigs:", [p.name for p in dest.glob("*.sig")])


def yara_forge() -> None:
    z = zipfile.ZipFile(io.BytesIO(_get(YARA_FORGE_URL)))
    name = next(n for n in z.namelist() if n.endswith(".yar"))
    (RULES / "yara" / "yara-forge-core.yar").write_bytes(z.read(name))
    print("yara-forge updated")


if __name__ == "__main__":
    capa_rules()
    capa_sigs()
    if "--yara" in sys.argv:
        yara_forge()
