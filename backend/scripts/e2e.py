"""End-to-end smoke test against a running API (local or deployed).

usage: python scripts/e2e.py <api_base> <file> [--url URL] [--hash SHA256]
Signs in as a Supabase guest, uploads the file to Storage, creates an analysis, drives every
phase through /run (as the browser does), then prints the verdict and checks the exports.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sandframe import settings  # noqa: E402  (loads ../.env)


def guest_token() -> tuple[str, str]:
    r = httpx.post(f"{settings.SUPABASE_URL}/auth/v1/signup", headers={"apikey": settings.SUPABASE_PUBLISHABLE_KEY},
                   json={}, timeout=20)
    r.raise_for_status()
    j = r.json()
    return j["access_token"], j["user"]["id"]


def upload(token: str, uid: str, path: Path) -> str:
    key = f"{uid}/{uuid.uuid4()}/{path.name}"
    r = httpx.post(f"{settings.SUPABASE_URL}/storage/v1/object/samples/{key}",
                   headers={"Authorization": f"Bearer {token}", "apikey": settings.SUPABASE_PUBLISHABLE_KEY,
                            "content-type": "application/octet-stream"}, content=path.read_bytes(), timeout=120)
    r.raise_for_status()
    return key


def drive(api: str, token: str, aid: str) -> None:
    h = {"Authorization": f"Bearer {token}"}
    for _ in range(12):
        with httpx.stream("POST", f"{api}/api/analyses/{aid}/run", headers=h, timeout=320) as r:
            if r.headers.get("content-type", "").startswith("application/json"):
                body = json.loads(r.read())
                if not body.get("pending"):
                    return
                time.sleep(2)
                continue
            for line in r.iter_lines():
                ev = json.loads(line)
                if ev["type"] in ("progress",):
                    print(f"  [{ev['phase']:9}] {ev['progress']:3}% {ev['stage']}: {ev['message']}")
                elif ev["type"] != "heartbeat":
                    print(f"  -- {ev}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("api")
    ap.add_argument("file", nargs="?")
    ap.add_argument("--url")
    ap.add_argument("--hash")
    a = ap.parse_args()
    api = a.api.rstrip("/")
    token, uid = guest_token()
    h = {"Authorization": f"Bearer {token}"}
    print("guest", uid)
    if a.url:
        body = {"kind": "url", "url": a.url}
    elif a.hash:
        body = {"kind": "hash", "hash": a.hash}
    else:
        p = Path(a.file)
        body = {"kind": "file", "storage_path": upload(token, uid, p), "filename": p.name}
    r = httpx.post(f"{api}/api/analyses", headers=h, json=body, timeout=60)
    print(r.status_code, r.text[:300] if r.status_code != 201 else "")
    r.raise_for_status()
    aid = r.json()["id"]
    t0 = time.time()
    drive(api, token, aid)
    res = httpx.get(f"{api}/api/analyses/{aid}", headers=h, timeout=30).json()
    v = res["report"]["verdict"]
    print(f"\n{res['status']} in {time.time() - t0:.0f}s: {v['label'].upper()} {v['score']} ({v['confidence']}) "
          f"family={v.get('family')}  tags={res['tags']}")
    print("  ", v["summary"])
    print("  tasks:", [(t["phase"], t["status"], t["error"]) for t in res["tasks"]])
    print("  coverage:", res["report"].get("coverage"))
    print("  attck:", [t["id"] for t in res["report"].get("attck", [])][:15])
    ai = res.get("ai") or {}
    print("  ai:", ai.get("model"), "|", (ai.get("headline") or ai.get("error") or "")[:200])
    for fmt in ("json", "stix", "misp", "csv", "yara"):
        e = httpx.get(f"{api}/api/analyses/{aid}/export/{fmt}", headers=h, timeout=30)
        print(f"  export {fmt}: {e.status_code} {len(e.content)} bytes")
    print("  stats:", httpx.get(f"{api}/api/stats", headers=h, timeout=30).json()["verdicts"])
    print("  storage_path cleared:", "storage_path" not in res)


if __name__ == "__main__":
    main()
