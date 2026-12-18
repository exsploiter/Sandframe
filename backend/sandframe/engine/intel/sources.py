"""Threat-intelligence lookups by hash and by network indicator.

Every source reports one of: found | not_found | not_configured | error | skipped.
Keys come from the environment; a missing key is shown in the report, never faked.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Awaitable, Callable

import httpx

UA = "Sandframe/2.0 (+https://github.com/exsploiter/Sandframe)"
TIMEOUT = httpx.Timeout(10.0, connect=5.0)

CacheGet = Callable[[str, str], Awaitable[dict | None]]
CacheSet = Callable[[str, str, dict], Awaitable[None]]


def _key(name: str) -> str:
    return os.getenv(name, "").strip()


def _res(source: str, status: str, **kw: Any) -> dict[str, Any]:
    return {"source": source, "status": status, **kw}


async def malwarebazaar(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("MalwareBazaar", "not_configured", note="Set ABUSECH_AUTH_KEY (free at auth.abuse.ch)")
    r = await c.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": sha256},
                     headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok":
        return _res("MalwareBazaar", "not_found", detail=j.get("query_status"))
    d = (j.get("data") or [{}])[0]
    vendor = d.get("vendor_intel") or {}
    return _res(
        "MalwareBazaar", "found", verdict="malicious", family=d.get("signature"),
        tags=d.get("tags") or [], first_seen=d.get("first_seen"), last_seen=d.get("last_seen"),
        file_name=d.get("file_name"), delivery=d.get("delivery_method"), reporter=d.get("reporter"),
        origin_country=d.get("origin_country"), imphash=d.get("imphash"), tlsh=d.get("tlsh"),
        vendors={k: (v.get("verdict") or v.get("detection") or v.get("malware_family") if isinstance(v, dict) else
                     str(v)[:80]) for k, v in list(vendor.items())[:12]},
        link=f"https://bazaar.abuse.ch/sample/{sha256}/",
    )


async def virustotal(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("VT_API_KEY")
    if not key:
        return _res("VirusTotal", "not_configured", note="Set VT_API_KEY (free community key)")
    r = await c.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key})
    if r.status_code == 404:
        return _res("VirusTotal", "not_found")
    if r.status_code == 429:
        return _res("VirusTotal", "error", detail="rate limited")
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    stats = a.get("last_analysis_stats", {})
    mal = stats.get("malicious", 0)
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    ptc = a.get("popular_threat_classification") or {}
    family = (ptc.get("suggested_threat_label") or "")
    engines = sorted(
        ({"engine": k, "result": v.get("result")} for k, v in (a.get("last_analysis_results") or {}).items()
         if v.get("category") == "malicious"), key=lambda e: e["engine"])[:20]
    verdict = "malicious" if mal >= 5 else "suspicious" if mal >= 2 else "clean" if total else "unknown"
    return _res(
        "VirusTotal", "found", verdict=verdict, family=family or None,
        detections={"malicious": mal, "suspicious": stats.get("suspicious", 0), "total": total},
        engines=engines, names=(a.get("names") or [])[:10], tags=(a.get("tags") or [])[:15],
        first_seen=a.get("first_submission_date"), reputation=a.get("reputation"),
        sandbox_verdicts={k: v.get("category") for k, v in (a.get("sandbox_verdicts") or {}).items()},
        sigma=[s.get("rule_title") for s in (a.get("sigma_analysis_results") or [])][:10],
        link=f"https://www.virustotal.com/gui/file/{sha256}",
    )


async def hybrid_analysis(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("HYBRID_ANALYSIS_KEY")
    if not key:
        return _res("Hybrid Analysis", "not_configured", note="Set HYBRID_ANALYSIS_KEY (free account)")
    r = await c.get("https://hybrid-analysis.com/api/v2/search/hash", params={"hash": sha256},
                    headers={"api-key": key, "user-agent": "Falcon Sandbox", "accept": "application/json"})
    if r.status_code in (404, 400):
        return _res("Hybrid Analysis", "not_found")
    r.raise_for_status()
    j = r.json()
    reports = j.get("reports") if isinstance(j, dict) else j
    if not reports:
        return _res("Hybrid Analysis", "not_found")
    best = max(reports, key=lambda x: x.get("threat_score") or 0)
    return _res(
        "Hybrid Analysis", "found", verdict=(best.get("verdict") or "unknown").replace("no specific threat", "clean"),
        family=best.get("vx_family"), threat_score=best.get("threat_score"),
        environment=best.get("environment_description"), tags=best.get("tags") or [],
        link=f"https://hybrid-analysis.com/sample/{sha256}",
    )


async def triage(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("TRIAGE_API_KEY")
    if not key:
        return _res("Triage", "not_configured", note="Set TRIAGE_API_KEY (free researcher account at tria.ge)")
    h = {"Authorization": f"Bearer {key}"}
    r = await c.get("https://tria.ge/api/v0/search", params={"query": f"sha256:{sha256}"}, headers=h)
    r.raise_for_status()
    data = r.json().get("data") or []
    if not data:
        return _res("Triage", "not_found")
    sid = data[0]["id"]
    o = await c.get(f"https://tria.ge/api/v0/samples/{sid}/overview.json", headers=h)
    ov = o.json() if o.status_code == 200 else {}
    an = ov.get("analysis", {})
    score = an.get("score")
    sigs = [{"name": s.get("name"), "score": s.get("score"), "ttp": s.get("ttp") or []}
            for s in (ov.get("signatures") or [])][:30]
    extracted = []
    for e in ov.get("extracted") or []:
        cfg = e.get("config") or {}
        if cfg:
            extracted.append({"family": cfg.get("family"), "c2": (cfg.get("c2") or [])[:10],
                              "botnet": cfg.get("botnet"), "version": cfg.get("version")})
    return _res(
        "Triage", "found", verdict="malicious" if (score or 0) >= 8 else "suspicious" if (score or 0) >= 5 else "clean",
        score=score, family=", ".join(an.get("family") or []) or None, tags=an.get("tags") or [],
        signatures=sigs, malware_config=extracted[:5], link=f"https://tria.ge/{sid}",
    )


async def threatfox_hash(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("ThreatFox", "not_configured", note="Set ABUSECH_AUTH_KEY")
    r = await c.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_hash", "hash": sha256},
                     headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok" or not j.get("data"):
        return _res("ThreatFox", "not_found")
    d = j["data"]
    return _res("ThreatFox", "found", verdict="malicious", family=d[0].get("malware_printable"),
                iocs=[{"ioc": x.get("ioc"), "type": x.get("ioc_type"), "threat": x.get("threat_type")} for x in d[:20]],
                link=f"https://threatfox.abuse.ch/browse.php?search=hash%3A{sha256}")


async def urlhaus_payload(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("URLhaus", "not_configured", note="Set ABUSECH_AUTH_KEY")
    r = await c.post("https://urlhaus-api.abuse.ch/v1/payload/", data={"sha256_hash": sha256},
                     headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok":
        return _res("URLhaus", "not_found")
    return _res("URLhaus", "found", verdict="malicious", family=j.get("signature"),
                first_seen=j.get("firstseen"), urls=[u.get("url") for u in (j.get("urls") or [])][:15],
                link=f"https://urlhaus.abuse.ch/browse.php?search={sha256}")


async def circl_hashlookup(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    r = await c.get(f"https://hashlookup.circl.lu/lookup/sha256/{sha256}", headers={"accept": "application/json"})
    if r.status_code == 404:
        return _res("CIRCL hashlookup", "not_found")
    r.raise_for_status()
    j = r.json()
    trust = j.get("hashlookup:trust")
    return _res("CIRCL hashlookup", "found", verdict="known" if (trust or 0) >= 50 else "unknown",
                trust=trust, file_name=j.get("FileName"), product=j.get("ProductName") or j.get("ProductCode"),
                source=j.get("source") or ("NSRL" if j.get("SpecialCode") is not None else None),
                link=f"https://hashlookup.circl.lu/lookup/sha256/{sha256}")


async def otx_file(c: httpx.AsyncClient, sha256: str) -> dict[str, Any]:
    key = _key("OTX_API_KEY")
    headers = {"X-OTX-API-KEY": key} if key else {}
    r = await c.get(f"https://otx.alienvault.com/api/v1/indicators/file/{sha256}/general", headers=headers)
    if r.status_code in (404, 400):
        return _res("AlienVault OTX", "not_found")
    r.raise_for_status()
    pi = r.json().get("pulse_info") or {}
    count = pi.get("count", 0)
    if not count:
        return _res("AlienVault OTX", "not_found")
    pulses = pi.get("pulses") or []
    fams = sorted({f.get("display_name") for p in pulses for f in (p.get("malware_families") or [])
                   if f.get("display_name")})
    return _res("AlienVault OTX", "found", verdict="suspicious", pulses=count,
                pulse_names=[p.get("name") for p in pulses[:8]], family=", ".join(fams[:3]) or None,
                link=f"https://otx.alienvault.com/indicator/file/{sha256}")


HASH_SOURCES = [malwarebazaar, virustotal, hybrid_analysis, triage, threatfox_hash, urlhaus_payload, circl_hashlookup,
                otx_file]


async def _guard(fn, c, arg, cache_get: CacheGet | None, cache_set: CacheSet | None) -> dict[str, Any]:
    name = fn.__name__
    if cache_get:
        try:
            hit = await cache_get(name, arg)
            if hit:
                return {**hit, "cached": True}
        except Exception:
            pass
    try:
        res = await fn(c, arg)
    except httpx.HTTPError as e:
        res = _res(name, "error", detail=f"{type(e).__name__}: {e}"[:200])
    except Exception as e:
        res = _res(name, "error", detail=f"{type(e).__name__}: {e}"[:200])
    if cache_set and res.get("status") in ("found", "not_found"):
        try:
            await cache_set(name, arg, res)
        except Exception:
            pass
    return res


async def lookup_hash(sha256: str, cache_get: CacheGet | None = None, cache_set: CacheSet | None = None) -> list[dict]:
    async with httpx.AsyncClient(timeout=TIMEOUT, headers={"user-agent": UA}) as c:
        return list(await asyncio.gather(*(_guard(fn, c, sha256, cache_get, cache_set) for fn in HASH_SOURCES)))


# ── Network indicator reputation ────────────────────────────────────────────

async def threatfox_ioc(c: httpx.AsyncClient, ioc: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("ThreatFox", "not_configured")
    r = await c.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": ioc,
                                                                    "exact_match": True},
                     headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok" or not j.get("data"):
        return _res("ThreatFox", "not_found")
    d = j["data"][0]
    return _res("ThreatFox", "found", verdict="malicious", family=d.get("malware_printable"),
                threat=d.get("threat_type_desc"), confidence=d.get("confidence_level"), first_seen=d.get("first_seen"),
                link=f"https://threatfox.abuse.ch/ioc/{d.get('id')}/")


async def urlhaus_host(c: httpx.AsyncClient, host: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("URLhaus", "not_configured")
    r = await c.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host}, headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok":
        return _res("URLhaus", "not_found")
    online = sum(1 for u in (j.get("urls") or []) if u.get("url_status") == "online")
    return _res("URLhaus", "found", verdict="malicious", url_count=j.get("url_count"), online=online,
                blacklists=j.get("blacklists"), link=f"https://urlhaus.abuse.ch/host/{host}/")


async def urlhaus_url(c: httpx.AsyncClient, url: str) -> dict[str, Any]:
    key = _key("ABUSECH_AUTH_KEY")
    if not key:
        return _res("URLhaus", "not_configured")
    r = await c.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={"Auth-Key": key})
    j = r.json()
    if j.get("query_status") != "ok":
        return _res("URLhaus", "not_found")
    return _res("URLhaus", "found", verdict="malicious", threat=j.get("threat"), status=j.get("url_status"),
                tags=j.get("tags") or [], payloads=[p.get("response_sha256") for p in (j.get("payloads") or [])][:10],
                link=j.get("urlhaus_reference"))


async def vt_indicator(c: httpx.AsyncClient, kind: str, value: str) -> dict[str, Any]:
    key = _key("VT_API_KEY")
    if not key:
        return _res("VirusTotal", "not_configured")
    import base64

    path = {"domain": f"domains/{value}", "ip": f"ip_addresses/{value}",
            "url": "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")}[kind]
    r = await c.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if r.status_code == 404:
        return _res("VirusTotal", "not_found")
    if r.status_code == 429:
        return _res("VirusTotal", "error", detail="rate limited")
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    st = a.get("last_analysis_stats", {})
    mal = st.get("malicious", 0)
    return _res("VirusTotal", "found", verdict="malicious" if mal >= 3 else "suspicious" if mal >= 1 else "clean",
                detections={"malicious": mal, "suspicious": st.get("suspicious", 0),
                            "total": sum(st.values()) if st else 0},
                categories=list((a.get("categories") or {}).values())[:5], reputation=a.get("reputation"))


async def enrich_indicators(iocs: list[dict[str, str]], limit: int = 20, cache_get: CacheGet | None = None,
                            cache_set: CacheSet | None = None) -> dict[str, list[dict]]:
    """iocs: [{type: domain|ip|url, value}] → {value: [source results]} (only queried ones)."""
    picked = iocs[:limit]
    out: dict[str, list[dict]] = {}
    use_vt = bool(_key("VT_API_KEY"))
    async with httpx.AsyncClient(timeout=TIMEOUT, headers={"user-agent": UA}) as c:
        async def one(i: dict[str, str]) -> None:
            v = i["value"]
            tasks: list[Awaitable[dict]] = []

            async def cached(name: str, coro_fn):
                if cache_get:
                    try:
                        hit = await cache_get(name, v)
                        if hit:
                            return {**hit, "cached": True}
                    except Exception:
                        pass
                try:
                    res = await coro_fn()
                except Exception as e:
                    return _res(name, "error", detail=str(e)[:120])
                if cache_set and res.get("status") in ("found", "not_found"):
                    try:
                        await cache_set(name, v, res)
                    except Exception:
                        pass
                return res

            tasks.append(cached("threatfox_ioc", lambda: threatfox_ioc(c, v)))
            if i["type"] in ("domain", "ip"):
                tasks.append(cached("urlhaus_host", lambda: urlhaus_host(c, v)))
            elif i["type"] == "url":
                tasks.append(cached("urlhaus_url", lambda: urlhaus_url(c, v)))
            if use_vt and len(out) < 4:  # free VT keys allow 4 requests/minute
                tasks.append(cached(f"vt_{i['type']}", lambda: vt_indicator(c, i["type"], v)))
            out[v] = list(await asyncio.gather(*tasks))

        await asyncio.gather(*(one(i) for i in picked))
    return out


def configured_sources() -> dict[str, bool]:
    return {
        "MalwareBazaar / ThreatFox / URLhaus": bool(_key("ABUSECH_AUTH_KEY")),
        "VirusTotal": bool(_key("VT_API_KEY")),
        "Hybrid Analysis": bool(_key("HYBRID_ANALYSIS_KEY")),
        "Triage": bool(_key("TRIAGE_API_KEY")),
        "AlienVault OTX": True,
        "CIRCL hashlookup": True,
    }
