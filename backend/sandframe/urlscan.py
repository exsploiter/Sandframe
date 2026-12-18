"""URL analysis: SSRF-safe fetch with full redirect chain, TLS certificate, RDAP domain age,
phishing heuristics, and hand-off of downloaded payloads to the file pipeline.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from sandframe.engine.context import AnalysisContext, Evidence, Options
from sandframe.engine.formats import script
from sandframe.engine.intel import sources as intel

MAX_BODY = 16 * 1024 * 1024
MAX_HOPS = 6
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "cyou", "rest", "click", "country",
                   "kim", "work", "loan", "men", "date", "racing", "download", "review", "stream", "lol", "sbs", "cfd"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "buff.ly", "shorturl.at",
              "tiny.cc", "rebrand.ly", "s.id", "t.ly"}
BRANDS = ["microsoft", "office365", "outlook", "onedrive", "sharepoint", "paypal", "apple", "icloud", "google", "gmail",
          "amazon", "netflix", "facebook", "instagram", "whatsapp", "linkedin", "dropbox", "docusign", "adobe", "chase",
          "wellsfargo", "bankofamerica", "hsbc", "coinbase", "binance", "metamask", "steam", "dhl", "fedex", "usps"]


class BlockedTarget(Exception):
    pass


def _check_ip(ip: str) -> None:
    a = ipaddress.ip_address(ip)
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
        raise BlockedTarget(f"{ip} is not a public address")


async def _resolve(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        _check_ip(host)
        return [host]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise BlockedTarget(f"{host} does not resolve")
    for ip in ips:
        _check_ip(ip)
    return ips


def _tls_cert(host: str, port: int = 443) -> dict[str, Any] | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                c = s.getpeercert()
                version = s.version()
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": str(e)[:200]}
    except Exception as e:
        return {"valid": None, "error": f"{type(e).__name__}: {e}"[:200]}

    def name(seq):
        return ", ".join("=".join(x) for rdn in seq for x in rdn)

    not_before = c.get("notBefore")
    nb = dt.datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z") if not_before else None
    return {
        "valid": True, "subject": name(c.get("subject", ())), "issuer": name(c.get("issuer", ())),
        "not_before": not_before, "not_after": c.get("notAfter"),
        "age_days": (dt.datetime.utcnow() - nb).days if nb else None,
        "san": [v for k, v in c.get("subjectAltName", ()) if k == "DNS"][:20], "protocol": version,
    }


async def _rdap(domain: str) -> dict[str, Any] | None:
    parts = domain.split(".")
    reg = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as c:
            r = await c.get(f"https://rdap.org/domain/{reg}")
        if r.status_code != 200:
            return None
        j = r.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
        created = events.get("registration")
        age = None
        if created:
            try:
                age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(created.replace("Z", "+00:00"))).days
            except ValueError:
                pass
        registrar = next((e.get("vcardArray", [None, []])[1] for e in j.get("entities", [])
                          if "registrar" in (e.get("roles") or [])), None)
        reg_name = None
        if registrar:
            reg_name = next((x[3] for x in registrar if x and x[0] == "fn"), None)
        return {"domain": reg, "created": created, "age_days": age, "registrar": reg_name,
                "expires": events.get("expiration")}
    except Exception:
        return None


async def fetch(url: str) -> dict[str, Any]:
    chain = []
    current = url
    body = b""
    final = None
    async with httpx.AsyncClient(timeout=httpx.Timeout(15, connect=6), follow_redirects=False,
                                 headers={"user-agent": UA, "accept": "*/*"}) as c:
        for _ in range(MAX_HOPS):
            parts = urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise BlockedTarget(f"unsupported URL: {current}")
            if parts.port and parts.port not in (80, 443, 8080, 8443):
                raise BlockedTarget(f"port {parts.port} is not allowed")
            ips = await _resolve(parts.hostname)
            async with c.stream("GET", current) as r:
                hop = {"url": current, "status": r.status_code, "ip": ips[0], "server": r.headers.get("server"),
                       "content_type": r.headers.get("content-type"), "location": r.headers.get("location")}
                chain.append(hop)
                if r.is_redirect and r.headers.get("location"):
                    current = urljoin(current, r.headers["location"])
                    continue
                buf = bytearray()
                async for chunk in r.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_BODY:
                        hop["truncated"] = True
                        break
                body = bytes(buf)
                final = {"url": current, "status": r.status_code, "headers": dict(list(r.headers.items())[:60]),
                         "content_type": r.headers.get("content-type", ""),
                         "content_disposition": r.headers.get("content-disposition")}
                break
    return {"chain": chain, "final": final, "body": body}


def _heuristics(ctx: AnalysisContext, url: str, final_url: str, html: dict | None, rdap: dict | None,
                tls: dict | None) -> None:
    host = (urlsplit(final_url).hostname or "").lower()
    orig_host = (urlsplit(url).hostname or "").lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    try:
        ipaddress.ip_address(host)
        ctx.add(Evidence("static", "url_ip_literal", "URL uses a raw IP address instead of a domain", host, 25,
                         ["T1566.002"]))
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        ctx.add(Evidence("static", "url_punycode", "Internationalized (punycode) domain — possible homoglyph",
                         host, 30, ["T1583.001"]))
    if tld in SUSPICIOUS_TLDS:
        ctx.add(Evidence("static", "url_tld", f"Domain on a frequently abused TLD (.{tld})", host, 12, []))
    if orig_host in SHORTENERS:
        ctx.add(Evidence("static", "url_shortener", "Link goes through a URL shortener", orig_host, 10, []))
    if "@" in urlsplit(url).netloc:
        ctx.add(Evidence("static", "url_userinfo", "URL hides the real host behind user@ syntax", url[:200], 40,
                         ["T1566.002"]))
    if host.count(".") >= 4:
        ctx.add(Evidence("static", "url_many_subdomains", "Deeply nested subdomains", host, 10, []))
    if rdap and rdap.get("age_days") is not None and rdap["age_days"] < 30:
        ctx.add(Evidence("static", "url_new_domain", f"Domain registered {rdap['age_days']} days ago",
                         f"{rdap.get('domain')} via {rdap.get('registrar') or 'unknown registrar'}", 35, ["T1583.001"]))
    if tls and tls.get("valid") is False:
        ctx.add(Evidence("static", "url_bad_tls", "Invalid TLS certificate", tls.get("error", ""), 20, []))
    if html:
        title = (html.get("title") or "").lower()
        brand = next((b for b in BRANDS if b in title or b in (html.get("_text") or "")[:20000].lower()), None)
        if brand and html.get("password_fields") and brand not in host.replace("-", ""):
            ctx.add(Evidence("static", "url_brand_phish", f"Login page mentioning {brand} on an unrelated domain",
                             f"title: {html.get('title')!r} on {host}", 65, ["T1566.002", "T1056.003"]))
        elif html.get("password_fields") and not host.endswith((".gov", ".edu")):
            ctx.add(Evidence("static", "url_login_form", "Page asks for a password", host, 10, ["T1056.003"]))


async def analyze_url(url: str, options: Options) -> tuple[dict[str, Any], bytes | None, str]:
    """Returns (url section, downloaded payload or None, payload filename) and evidence via ctx."""
    ctx = AnalysisContext(b"", url, options=options)
    section: dict[str, Any] = {"submitted": url}
    host = urlsplit(url).hostname or ""
    rdap_task = asyncio.create_task(_rdap(host)) if host and not re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else None
    intel_task = asyncio.create_task(intel.enrich_indicators([{"type": "url", "value": url},
                                                              {"type": "domain", "value": host}]))
    try:
        res = await fetch(url)
    except BlockedTarget as e:
        section["error"] = f"Blocked: {e}"
        res = {"chain": [], "final": None, "body": b""}
    except httpx.HTTPError as e:
        section["error"] = f"Fetch failed: {type(e).__name__}: {e}"[:300]
        res = {"chain": [], "final": None, "body": b""}
    section["chain"] = res["chain"]
    final = res["final"] or {}
    section["final"] = {k: v for k, v in final.items() if k != "headers"} if final else None
    section["headers"] = final.get("headers") if final else None
    body = res["body"]
    final_url = final.get("url", url) if final else url
    section["final_url"] = final_url
    fhost = urlsplit(final_url).hostname or host
    section["tls"] = await asyncio.to_thread(_tls_cert, fhost) if final_url.startswith("https") else None
    section["rdap"] = await rdap_task if rdap_task else None
    section["intel"] = await intel_task
    if body:
        section["body"] = {"size": len(body), "sha256": hashlib.sha256(body).hexdigest()}

    payload, payload_name = None, ""
    ctype = (final.get("content_type") or "").lower() if final else ""
    disp = (final.get("content_disposition") or "") if final else ""
    is_html = "html" in ctype or body[:512].lower().lstrip().startswith((b"<!doctype html", b"<html"))
    html = None
    if body and is_html and "attachment" not in disp.lower():
        ctx.data = body
        ctx.file_type = {"family": "html", "subtype": "html", "label": "HTML document"}
        html = script.analyze_html(ctx)
        text = "\n".join(ctx.report.pop("_extra_text", []))
        html["_text"] = text[:50000]
        section["html"] = {k: v for k, v in html.items() if k != "_text"}
        ctx.report["_extra_text"] = [text]
    elif body:
        name = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', disp)
        payload_name = (name.group(1) if name else final_url.rsplit("/", 1)[-1].split("?")[0]) or "download.bin"
        payload = body
        section["download"] = {"filename": payload_name, "content_type": ctype, "size": len(body)}
        ctx.add(Evidence("static", "url_serves_file", "URL serves a file download",
                         f"{payload_name} ({ctype or 'unknown type'}, {len(body)} bytes)", 15, ["T1105"]))
    _heuristics(ctx, url, final_url, html, section.get("rdap"), section.get("tls"))
    for value, results in (section["intel"] or {}).items():
        for r in results:
            if r.get("status") == "found" and r.get("verdict") == "malicious":
                ctx.add(Evidence("intel", f"url_intel:{r['source']}", f"Listed as malicious by {r['source']}",
                                 f"{value} {r.get('threat') or r.get('family') or ''}".strip(), 85, ["T1566.002"]))
                break
    section["_evidence"] = [e.to_dict() for e in ctx.evidence]
    section["_extra_text"] = ctx.report.get("_extra_text", [])
    return section, payload, payload_name
