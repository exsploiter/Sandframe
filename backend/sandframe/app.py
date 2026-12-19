"""Sandframe HTTP API (FastAPI) — served by Vercel Python Functions under /api."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import time
import uuid
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from sandframe import auth, db, settings, storage, worker
from sandframe.auth import User
from sandframe.engine import attck as attck_mod
from sandframe.engine import hashing, pipeline, yara_scan
from sandframe.engine.exports import formats as exports
from sandframe.engine.intel import sources as intel

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sandframe.api")

app = FastAPI(title="Sandframe API", version=pipeline.ENGINE_VERSION,
              description="Malware analysis: static analysis, YARA, capa, emulation, threat intel, AI summaries.",
              docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173",
                                                   settings.PUBLIC_APP_URL],
                   allow_origin_regex=r"https://sandframe(-[a-z0-9-]+)?\.vercel\.app",
                   allow_methods=["*"], allow_headers=["*"])

HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
LIST_COLUMNS = ("id, kind, status, stage, progress, message, filename, size, sha256, md5, file_type, file_family, "
                "verdict, score, confidence, family, tags, is_public, source_url, created_at, completed_at")
# Extra per-row facts for explorer tables (kept out of the default list to stay light).
DETAIL_COLUMNS = (
    ", sha1, ssdeep, imphash"
    ", (select coalesce(array_agg(h.technique_id order by h.technique_id), '{}') from public.technique_hits h "
    "   where h.analysis_id = analyses.id) as techniques"
    ", coalesce(jsonb_path_query_array(report, '$.yara[*].rule'), '[]'::jsonb) as yara_rules"
    ", (report->'stats'->>'entropy')::float as entropy"
    ", coalesce(report->'subject'->>'double_extension', report->'subject'->>'extension_mismatch') as spoof_detail"
    ", exists (select 1 from jsonb_array_elements(coalesce(report->'evidence', '[]'::jsonb)) e "
    "   where e->>'category' = 'packer') as packed"
    ", report->'verdict'->>'summary' as verdict_summary"
    ", report->'emulation'->>'status' as emulation_status"
    ", report->'capa'->>'status' as capa_status"
)


@app.exception_handler(Exception)
async def unhandled(_request: Request, exc: Exception):
    log.exception("unhandled error")
    return JSONResponse({"detail": f"Internal error: {type(exc).__name__}"}, status_code=500)


# ── Meta ─────────────────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    return {"ok": True, "version": pipeline.ENGINE_VERSION}


@app.get("/api/meta")
async def meta():
    from sandframe.engine import capa_runner

    return {
        "version": pipeline.ENGINE_VERSION,
        "limits": {"max_upload_mb": settings.MAX_UPLOAD_MB, "guest_per_hour": settings.GUEST_ANALYSES_PER_HOUR,
                   "user_per_hour": settings.USER_ANALYSES_PER_HOUR, "ai_per_day": settings.AI_PER_USER_PER_DAY},
        "engines": {
            "yara_rules": yara_scan.rule_count(),
            "capa": capa_runner.available(),
            "emulation": "speakeasy",
            "ai": bool(settings.LLM_API_KEY),
        },
        "intel": intel.configured_sources(),
        "attack": {"tactics": attck_mod.tactics_order()},
    }


# ── Submissions ──────────────────────────────────────────────────────────────

class SubmitOptions(BaseModel):
    emulate: bool = True
    capa: bool = True
    intel: bool = True
    ai: bool = True
    archive_password: str | None = Field(None, max_length=128)
    public: bool = False


class Submission(BaseModel):
    kind: Literal["file", "hash", "url"]
    storage_path: str | None = None
    filename: str | None = Field(None, max_length=512)
    hash: str | None = None
    url: str | None = Field(None, max_length=4000)
    options: SubmitOptions = SubmitOptions()


async def _rate_limit(user: User) -> None:
    limit = settings.GUEST_ANALYSES_PER_HOUR if user.anonymous else settings.USER_ANALYSES_PER_HOUR
    row = await db.fetchone(
        "select (select count(*) from public.rate_events where owner = %s and kind = 'analysis' "
        "        and created_at > now() - interval '1 hour') as mine, "
        "       (select count(*) from public.rate_events where kind = 'analysis' "
        "        and created_at > now() - interval '1 hour') as total", user.id)
    if row and row["mine"] >= limit:
        raise HTTPException(429, f"Hourly limit reached ({limit} analyses). "
                                 + ("Create a free account for a higher limit." if user.anonymous else ""))
    if row and row["total"] >= settings.GLOBAL_ANALYSES_PER_HOUR:
        raise HTTPException(429, "Sandframe is busy right now — try again in a few minutes.")
    await db.execute("insert into public.rate_events (owner, kind) values (%s, 'analysis')", user.id)


@app.post("/api/analyses", status_code=201)
async def create_analysis(sub: Submission, user: User = Depends(auth.current_user)):
    aid = str(uuid.uuid4())
    opts = sub.options.model_dump()
    fields: dict[str, Any] = {"kind": sub.kind}

    if sub.kind == "file":
        path = (sub.storage_path or "").strip()
        if not path.startswith(f"{user.id}/") or ".." in path:
            raise HTTPException(400, "storage_path must be inside your own upload folder")
        size = await storage.object_size(path)
        if size is None:
            raise HTTPException(400, "Upload not found — upload the file first")
        if size > settings.MAX_UPLOAD_MB * 1024 * 1024:
            await storage.delete(path)
            raise HTTPException(413, f"File is larger than {settings.MAX_UPLOAD_MB} MB")
        fields.update(storage_path=path, filename=(sub.filename or path.rsplit("/", 1)[-1])[:512], size=size)
    elif sub.kind == "hash":
        h = (sub.hash or "").strip().lower()
        if not HASH_RE.match(h):
            raise HTTPException(400, "Enter an MD5, SHA-1 or SHA-256 hash")
        fields.update({{32: "md5", 40: "sha1", 64: "sha256"}[len(h)]: h, "filename": h})
    else:
        url = (sub.url or "").strip()
        if not re.match(r"^https?://", url, re.I):
            url = "http://" + url
        if not re.match(r"^https?://[^\s/$.?#].[^\s]*$", url, re.I):
            raise HTTPException(400, "Enter a valid http(s) URL")
        fields.update(source_url=url, filename=url[:512])

    await _rate_limit(user)
    share = secrets.token_urlsafe(12) if sub.options.public else None
    opts.pop("public", None)
    cols = ["id", "owner", "options", "is_public", "share_token", *fields.keys()]
    vals = [aid, user.id, db.jsonb(opts), bool(sub.options.public), share, *fields.values()]
    await db.execute(f"insert into public.analyses ({', '.join(cols)}) values ({', '.join(['%s'] * len(vals))})",
                     *vals)
    await db.execute("insert into public.tasks (analysis_id, phase) values (%s, 'core')", aid)
    return await _get_owned(aid, user)


def _strip(row: dict[str, Any]) -> dict[str, Any]:
    row = dict(row)
    row.pop("storage_path", None)
    if row.get("options"):
        row["options"] = {k: v for k, v in row["options"].items() if k != "archive_password"}
    if isinstance(row.get("report"), dict):
        row["report"] = pipeline.public_view(row["report"])
    return row


async def _get_owned(aid: str, user: User) -> dict[str, Any]:
    row = await db.fetchone("select * from public.analyses where id = %s", aid)
    if not row or str(row["owner"]) != user.id:
        raise HTTPException(404, "Analysis not found")
    tasks = await db.fetch("select phase, status, attempts, error, started_at, finished_at from public.tasks "
                           "where analysis_id = %s order by id", aid)
    out = _strip(row)
    out["tasks"] = tasks
    out.pop("owner", None)
    return out


@app.post("/api/analyses/{aid}/run")
async def run_analysis(aid: uuid.UUID, phase: str | None = None, user: User = Depends(auth.current_user)):
    """Claim and run the next runnable phase of this analysis; streams NDJSON progress events.

    Call again until the response's final event says nothing is left. Two concurrent calls run
    emulation and capa in parallel.
    """
    await _get_owned(str(aid), user)
    task = await worker.claim(str(aid), phase)
    if not task:
        pending = await db.fetch("select phase, status from public.tasks where analysis_id = %s "
                                 "and status in ('pending','running')", str(aid))
        return JSONResponse({"type": "idle", "pending": pending})

    async def stream():
        async for ev in worker.run_claimed(task):
            yield json.dumps(ev, default=str) + "\n"
        nxt = await db.fetch("select phase, status from public.tasks where analysis_id = %s "
                             "and status in ('pending','running')", str(aid))
        yield json.dumps({"type": "end", "pending": nxt}, default=str) + "\n"

    return StreamingResponse(stream(), media_type="application/x-ndjson",
                             headers={"cache-control": "no-store", "x-accel-buffering": "no"})


@app.get("/api/analyses")
async def list_analyses(user: User = Depends(auth.current_user), q: str | None = None,
                        verdict: str | None = None, kind: str | None = None, family: str | None = None,
                        limit: int = Query(30, le=100), before: str | None = None, detail: bool = False):
    where = ["owner = %s"]
    args: list[Any] = [user.id]
    if verdict:
        where.append("verdict = %s")
        args.append(verdict)
    if kind:
        where.append("kind = %s")
        args.append(kind)
    if family:
        where.append("lower(family) = lower(%s)")
        args.append(family)
    if before:
        where.append("created_at < %s")
        args.append(before)
    if q:
        ql = q.strip().lower()
        if HASH_RE.match(ql):
            where.append("(sha256 = %s or md5 = %s or sha1 = %s or imphash = %s)")
            args += [ql, ql, ql, ql]
        elif re.fullmatch(r"t\d{4}(\.\d{3})?", ql):
            where.append("id in (select analysis_id from public.technique_hits where owner = %s and technique_id = %s)")
            args += [user.id, ql.upper()]
        else:
            where.append("(filename ilike %s or family ilike %s or %s = any(tags) or source_url ilike %s "
                         "or id in (select analysis_id from public.ioc_index where lower(value) = %s))")
            args += [f"%{q}%", f"%{q}%", ql, f"%{q}%", ql]
    cols = LIST_COLUMNS + (DETAIL_COLUMNS if detail else "")
    rows = await db.fetch(f"select {cols} from public.analyses where {' and '.join(where)} "
                          f"order by created_at desc limit %s", *args, limit)
    return {"items": rows}


@app.get("/api/analyses/{aid}")
async def get_analysis(aid: uuid.UUID, user: User = Depends(auth.current_user)):
    return await _get_owned(str(aid), user)


@app.delete("/api/analyses/{aid}", status_code=204)
async def delete_analysis(aid: uuid.UUID, user: User = Depends(auth.current_user)):
    row = await db.fetchone("select owner, storage_path from public.analyses where id = %s", str(aid))
    if not row or str(row["owner"]) != user.id:
        raise HTTPException(404, "Analysis not found")
    if row.get("storage_path"):
        await storage.delete(row["storage_path"])
    await db.execute("delete from public.analyses where id = %s", str(aid))


class ShareBody(BaseModel):
    public: bool


@app.post("/api/analyses/{aid}/share")
async def share_analysis(aid: uuid.UUID, body: ShareBody, user: User = Depends(auth.current_user)):
    row = await _get_owned(str(aid), user)
    token = row.get("share_token") or secrets.token_urlsafe(12)
    await db.execute("update public.analyses set is_public = %s, share_token = %s where id = %s",
                     body.public, token if body.public else row.get("share_token"), str(aid))
    return {"public": body.public, "share_token": token if body.public else None}


@app.get("/api/share/{token}")
async def shared(token: str):
    row = await db.fetchone("select * from public.analyses where share_token = %s and is_public", token)
    if not row:
        raise HTTPException(404, "This report is not shared")
    out = _strip(row)
    for k in ("owner", "share_token", "options"):
        out.pop(k, None)
    return out


@app.get("/api/public")
async def public_feed(limit: int = Query(12, le=50)):
    rows = await db.fetch(f"select {LIST_COLUMNS}, share_token from public.analyses where is_public "
                          "and status = 'complete' order by created_at desc limit %s", limit)
    return {"items": rows}


# ── Exports ─────────────────────────────────────────────────────────────────

async def _report_for(aid: str, user: User | None, token: str | None) -> dict[str, Any]:
    if token:
        row = await db.fetchone("select * from public.analyses where id = %s and share_token = %s and is_public",
                                aid, token)
    elif user:
        row = await db.fetchone("select * from public.analyses where id = %s and owner = %s", aid, user.id)
    else:
        row = None
    if not row or not row.get("report"):
        raise HTTPException(404, "Report not found")
    return row


@app.get("/api/analyses/{aid}/export/{fmt}")
async def export(aid: uuid.UUID, fmt: Literal["json", "stix", "misp", "csv", "yara"], share: str | None = None,
                 user: User | None = Depends(auth.optional_user)):
    row = await _report_for(str(aid), user, share)
    report = pipeline.public_view(row["report"])
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (row.get("filename") or str(aid)))[:60]
    if fmt == "json":
        body = json.dumps({"analysis": {k: row[k] for k in ("id", "kind", "filename", "created_at", "completed_at")},
                           "report": report, "ai": row.get("ai")}, indent=1, default=str)
        return PlainTextResponse(body, media_type="application/json",
                                 headers={"content-disposition": f'attachment; filename="{base}.sandframe.json"'})
    if fmt == "stix":
        body = json.dumps(exports.stix_bundle(report, row), indent=1, default=str)
        return PlainTextResponse(body, media_type="application/stix+json",
                                 headers={"content-disposition": f'attachment; filename="{base}.stix.json"'})
    if fmt == "misp":
        body = json.dumps(exports.misp_event(report, row), indent=1, default=str)
        return PlainTextResponse(body, media_type="application/json",
                                 headers={"content-disposition": f'attachment; filename="{base}.misp.json"'})
    if fmt == "csv":
        return PlainTextResponse(exports.ioc_csv(report), media_type="text/csv",
                                 headers={"content-disposition": f'attachment; filename="{base}.iocs.csv"'})
    return PlainTextResponse(exports.generate_yara(report), media_type="text/plain",
                             headers={"content-disposition": f'attachment; filename="{base}.yar"'})


# ── Pivots ──────────────────────────────────────────────────────────────────

@app.get("/api/analyses/{aid}/similar")
async def similar(aid: uuid.UUID, user: User = Depends(auth.current_user)):
    row = await db.fetchone("select id, sha256, ssdeep, imphash, family from public.analyses "
                            "where id = %s and owner = %s", str(aid), user.id)
    if not row:
        raise HTTPException(404, "Analysis not found")
    cands = await db.fetch(
        "select id, filename, sha256, ssdeep, imphash, family, verdict, score, created_at, owner = %s as mine "
        "from public.analyses where id <> %s and (owner = %s or is_public) and status = 'complete' and ("
        "  (%s::text is not null and imphash = %s) or (%s::text is not null and lower(family) = lower(%s)) "
        "  or (%s::text is not null and sha256 = %s) or ssdeep is not null) "
        "order by created_at desc limit 400",
        user.id, str(aid), user.id, row["imphash"], row["imphash"], row["family"], row["family"], row["sha256"],
        row["sha256"])
    out = []
    for c in cands:
        reasons = []
        sim = hashing.ssdeep_compare(row.get("ssdeep") or "", c.get("ssdeep") or "")
        if c["sha256"] and c["sha256"] == row["sha256"]:
            reasons.append("identical file")
        if sim >= 30:
            reasons.append(f"ssdeep {sim}%")
        if row["imphash"] and c["imphash"] == row["imphash"]:
            reasons.append("same imphash")
        if row["family"] and c["family"] and c["family"].lower() == row["family"].lower():
            reasons.append(f"family {c['family']}")
        if reasons:
            out.append({**{k: c[k] for k in ("id", "filename", "sha256", "family", "verdict", "score", "created_at",
                                             "mine")}, "ssdeep_similarity": sim, "reasons": reasons})
    out.sort(key=lambda x: (-x["ssdeep_similarity"], str(x["created_at"])), reverse=False)
    return {"items": out[:30]}


@app.get("/api/pivot")
async def pivot(value: str, user: User = Depends(auth.current_user)):
    """Which of my analyses contain this indicator / hash."""
    v = value.strip().lower()
    rows = await db.fetch(
        "select distinct a.id, a.filename, a.verdict, a.score, a.family, a.created_at, i.type, i.malicious "
        "from public.ioc_index i join public.analyses a on a.id = i.analysis_id "
        "where i.owner = %s and lower(i.value) = %s order by a.created_at desc limit 50", user.id, v)
    return {"items": rows}


# ── Dashboard ───────────────────────────────────────────────────────────────

@app.get("/api/stats")
async def stats(user: User = Depends(auth.current_user)):
    counts = await db.fetch("select coalesce(verdict, status) as k, count(*) n from public.analyses "
                            "where owner = %s group by 1", user.id)
    families = await db.fetch("select family, count(*) n from public.analyses where owner = %s and family is not null "
                              "group by family order by n desc limit 10", user.id)
    types = await db.fetch("select coalesce(file_family, kind) as t, count(*) n from public.analyses "
                           "where owner = %s group by 1 order by n desc limit 10", user.id)
    techniques = await db.fetch("select technique_id, count(*) n, "
                                "sum(case when confidence = 'high' then 1 else 0 end) high "
                                "from public.technique_hits where owner = %s group by technique_id "
                                "order by n desc", user.id)
    daily = await db.fetch("select date_trunc('day', created_at)::date d, count(*) n, "
                           "sum(case when verdict = 'malicious' then 1 else 0 end) malicious from public.analyses "
                           "where owner = %s and created_at > now() - interval '30 days' group by 1 order by 1",
                           user.id)
    extra = await db.fetchone(
        "select count(*) total, coalesce(avg(score), 0)::float avg_score, "
        "count(*) filter (where report->'emulation'->>'status' = 'ok') emulated, "
        "count(*) filter (where status = 'complete') completed "
        "from public.analyses where owner = %s", user.id)
    catalog = attck_mod.catalog()["techniques"]
    return {
        "total": extra["total"], "completed": extra["completed"], "emulated": extra["emulated"],
        "avg_score": round(extra["avg_score"], 1),
        "verdicts": {r["k"]: r["n"] for r in counts},
        "families": families,
        "types": types,
        "daily": daily,
        "techniques": [{**t, "name": catalog.get(t["technique_id"], {}).get("name", t["technique_id"]),
                        "tactics": catalog.get(t["technique_id"], {}).get("tactics", [])} for t in techniques],
    }


# ── YARA retrohunt ──────────────────────────────────────────────────────────

class HuntBody(BaseModel):
    rule: str = Field(..., min_length=10, max_length=20_000)


@app.post("/api/yara/hunt")
async def yara_hunt(body: HuntBody, user: User = Depends(auth.current_user)):
    """Compile a user rule and run it over what is retained per analysis.

    Samples are deleted after analysis, so the corpus here is each report's extracted strings, decoded
    emulation strings, indicators and metadata, not the original bytes. The response says so."""
    import yara

    try:
        rules = await asyncio.to_thread(yara.compile, source=body.rule)
    except yara.SyntaxError as e:
        raise HTTPException(400, f"YARA syntax error: {e}")
    except yara.Error as e:
        raise HTTPException(400, f"YARA error: {e}")
    rows = await db.fetch(
        "select id, filename, source_url, sha256, verdict, score, created_at, "
        "report->'strings'->'interesting' as strings, report->'emulation'->'decoded_strings' as decoded, "
        "report->'iocs' as iocs, report->'subject' as subject "
        "from public.analyses where owner = %s and status = 'complete' order by created_at desc limit 500", user.id)

    def corpus(r: dict[str, Any]) -> bytes:
        parts: list[str] = [r.get("filename") or "", r.get("source_url") or "", r.get("sha256") or ""]
        parts += [str(x) for x in (r.get("strings") or [])]
        parts += [str(x) for x in (r.get("decoded") or [])]
        for v in (r.get("iocs") or {}).values():
            for item in v if isinstance(v, list) else []:
                parts.append(item if isinstance(item, str) else json.dumps(item))
        parts.append(json.dumps((r.get("subject") or {}).get("hashes") or {}))
        return "\n".join(parts).encode("utf-8", "ignore")

    def run() -> list[dict[str, Any]]:
        hits = []
        for r in rows:
            try:
                m = rules.match(data=corpus(r), timeout=5)
            except Exception:
                continue
            if m:
                hits.append({k: r[k] for k in ("id", "filename", "source_url", "sha256", "verdict", "score",
                                                "created_at")} | {"rules": [x.rule for x in m]})
        return hits

    hits = await asyncio.to_thread(run)
    return {"scanned": len(rows), "matches": hits,
            "corpus": "extracted strings, decoded emulation strings, indicators and hashes (samples are not retained)"}


# ── API tokens ──────────────────────────────────────────────────────────────

class TokenBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=60)


@app.get("/api/tokens")
async def list_tokens(user: User = Depends(auth.current_user)):
    return {"items": await db.fetch("select id, name, prefix, created_at, last_used_at from public.api_tokens "
                                    "where owner = %s and revoked_at is null order by created_at desc", user.id)}


@app.post("/api/tokens", status_code=201)
async def create_token(body: TokenBody, user: User = Depends(auth.current_user)):
    if user.anonymous:
        raise HTTPException(403, "Create a free account (email) to use API tokens")
    if user.via == "token":
        raise HTTPException(403, "API tokens cannot create other tokens")
    raw, prefix, h = auth.new_api_token()
    await db.execute("insert into public.api_tokens (owner, name, prefix, token_hash) values (%s, %s, %s, %s)",
                     user.id, body.name, prefix, h)
    return {"token": raw, "prefix": prefix, "name": body.name}


@app.delete("/api/tokens/{tid}", status_code=204)
async def revoke_token(tid: uuid.UUID, user: User = Depends(auth.current_user)):
    await db.execute("update public.api_tokens set revoked_at = now() where id = %s and owner = %s", str(tid), user.id)


# ── Scheduler (pg_cron → here) ─────────────────────────────────────────────

@app.post("/api/internal/tick")
async def tick(request: Request):
    if not settings.CRON_SECRET or request.headers.get("authorization") != f"Bearer {settings.CRON_SECRET}":
        raise HTTPException(401, "unauthorized")
    started = time.monotonic()
    ran = []
    # Phases claimed here are ones no browser picked up within ~45 s (or abandoned mid-run).
    while time.monotonic() - started < 30:
        task = await db.fetchone(
            "select * from public.claim_task(null, null) where true")  # claim_task filters runnable tasks
        if not task:
            break
        async for _ev in worker.run_claimed(task):
            pass
        ran.append({"analysis": str(task["analysis_id"]), "phase": task["phase"]})
        if task["phase"] in ("emulation", "capa"):
            break  # long phases: one per tick
    if time.monotonic() - started < 40:
        try:
            await db.execute("select public.sandframe_prune()")
        except Exception:
            pass
    return {"ran": ran}


@app.get("/api/internal/self-test")
async def self_test(request: Request):
    if not settings.CRON_SECRET or request.headers.get("authorization") != f"Bearer {settings.CRON_SECRET}":
        raise HTTPException(401, "unauthorized")
    t = time.perf_counter()
    report = await pipeline.run_core(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
                                     "eicar.com", None, None, budget=60)
    db_ok = await db.fetchone("select 1 as ok")
    return {"verdict": report["verdict"]["label"], "score": report["verdict"]["score"], "db": bool(db_ok),
            "ms": int((time.perf_counter() - t) * 1000), "yara_rules": yara_scan.rule_count(),
            "timings": report["timings"]}


_ = asyncio
