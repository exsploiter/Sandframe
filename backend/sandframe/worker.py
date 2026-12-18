"""Phase runner: claims a task, loads the analysis and sample, runs one pipeline phase, persists.

Progress is written to the analyses row (pushed to browsers by Supabase Realtime) and yielded as
events for the NDJSON stream of /api/analyses/{id}/run.
"""

from __future__ import annotations

import asyncio
import io
import logging
import time
import traceback
from typing import Any, AsyncIterator

from sandframe import ai, db, settings, storage, urlscan
from sandframe.engine import hashing, pipeline, verdict
from sandframe.engine.context import Options
from sandframe.engine.intel import sources as intel

log = logging.getLogger("sandframe.worker")

PHASE_RANGE = {"core": (2, 60), "emulation": (60, 85), "capa": (60, 88), "finalize": (90, 100)}


def options_from(row: dict[str, Any]) -> Options:
    o = row.get("options") or {}
    return Options(emulate=o.get("emulate", True), capa=o.get("capa", True), intel=o.get("intel", True),
                   archive_password=o.get("archive_password") or None)


async def _load(analysis_id: str) -> dict[str, Any]:
    row = await db.fetchone("select * from public.analyses where id = %s", analysis_id)
    if not row:
        raise LookupError("analysis not found")
    return row


def _tags(report: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    ft = (report.get("subject") or {}).get("file_type") or {}
    if ft.get("family"):
        tags.append(ft["family"])
    if ft.get("dotnet"):
        tags.append("dotnet")
    pe = (report.get("static") or {}).get("pe") or {}
    for p in pe.get("packers", []):
        tags.append(p.lower().split(" ")[0])
    for t in pe.get("toolchain", []):
        tags.append(t.lower().split(" ")[0])
    if (pe.get("signature") or {}).get("valid"):
        tags.append("signed")
    office = (report.get("static") or {}).get("office") or {}
    if (office.get("vba") or {}).get("has_vba"):
        tags.append("macros")
    for r in (report.get("intel") or {}).get("hash", []):
        if r.get("status") == "found":
            tags += [str(t).lower() for t in (r.get("tags") or [])[:4]]
    if (report.get("emulation") or {}).get("dynamic_code"):
        tags.append("unpacks-in-memory")
    if report.get("url"):
        tags.append("url")
    seen, out = set(), []
    for t in tags:
        t = t.strip()[:30]
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out[:14]


async def _save(row_id: str, report: dict[str, Any], **extra: Any) -> None:
    v = report.get("verdict") or {}
    subj = report.get("subject") or {}
    h = subj.get("hashes") or {}
    ft = subj.get("file_type") or {}
    pe = (report.get("static") or {}).get("pe") or {}
    fields = {
        "report": db.jsonb(pipeline.public_view(report) | {"_ioc_sources": report.get("_ioc_sources", {})}),
        "verdict": v.get("label"), "score": v.get("score"), "confidence": v.get("confidence"), "family": v.get("family"),
        "tags": _tags(report), "sha256": h.get("sha256"), "sha1": h.get("sha1"), "md5": h.get("md5"),
        "ssdeep": h.get("ssdeep") or None, "imphash": pe.get("imphash"), "file_type": ft.get("label"),
        "file_family": ft.get("family"), "size": subj.get("size"),
        **extra,
    }
    cols = ", ".join(f"{k} = %s" for k in fields)
    await db.execute(f"update public.analyses set {cols} where id = %s", *fields.values(), row_id)


class Progress:
    """Collects engine progress (from worker threads) for the stream and the DB row."""

    def __init__(self, analysis_id: str, phase: str):
        self.id = analysis_id
        self.phase = phase
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.last_db = 0.0

    def __call__(self, stage: str, pct: int, message: str = "") -> None:
        lo, hi = PHASE_RANGE[self.phase]
        overall = int(lo + (hi - lo) * pct / 100)
        ev = {"type": "progress", "phase": self.phase, "stage": stage, "progress": overall, "message": message}
        self.loop.call_soon_threadsafe(self.queue.put_nowait, ev)

    async def persist(self, ev: dict[str, Any]) -> None:
        if time.monotonic() - self.last_db < 0.8 and ev.get("progress", 0) < 99:
            return
        self.last_db = time.monotonic()
        try:
            await db.execute("update public.analyses set stage = %s, progress = greatest(progress, %s), message = %s, "
                             "status = 'running' where id = %s and status <> 'complete'",
                             ev["stage"], ev["progress"], ev["message"][:300], self.id)
        except Exception:
            pass


# ── Phases ─────────────────────────────────────────────────────────────────

async def _sample(row: dict[str, Any]) -> bytes:
    if not row.get("storage_path"):
        raise FileNotFoundError("the sample is no longer stored")
    return await storage.download(row["storage_path"], settings.MAX_UPLOAD_MB * 1024 * 1024 + 1)


async def _malwarebazaar_download(sha256: str) -> bytes | None:
    """Fetch a known sample by hash from MalwareBazaar (zip, password 'infected')."""
    import httpx

    key = settings.env("ABUSECH_AUTH_KEY")
    if not key:
        return None
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_file", "sha256_hash": sha256},
                         headers={"Auth-Key": key})
    if r.status_code != 200 or r.content[:2] != b"PK":
        return None
    import pyzipper

    with pyzipper.AESZipFile(io.BytesIO(r.content)) as zf:
        name = zf.namelist()[0]
        data = zf.read(name, pwd=b"infected")
    return data if hashing.compute_hashes(data)["sha256"] == sha256 else None


async def phase_core(row: dict[str, Any], prog: Progress) -> None:
    opts = options_from(row)
    kind = row["kind"]
    budget = settings.FUNCTION_BUDGET - 40
    url_section = None
    data: bytes | None = None
    filename = row.get("filename") or "sample"

    if kind == "file":
        prog("download", 2, "Fetching the uploaded sample")
        data = await _sample(row)
    elif kind == "hash":
        sha = (row.get("sha256") or "").lower()
        prog("intel", 5, "Looking up the hash in threat intelligence")
        if len(sha) == 64:
            data = await _malwarebazaar_download(sha)
            if data:
                prog("download", 10, "Sample found on MalwareBazaar — analyzing the real file")
                path = f"{row['owner']}/{row['id']}/sample"
                await storage.upload(path, data)
                await db.execute("update public.analyses set storage_path = %s where id = %s", path, row["id"])
                row["storage_path"] = path
                filename = f"{sha}.bin"
    elif kind == "url":
        prog("fetch", 5, "Fetching the URL safely")
        url_section, payload, payload_name = await urlscan.analyze_url(row["source_url"], opts)
        if payload:
            data, filename = payload, payload_name or "download.bin"
            path = f"{row['owner']}/{row['id']}/sample"
            await storage.upload(path, data)
            await db.execute("update public.analyses set storage_path = %s, filename = %s where id = %s",
                             path, filename, row["id"])
            row["storage_path"] = path

    if data is not None:
        report = await pipeline.run_core(data, filename, opts, prog, budget=budget, cache_get=db.cache_get,
                                         cache_set=db.cache_set)
    elif kind == "hash":
        report = await _hash_only_report(row, opts)
    else:
        report = _url_only_report(row)

    if url_section is not None:
        report["url"] = {k: v for k, v in url_section.items() if not k.startswith("_") and k != "intel"}
        report.setdefault("intel", {}).setdefault("indicators", {}).update(url_section.get("intel") or {})
        report["evidence"] = report.get("evidence", []) + [
            {**e, "phase": "core"} for e in url_section.get("_evidence", [])]
        extra = "\n".join(url_section.get("_extra_text", []))
        if extra:
            from sandframe.engine import strings as strmod

            report.setdefault("_ioc_sources", {})["page"] = strmod.mine([], extra)
        pipeline.recompute(report)

    await _save(row["id"], report, status="running", stage="core", progress=60,
                message=report["verdict"]["summary"][:300])

    # Queue follow-up phases.
    phases = [p for p in ("emulation", "capa") if (report.get(p) or {}).get("status") == "pending"]
    for p in phases:
        await db.execute("insert into public.tasks (analysis_id, phase) values (%s, %s) on conflict do nothing",
                         row["id"], p)
    await db.execute("insert into public.tasks (analysis_id, phase) values (%s, 'finalize') on conflict do nothing",
                     row["id"])


async def _hash_only_report(row: dict[str, Any], opts: Options) -> dict[str, Any]:
    h = (row.get("sha256") or row.get("md5") or row.get("sha1") or "").lower()
    results = await intel.lookup_hash(h, db.cache_get, db.cache_set) if len(h) == 64 else []
    report = {
        "schema": pipeline.SCHEMA, "engine_version": pipeline.ENGINE_VERSION, "analyzed_at": pipeline._now(),
        "subject": {"filename": None, "size": None, "hashes": {"sha256": h} if len(h) == 64 else {"md5": h},
                    "file_type": {"family": "unknown", "label": "Hash lookup (file not available)",
                                  "executable": False}},
        "static": {}, "strings": {"count": 0, "interesting": []}, "yara": [], "children": [], "payloads": [],
        "emulation": {"status": "skipped", "reason": "the file itself was not available — intel lookup only"},
        "capa": {"status": "skipped", "reason": "the file itself was not available — intel lookup only"},
        "intel": {"hash": results, "indicators": {}, "configured": intel.configured_sources()},
        "evidence": [], "errors": [], "skipped": {}, "timings": {},
        "coverage": {"static": "skipped", "yara": "skipped", "emulation": "skipped", "capa": "skipped",
                     "intel": "ok"},
        "_ioc_sources": {},
    }
    return pipeline.recompute(report)


def _url_only_report(row: dict[str, Any]) -> dict[str, Any]:
    report = {
        "schema": pipeline.SCHEMA, "engine_version": pipeline.ENGINE_VERSION, "analyzed_at": pipeline._now(),
        "subject": {"filename": None, "size": None, "hashes": {},
                    "file_type": {"family": "url", "label": "Web page", "executable": False}},
        "static": {}, "strings": {"count": 0, "interesting": []}, "yara": [], "children": [], "payloads": [],
        "emulation": {"status": "skipped", "reason": "the URL did not serve a file"},
        "capa": {"status": "skipped", "reason": "the URL did not serve a file"},
        "intel": {"hash": [], "indicators": {}, "configured": intel.configured_sources()},
        "evidence": [], "errors": [], "skipped": {}, "timings": {},
        "coverage": {"static": "ok", "yara": "skipped", "emulation": "skipped", "capa": "skipped", "intel": "ok"},
        "_ioc_sources": {},
    }
    return report


async def phase_emulation(row: dict[str, Any], prog: Progress) -> None:
    data = await _sample(row)
    report = row["report"]
    report = await pipeline.run_emulation(report, data, budget=settings.FUNCTION_BUDGET - 30, progress=prog,
                                          cache_get=db.cache_get, cache_set=db.cache_set)
    await _merge_and_save(row["id"], report, "emulation")


async def phase_capa(row: dict[str, Any], prog: Progress) -> None:
    data = await _sample(row)
    report = row["report"]
    report = await pipeline.run_capa(report, data, budget=settings.FUNCTION_BUDGET - 25, progress=prog)
    await _merge_and_save(row["id"], report, "capa")


async def _merge_and_save(analysis_id: str, report: dict[str, Any], phase: str) -> None:
    """emulation and capa may run concurrently: re-read the stored report and merge only our parts."""
    fresh = (await _load(analysis_id))["report"] or {}
    other = "capa" if phase == "emulation" else "emulation"
    for key in (other,):
        if key in fresh:
            report[key] = fresh[key]
    report["coverage"][other] = (fresh.get("coverage") or {}).get(other, report["coverage"].get(other))
    report["evidence"] = [e for e in fresh.get("evidence", []) if e.get("phase") != phase] + \
                         [e for e in report.get("evidence", []) if e.get("phase") == phase]
    if phase == "emulation":
        report["payloads"] = report.get("payloads", [])
    else:
        report["payloads"] = fresh.get("payloads", report.get("payloads", []))
        report.setdefault("_ioc_sources", {}).update({k: v for k, v in (fresh.get("_ioc_sources") or {}).items()
                                                      if k != "static"})
        report.setdefault("intel", {})["indicators"] = (fresh.get("intel") or {}).get("indicators",
                                                                                     report["intel"].get("indicators"))
    report.setdefault("timings", {}).update({k: v for k, v in (fresh.get("timings") or {}).items()
                                             if k not in report["timings"]})
    pipeline.recompute(report)
    await _save(analysis_id, report)


async def phase_finalize(row: dict[str, Any], prog: Progress) -> None:
    report = row["report"] or {}
    prog("ai", 20, "Writing the analyst summary")
    ai_out = None
    if (row.get("options") or {}).get("ai", True) and settings.LLM_API_KEY:
        used = await db.fetchone("select count(*) n from public.rate_events where owner = %s and kind = 'ai' "
                                 "and created_at > now() - interval '1 day'", row["owner"])
        if (used or {}).get("n", 0) < settings.AI_PER_USER_PER_DAY:
            await db.execute("insert into public.rate_events (owner, kind) values (%s, 'ai')", row["owner"])
            ai_out = await ai.summarize(report, row)
        else:
            ai_out = {"error": f"Daily AI summary limit ({settings.AI_PER_USER_PER_DAY}) reached"}

    prog("index", 70, "Indexing techniques and indicators")
    await db.execute("delete from public.technique_hits where analysis_id = %s", row["id"])
    for t in report.get("attck", [])[:80]:
        await db.execute("insert into public.technique_hits (analysis_id, owner, technique_id, confidence) "
                         "values (%s, %s, %s, %s) on conflict do nothing", row["id"], row["owner"], t["id"],
                         t["confidence"])
    iocs = report.get("iocs") or {}
    bad = {v for v, rs in ((report.get("intel") or {}).get("indicators") or {}).items()
           if any(r.get("verdict") == "malicious" for r in rs)}
    rows = [("domain", d) for d in iocs.get("domains", [])[:60]] + [("url", u) for u in iocs.get("urls", [])[:60]] + \
           [("ip", i["value"].split(":")[0]) for i in iocs.get("ips", []) if i.get("scope") == "public"][:40]
    h = (report.get("subject") or {}).get("hashes") or {}
    rows += [("sha256", c["sha256"]) for c in report.get("children", [])[:30]]
    rows += [("sha256", p["sha256"]) for p in report.get("payloads", [])[:20]]
    if rows:
        async with db.connect() as c:
            async with c.cursor() as cur:
                await cur.executemany(
                    "insert into public.ioc_index (analysis_id, owner, type, value, malicious) values (%s,%s,%s,%s,%s) "
                    "on conflict do nothing",
                    [(row["id"], row["owner"], t, v[:500], v in bad) for t, v in rows])

    if row.get("storage_path"):
        prog("cleanup", 90, "Deleting the sample")
        try:
            await storage.delete(row["storage_path"])
        except Exception as e:
            log.warning("sample delete failed: %s", e)
    await db.execute(
        "update public.analyses set status = 'complete', stage = 'complete', progress = 100, message = %s, "
        "ai = %s, storage_path = null, completed_at = now() where id = %s",
        (report.get("verdict") or {}).get("summary", "")[:300], db.jsonb(ai_out) if ai_out else None, row["id"])
    _ = h


PHASES = {"core": phase_core, "emulation": phase_emulation, "capa": phase_capa, "finalize": phase_finalize}


async def run_claimed(task: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
    """Run one claimed task, yielding progress events."""
    phase = task["phase"]
    analysis_id = str(task["analysis_id"])
    prog = Progress(analysis_id, phase)
    yield {"type": "start", "phase": phase, "analysis_id": analysis_id}
    try:
        row = await _load(analysis_id)
    except LookupError:
        await db.execute("update public.tasks set status = 'failed', error = 'analysis deleted' where id = %s",
                         task["id"])
        yield {"type": "error", "phase": phase, "message": "analysis deleted"}
        return

    job = asyncio.create_task(PHASES[phase](row, prog))
    while not job.done():
        try:
            ev = await asyncio.wait_for(prog.queue.get(), timeout=10)
            await prog.persist(ev)
            yield ev
        except asyncio.TimeoutError:
            yield {"type": "heartbeat", "phase": phase}
    while not prog.queue.empty():
        yield prog.queue.get_nowait()

    exc = job.exception()
    if exc is None:
        await db.execute("update public.tasks set status = 'done', finished_at = now(), error = null where id = %s",
                         task["id"])
        yield {"type": "phase_done", "phase": phase}
        return

    msg = f"{type(exc).__name__}: {exc}"
    log.error("phase %s failed for %s: %s", phase, analysis_id, "".join(traceback.format_exception(exc))[-2000:])
    final = task["attempts"] >= 3 or isinstance(exc, (FileNotFoundError, ValueError))
    if phase in ("emulation", "capa"):
        # A failing optional phase must not block the report: record it and move on.
        fresh = await _load(analysis_id)
        rep = fresh["report"] or {}
        if final or task["attempts"] >= 2:
            rep[phase] = {"status": "error", "reason": msg[:300]}
            rep.setdefault("coverage", {})[phase] = "error"
            pipeline.recompute(rep)
            await _save(analysis_id, rep)
            await db.execute("update public.tasks set status = 'failed', error = %s, finished_at = now() where id = %s",
                             msg[:500], task["id"])
        else:
            await db.execute("update public.tasks set status = 'pending', error = %s, "
                             "run_after = now() + interval '20 seconds' where id = %s", msg[:500], task["id"])
    elif final:
        await db.execute("update public.tasks set status = 'failed', error = %s, finished_at = now() where id = %s",
                         msg[:500], task["id"])
        if phase == "core":
            await db.execute("update public.tasks set status = 'skipped' where analysis_id = %s and status = 'pending'",
                             analysis_id)
            await db.execute("update public.analyses set status = 'failed', error = %s, stage = 'failed' where id = %s",
                             msg[:500], analysis_id)
            row = await _load(analysis_id)
            if row.get("storage_path"):
                try:
                    await storage.delete(row["storage_path"])
                    await db.execute("update public.analyses set storage_path = null where id = %s", analysis_id)
                except Exception:
                    pass
        else:
            await db.execute("update public.analyses set status = 'complete', stage = 'complete', progress = 100, "
                             "completed_at = now(), error = %s where id = %s", msg[:500], analysis_id)
    else:
        await db.execute("update public.tasks set status = 'pending', error = %s, run_after = now() + interval "
                         "'15 seconds' where id = %s", msg[:500], task["id"])
    yield {"type": "error", "phase": phase, "message": msg[:300]}


async def claim(analysis_id: str | None = None, phase: str | None = None) -> dict[str, Any] | None:
    return await db.fetchone("select * from public.claim_task(%s, %s)", analysis_id, phase)


def recompute_verdict_only(report: dict[str, Any]) -> dict[str, Any]:
    return verdict.compute(report.get("evidence", []))
