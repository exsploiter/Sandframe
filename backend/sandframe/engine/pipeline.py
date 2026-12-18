"""Analysis pipeline, split into independently runnable phases.

  core       identification, hashes, format analysis, strings/IOCs, YARA, archive members,
             threat intel, first verdict                                    (seconds)
  emulation  speakeasy run of the PE / shellcode (or the riskiest archive member),
             scan of unpacked code and dropped files                         (≤ ~2 min)
  capa       capability detection                                            (≤ ~4 min)

Each phase reads the stored report, adds its section and evidence, and recomputes the derived
parts (IOCs, ATT&CK, verdict). Phases can therefore run in separate serverless invocations.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import time
from typing import Any

from sandframe.engine import attck, hashing, identify, strings as strmod, verdict, yara_scan
from sandframe.engine.context import AnalysisContext, Evidence, Options, ProgressFn
from sandframe.engine.formats import archive, documents, pe, script, unix
from sandframe.engine.intel import sources as intel

ENGINE_VERSION = "2.0.0"
SCHEMA = "sandframe.report/2"
CHILD_SCALE = 0.9


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _timed(ctx: AnalysisContext, name: str, fn, *args, **kw):
    t = time.perf_counter()
    try:
        return fn(*args, **kw)
    except Exception as e:  # one broken analyzer must not sink the report
        ctx.error(name, f"{type(e).__name__}: {e}")
        return None
    finally:
        ctx.timings[name] = int((time.perf_counter() - t) * 1000)


# ── Static core (also used for archive members) ─────────────────────────────

def static_analysis(ctx: AnalysisContext) -> dict[str, Any]:
    data, name = ctx.data, ctx.filename
    ctx.emit("identify", 5, "Identifying file type")
    ft = identify.identify(data, name)
    ctx.file_type = ft
    ctx.hashes = hashing.compute_hashes(data)
    stats = hashing.byte_stats(data[:20_000_000])

    mismatch = identify.extension_mismatch(ft, name)
    if mismatch:
        sev = {"critical": 80, "high": 55, "medium": 30}[mismatch["severity"]]
        ctx.add(Evidence("static", "extension_mismatch", "File extension hides the real file type",
                         mismatch["detail"], sev, ["T1036.008"]))
    dbl = identify.has_double_extension(name)
    if dbl:
        ctx.add(Evidence("static", "double_extension", "Deceptive file name", dbl, 45, ["T1036.007"]))

    ctx.emit("static", 15, f"Analyzing {ft['label']}")
    fam = ft["family"]
    section: dict[str, Any] = {}
    if fam == "pe":
        section["pe"] = _timed(ctx, "pe", pe.analyze, ctx)
    elif fam == "elf":
        section["elf"] = _timed(ctx, "elf", unix.analyze_elf, ctx)
    elif fam == "macho":
        section["macho"] = _timed(ctx, "macho", unix.analyze_macho, ctx)
    elif fam == "ooxml":
        section["office"] = _timed(ctx, "office", documents.analyze_ooxml, ctx)
    elif fam == "ole":
        section["office"] = _timed(ctx, "office", documents.analyze_ole, ctx)
    elif fam == "rtf":
        section["rtf"] = _timed(ctx, "rtf", documents.analyze_rtf, ctx)
    elif fam == "pdf":
        section["pdf"] = _timed(ctx, "pdf", documents.analyze_pdf, ctx)
    elif fam == "lnk":
        section["lnk"] = _timed(ctx, "lnk", documents.analyze_lnk, ctx)
    elif fam == "script":
        section["script"] = _timed(ctx, "script", script.analyze, ctx)
    elif fam == "html":
        section["html"] = _timed(ctx, "html", script.analyze_html, ctx)

    members: list[tuple[str, bytes]] = []
    if fam in ("archive", "apk", "jar"):
        res = _timed(ctx, "archive", archive.extract, ctx)
        if res:
            section["archive"], members = res

    ctx.emit("strings", 30, "Extracting strings and indicators")
    strs = _timed(ctx, "strings", strmod.extract_strings, data[:30_000_000]) or []
    extra = "\n".join(ctx.report.pop("_extra_text", []))
    mined = _timed(ctx, "iocs", strmod.mine, strs, extra) or {}
    _command_evidence(ctx, mined, "static")

    ctx.emit("yara", 40, f"Scanning with {yara_scan.rule_count()} YARA rules")
    yara_hits = _timed(ctx, "yara", yara_scan.scan, ctx) or []

    children = []
    if members and ctx.options.recurse_archives and ctx.depth < ctx.options.max_depth:
        ctx.emit("archive", 50, f"Analyzing {len(members)} archive member(s)")
        for mname, blob in members:
            if ctx.remaining() < 60:
                ctx.skip("archive_members", "time budget reached")
                break
            children.append(_analyze_child(ctx, mname, blob))

    return {
        "subject": {
            "filename": name,
            "size": len(data),
            "file_type": ft,
            "hashes": ctx.hashes,
            "extension_mismatch": mismatch,
            "double_extension": dbl,
        },
        "stats": stats,
        "static": section,
        "strings": {"count": len(strs), "interesting": strmod.interesting(strs)},
        "_ioc_sources": {"static": mined},
        "yara": yara_hits,
        "children": children,
    }


def _analyze_child(parent: AnalysisContext, name: str, blob: bytes) -> dict[str, Any]:
    child = AnalysisContext(blob, name, options=parent.options, deadline=parent.deadline, depth=parent.depth + 1)
    rep = static_analysis(child)
    ev = [e.to_dict() for e in child.evidence]
    v = verdict.compute(ev, [], {"static": "ok"}, child.file_type)
    for e in child.evidence:
        if e.benign:
            continue
        parent.add(Evidence("child", e.category, f"{name}: {e.title}", e.detail, int(e.severity * CHILD_SCALE),
                            e.attck, family=e.family, child_source=e.child_source or e.source))
    return {
        "name": name,
        "size": len(blob),
        "sha256": rep["subject"]["hashes"]["sha256"],
        "md5": rep["subject"]["hashes"]["md5"],
        "file_type": rep["subject"]["file_type"],
        "verdict": {"score": v["score"], "label": v["label"], "summary": v["summary"]},
        "evidence": ev,
        "yara": rep["yara"],
        "static": rep["static"],
        "iocs": rep["_ioc_sources"]["static"],
        "children": rep["children"],
    }


def _command_evidence(ctx: AnalysisContext, mined: dict[str, Any], source: str) -> None:
    for hit in mined.get("suspicious", []):
        ctx.add(Evidence(source, f"cmd:{hit['category']}", hit["title"], hit["match"], hit["severity"], hit["attck"]))


# ── Derived sections ─────────────────────────────────────────────────────────

IOC_LIST_KEYS = ("urls", "domains", "emails", "registry_keys", "file_paths", "pdb_paths", "user_agents", "mutexes",
                 "cves", "messaging")


def merge_iocs(report: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {k: [] for k in IOC_LIST_KEYS}
    merged.update({"ips": [], "wallets": [], "base64": [], "suspicious": []})
    seen: dict[str, set] = {k: set() for k in merged}
    sources = dict(report.get("_ioc_sources", {}))
    for ch in report.get("children", []):
        sources[f"member:{ch['name']}"] = ch.get("iocs") or {}
    for src, mined in sources.items():
        for k in IOC_LIST_KEYS:
            for v in mined.get(k, []):
                if v not in seen[k]:
                    seen[k].add(v)
                    merged[k].append(v)
        for ip in mined.get("ips", []):
            if ip["value"] not in seen["ips"]:
                seen["ips"].add(ip["value"])
                merged["ips"].append(ip)
        for w in mined.get("wallets", []):
            if w["address"] not in seen["wallets"]:
                seen["wallets"].add(w["address"])
                merged["wallets"].append(w)
        for b in mined.get("base64", [])[:20]:
            if b["encoded"] not in seen["base64"]:
                seen["base64"].add(b["encoded"])
                merged["base64"].append(b)
        for s in mined.get("suspicious", []):
            key = s["category"]
            if key not in seen["suspicious"]:
                seen["suspicious"].add(key)
                merged["suspicious"].append({**s, "found_in": src})
    # Network indicators observed by the emulator are first-class.
    emu = report.get("emulation") or {}
    for n in emu.get("network", []) if isinstance(emu, dict) else []:
        host = n.get("server")
        if host and host not in seen["domains"] and not host.replace(".", "").isdigit():
            seen["domains"].add(host)
            merged["domains"].append(host)
    return merged


def network_indicators(iocs: dict[str, Any], limit: int = 20) -> list[dict[str, str]]:
    out = [{"type": "url", "value": u} for u in iocs.get("urls", [])[:8]]
    out += [{"type": "domain", "value": d} for d in iocs.get("domains", [])[:10]]
    out += [{"type": "ip", "value": i["value"].split(":")[0]} for i in iocs.get("ips", []) if i["scope"] == "public"][:6]
    return out[:limit]


def recompute(report: dict[str, Any]) -> dict[str, Any]:
    report["iocs"] = merge_iocs(report)
    intel_sec = report.get("intel") or {}
    ev = list(report.get("evidence", [])) + verdict.intel_evidence(intel_sec.get("hash", []),
                                                                   intel_sec.get("indicators", {}))
    report["attck"] = attck.build(ev, report.get("capa"))
    report["verdict"] = verdict.compute(ev, intel_sec.get("hash", []), report.get("coverage", {}),
                                        (report.get("subject") or {}).get("file_type"))
    report["updated_at"] = _now()
    return report


# ── Phase: core ──────────────────────────────────────────────────────────────

async def run_core(data: bytes, filename: str, options: Options | None = None, progress: ProgressFn | None = None,
                   budget: float = 200, cache_get=None, cache_set=None) -> dict[str, Any]:
    options = options or Options()
    ctx = AnalysisContext(data, filename or "sample", options=options, progress=progress,
                          deadline=time.monotonic() + budget)
    t0 = time.perf_counter()
    sha256 = hashlib.sha256(data).hexdigest()

    intel_task = None
    if options.intel:
        intel_task = asyncio.create_task(intel.lookup_hash(sha256, cache_get, cache_set))

    core = await asyncio.to_thread(static_analysis, ctx)
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "engine_version": ENGINE_VERSION,
        "analyzed_at": _now(),
        **core,
        "emulation": {"status": "pending"},
        "capa": {"status": "pending"},
        "payloads": [],
        "intel": {"hash": [], "indicators": {}, "configured": intel.configured_sources()},
        "evidence": [{**e.to_dict(), "phase": "core"} for e in ctx.evidence],
        "errors": ctx.errors,
        "skipped": ctx.skipped,
        "timings": ctx.timings,
        "coverage": {"static": "ok", "yara": "ok" if "yara" not in {e["stage"] for e in ctx.errors} else "error"},
    }

    # Decide which later phases apply, and to which bytes.
    target = pick_dynamic_target(report)
    if target is None:
        report["emulation"] = {"status": "skipped", "reason": "no Windows executable or shellcode to emulate"}
        report["capa"] = {"status": "skipped", "reason": "no native or .NET executable to analyze"}
    else:
        report["dynamic_target"] = target
        ft = target["file_type"]
        if not options.emulate:
            report["emulation"] = {"status": "skipped", "reason": "disabled for this submission"}
        elif ft.get("family") != "pe" and ft.get("family") != "unknown":
            report["emulation"] = {"status": "skipped", "reason": f"{ft.get('label')} is not emulated"}
        elif ft.get("dotnet"):
            report["emulation"] = {"status": "skipped", "reason": ".NET assemblies are not emulated (no CLR)"}
        if not options.capa:
            report["capa"] = {"status": "skipped", "reason": "disabled for this submission"}
        elif ft.get("family") not in ("pe", "elf"):
            report["capa"] = {"status": "skipped", "reason": f"capa does not support {ft.get('label')}"}
        elif target["size"] > CAPA_MAX_SIZE and not ft.get("dotnet"):
            report["capa"] = {"status": "skipped",
                              "reason": f"{target['size'] // 1024} KB is over the {CAPA_MAX_SIZE // 1024} KB "
                                        "serverless limit for capa's code analysis"}
    for k in ("emulation", "capa"):
        report["coverage"][k] = report[k]["status"] if report[k]["status"] != "pending" else "pending"

    ctx.emit("intel", 70, "Querying threat intelligence")
    if intel_task:
        report["intel"]["hash"] = await intel_task
        report["coverage"]["intel"] = "ok"
        merged = merge_iocs(report)
        indicators = network_indicators(merged)
        if indicators:
            report["intel"]["indicators"] = await intel.enrich_indicators(indicators, cache_get=cache_get,
                                                                         cache_set=cache_set)
    else:
        report["coverage"]["intel"] = "skipped"

    report["timings"]["core_total"] = int((time.perf_counter() - t0) * 1000)
    ctx.emit("verdict", 90, "Computing verdict")
    return recompute(report)


CAPA_MAX_SIZE = 1_500_000


def pick_dynamic_target(report: dict[str, Any]) -> dict[str, Any] | None:
    """The file itself, or for archives the riskiest executable member (depth 1)."""
    ft = report["subject"]["file_type"]
    if ft["family"] in ("pe", "elf") or (ft["family"] == "unknown" and 64 <= report["subject"]["size"] <= 1_000_000):
        return {"kind": "self", "name": report["subject"]["filename"], "file_type": ft, "size": report["subject"]["size"],
                "sha256": report["subject"]["hashes"]["sha256"]}
    best = None
    for ch in report.get("children", []):
        cft = ch["file_type"]
        if cft["family"] in ("pe", "elf"):
            if best is None or ch["verdict"]["score"] > best["verdict"]["score"]:
                best = ch
    if best:
        return {"kind": "member", "name": best["name"], "file_type": best["file_type"], "size": best["size"],
                "sha256": best["sha256"]}
    return None


def resolve_target_bytes(data: bytes, filename: str, report: dict[str, Any]) -> bytes | None:
    t = report.get("dynamic_target")
    if not t:
        return None
    if t["kind"] == "self":
        return data
    ctx = AnalysisContext(data, filename, options=Options())
    ctx.file_type = report["subject"]["file_type"]
    _sec, members = archive.extract(ctx)
    for name, blob in members:
        if name == t["name"] and hashlib.sha256(blob).hexdigest() == t["sha256"]:
            return blob
    return None


def _load_ctx(report: dict[str, Any], data: bytes, name: str, budget: float, progress) -> AnalysisContext:
    ctx = AnalysisContext(data, name, deadline=time.monotonic() + budget, progress=progress)
    ctx.file_type = report["dynamic_target"]["file_type"]
    return ctx


def _append_evidence(report: dict[str, Any], ctx: AnalysisContext, phase: str) -> None:
    keep = [e for e in report.get("evidence", []) if e.get("phase") != phase]
    for e in ctx.evidence:
        keep.append({**e.to_dict(), "phase": phase})
    report["evidence"] = keep
    report.setdefault("errors", []).extend(ctx.errors)


# ── Phase: emulation ─────────────────────────────────────────────────────────

async def run_emulation(report: dict[str, Any], data: bytes, budget: float = 200, progress: ProgressFn | None = None,
                        cache_get=None, cache_set=None) -> dict[str, Any]:
    from sandframe.engine import emulation

    target = resolve_target_bytes(data, report["subject"]["filename"], report)
    if target is None:
        report["emulation"] = {"status": "error", "reason": "could not locate the target bytes"}
        report["coverage"]["emulation"] = "error"
        return recompute(report)
    name = report["dynamic_target"]["name"]
    ctx = _load_ctx(report, target, name, budget, progress)
    ctx.emit("emulation", 10, f"Emulating {name}")
    t = time.perf_counter()
    seconds = int(max(20, min(120, budget - 60)))
    section, payloads = await asyncio.to_thread(emulation.run, ctx, seconds)
    section["target"] = name
    report["emulation"] = section
    report["coverage"]["emulation"] = section["status"] if section["status"] in ("ok", "skipped") else "error"

    ctx.emit("payloads", 70, f"Scanning {len(payloads)} extracted payload(s)")
    out_payloads = []
    for label, blob in payloads:
        pft = identify.identify(blob, "")
        hits = yara_scan.scan(ctx, blob, label=label)
        out_payloads.append({"label": label, "size": len(blob), "sha256": hashing.compute_hashes(blob)["sha256"],
                             "file_type": pft, "entropy": round(hashing.entropy_fast(blob), 3), "yara": hits})
    report["payloads"] = out_payloads

    extra = "\n".join(ctx.report.pop("_extra_text", []))
    if extra:
        mined = strmod.mine([], extra)
        report.setdefault("_ioc_sources", {})["emulation"] = mined
        _command_evidence(ctx, mined, "emulation")
    _append_evidence(report, ctx, "emulation")
    report.setdefault("timings", {})["emulation"] = int((time.perf_counter() - t) * 1000)

    # Enrich indicators the emulator surfaced that the core phase had not seen.
    if report.get("coverage", {}).get("intel") == "ok":
        merged = merge_iocs(report)
        known = set((report.get("intel") or {}).get("indicators", {}))
        new = [i for i in network_indicators(merged) if i["value"] not in known]
        if new:
            more = await intel.enrich_indicators(new, limit=10, cache_get=cache_get, cache_set=cache_set)
            report["intel"]["indicators"].update(more)
    return recompute(report)


# ── Phase: capa ──────────────────────────────────────────────────────────────

async def run_capa(report: dict[str, Any], data: bytes, budget: float = 260,
                   progress: ProgressFn | None = None) -> dict[str, Any]:
    from sandframe.engine import capa_runner

    target = resolve_target_bytes(data, report["subject"]["filename"], report)
    if target is None:
        report["capa"] = {"status": "error", "reason": "could not locate the target bytes"}
        report["coverage"]["capa"] = "error"
        return recompute(report)
    name = report["dynamic_target"]["name"]
    ctx = _load_ctx(report, target, name, budget, progress)
    ctx.emit("capa", 10, f"Detecting capabilities in {name}")
    t = time.perf_counter()
    section = await asyncio.to_thread(capa_runner.run, ctx, int(max(30, budget - 20)))
    section["target"] = name
    report["capa"] = section
    report["coverage"]["capa"] = section["status"] if section["status"] in ("ok",) else (
        "skipped" if section["status"] == "unavailable" else "error")
    _append_evidence(report, ctx, "capa")
    report.setdefault("timings", {})["capa"] = int((time.perf_counter() - t) * 1000)
    return recompute(report)


async def analyze_all(data: bytes, filename: str, options: Options | None = None,
                      progress: ProgressFn | None = None) -> dict[str, Any]:
    """Run every phase in one process (CLI / tests)."""
    report = await run_core(data, filename, options, progress)
    if report["emulation"]["status"] == "pending":
        report = await run_emulation(report, data, progress=progress)
    if report["capa"]["status"] == "pending":
        report = await run_capa(report, data, progress=progress)
    return report


def public_view(report: dict[str, Any]) -> dict[str, Any]:
    """Strip internal keys before sending a report to clients."""
    return {k: v for k, v in report.items() if not k.startswith("_")}
