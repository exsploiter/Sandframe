"""AI analyst: an LLM summary grounded strictly in the report's evidence.

The model receives a compact digest of the report (no raw sample bytes) and must cite only what
is in it. Output is JSON so the UI can render sections; if the model is unavailable the report
simply has no AI section.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from sandframe import settings

SYSTEM = """You are a senior malware analyst writing for a SOC. You receive the machine-generated report
of one file or URL from the Sandframe analysis engine. Write ONLY from the evidence given:
never invent behaviour, indicators, families, CVEs or attribution that the data does not contain.
If the evidence is weak or analysis stages were skipped, say so plainly. Defang every URL, domain and IP
you mention (hxxp, [.]). Respond with a single JSON object:
{
 "headline": "one sentence verdict",
 "executive_summary": "3-5 sentences for a non-technical manager",
 "technical_analysis": "markdown, 2-5 short paragraphs: what the sample is, what it does, how we know (cite the evidence sources: static/YARA/capa/emulation/intel)",
 "kill_chain": [{"stage": "e.g. Delivery|Execution|Persistence|C2|Actions", "detail": "..."}],
 "recommended_actions": ["concrete response steps, most urgent first"],
 "detection_ideas": ["hunting/detection ideas tied to the observed indicators or behaviours"],
 "confidence_note": "what limits confidence in this assessment",
 "false_positive_assessment": "if the verdict is clean/low, why; if malicious, how likely a false positive is"
}"""


def digest(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    v = report.get("verdict", {})
    subj = report.get("subject", {})
    iocs = report.get("iocs", {})
    emu = report.get("emulation", {}) if isinstance(report.get("emulation"), dict) else {}
    capa = report.get("capa", {}) if isinstance(report.get("capa"), dict) else {}
    return {
        "kind": analysis.get("kind"),
        "file": {"name": subj.get("filename"), "type": (subj.get("file_type") or {}).get("label"),
                 "size": subj.get("size"), "sha256": (subj.get("hashes") or {}).get("sha256")},
        "url": {k: report.get("url", {}).get(k) for k in ("submitted", "final_url", "rdap")} if report.get("url") else None,
        "verdict": {k: v.get(k) for k in ("label", "score", "confidence", "family", "summary")},
        "top_factors": [{k: f[k] for k in ("title", "detail", "source", "severity")} for f in v.get("factors", [])[:15]],
        "trust_signals": v.get("benign_factors", []),
        "attck": [{"id": t["id"], "name": t["name"], "confidence": t["confidence"], "evidence": t["evidence"][:3]}
                  for t in report.get("attck", [])[:20]],
        "intel": [{k: r.get(k) for k in ("source", "status", "verdict", "family", "detections", "score", "tags")}
                  for r in (report.get("intel", {}).get("hash") or []) if r.get("status") == "found"],
        "iocs": {k: iocs.get(k, [])[:10] for k in ("urls", "domains", "emails", "mutexes", "registry_keys")}
                | {"ips": [i["value"] for i in iocs.get("ips", [])][:10],
                   "suspicious_commands": [s["title"] + ": " + s["match"][:120] for s in iocs.get("suspicious", [])[:10]]},
        "emulation": {"status": emu.get("status"), "reason": emu.get("reason"), "api_calls": emu.get("api_call_count"),
                      "processes": emu.get("processes", [])[:5], "network": emu.get("network", [])[:8],
                      "registry_writes": [r for r in emu.get("registry", []) if r.get("op") == "write_value"][:8],
                      "dropped": emu.get("dropped_files", [])[:5], "unpacked_regions": len(emu.get("dynamic_code", []))},
        "capa": {"status": capa.get("status"), "reason": capa.get("reason"),
                 "capabilities": [c["name"] for c in capa.get("capabilities", [])[:30]]},
        "yara": [{"rule": y["rule"], "description": y.get("description")} for y in report.get("yara", [])[:15]],
        "archive_members": [{"name": c["name"], "verdict": c["verdict"]} for c in report.get("children", [])[:10]],
        "coverage": report.get("coverage"),
    }


async def summarize(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any] | None:
    if not settings.LLM_API_KEY:
        return None
    payload = json.dumps(digest(report, analysis), default=str)[:60000]
    last_err = None
    async with httpx.AsyncClient(timeout=60) as c:
        for model in settings.LLM_MODELS:
            try:
                r = await c.post(
                    f"{settings.LLM_BASE_URL}/chat/completions",
                    headers={"Authorization": f"Bearer {settings.LLM_API_KEY}"},
                    json={"model": model, "temperature": 0.2, "max_tokens": 2500,
                          "response_format": {"type": "json_object"},
                          "messages": [{"role": "system", "content": SYSTEM},
                                       {"role": "user", "content": f"Report digest:\n{payload}"}]},
                )
                if r.status_code in (429, 503, 404, 400):
                    last_err = f"{model}: HTTP {r.status_code}"
                    continue
                r.raise_for_status()
                content = r.json()["choices"][0]["message"]["content"]
                data = json.loads(content)
                data["model"] = model
                return data
            except Exception as e:
                last_err = f"{model}: {type(e).__name__}: {e}"
                continue
    return {"error": (last_err or "unavailable")[:300]}
