"""Explainable verdict.

score = 100 × (1 − Π(1 − wᵢ·sᵢ/100)) over de-duplicated evidence, where sᵢ is the evidence
severity and wᵢ the reliability of its source. This is order-independent (same input → same
score), saturates instead of overflowing, and each factor's marginal contribution is reported.

Benign evidence (valid signature from a known publisher, known-good hash) scales the result
down; strong intel (sample known to MalwareBazaar, many AV detections) sets a floor. Both are
listed as factors so the final number can be reproduced by hand.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

SOURCE_WEIGHT = {"intel": 1.0, "yara": 0.95, "emulation": 0.9, "capa": 0.75, "static": 0.8, "ioc": 0.85}
WEAK_STATIC = ("imports_", "elf_", "macho_")
LABELS = [(70, "malicious"), (40, "suspicious"), (20, "low"), (0, "clean")]


def _weight(ev: dict[str, Any]) -> float:
    src = ev["source"].split(":")[0]
    if src == "child":
        src = ev.get("child_source", "static")
    w = SOURCE_WEIGHT.get(src, 0.7)
    if src == "static" and ev["category"].startswith(WEAK_STATIC):
        w *= 0.75
    return w


def _dedupe(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    best: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in evidence:
        k = (ev["source"].split(":")[0], ev["category"])
        if k not in best or ev["severity"] > best[k]["severity"]:
            best[k] = ev
    return list(best.values())


def intel_evidence(intel_hash: list[dict[str, Any]], indicators: dict[str, list[dict]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def ev(cat: str, title: str, detail: str, sev: int, attck=None, benign=False):
        out.append({"source": "intel", "category": cat, "title": title, "detail": detail, "severity": sev,
                    "attck": attck or [], "benign": benign})

    for r in intel_hash or []:
        if r.get("status") != "found":
            continue
        s = r["source"]
        fam = r.get("family") or ""
        if s == "MalwareBazaar":
            ev("mb_known", "Known malware sample (MalwareBazaar)", f"{fam} — first seen {r.get('first_seen')}", 92)
        elif s == "VirusTotal":
            d = r.get("detections") or {}
            m, t = d.get("malicious", 0), d.get("total", 0)
            if m >= 10:
                ev("vt_detections", f"{m}/{t} antivirus engines detect it (VirusTotal)", fam, 90)
            elif m >= 5:
                ev("vt_detections", f"{m}/{t} antivirus engines detect it (VirusTotal)", fam, 75)
            elif m >= 2:
                ev("vt_detections", f"{m}/{t} antivirus engines detect it (VirusTotal)", fam, 40)
            elif m == 1:
                ev("vt_detections", f"1/{t} engine detects it (VirusTotal) — possibly a false positive", fam, 15)
            elif t >= 40:
                ev("vt_clean", f"0/{t} engines detect it (VirusTotal)", "", 25, benign=True)
        elif s == "Hybrid Analysis":
            v = (r.get("verdict") or "").lower()
            if v == "malicious":
                ev("ha_verdict", "Hybrid Analysis verdict: malicious", f"{fam} threat score {r.get('threat_score')}", 80)
            elif v == "suspicious":
                ev("ha_verdict", "Hybrid Analysis verdict: suspicious", f"threat score {r.get('threat_score')}", 45)
        elif s == "Triage":
            sc = r.get("score") or 0
            if sc >= 8:
                ev("triage_score", f"Triage sandbox score {sc}/10", fam, 85)
            elif sc >= 5:
                ev("triage_score", f"Triage sandbox score {sc}/10", fam, 45)
            for cfg in r.get("malware_config") or []:
                if cfg.get("c2"):
                    ev("triage_config", "Malware configuration extracted by Triage",
                       f"{cfg.get('family')}: C2 {', '.join(cfg['c2'][:3])}", 90, ["T1071"])
                    break
        elif s == "ThreatFox":
            ev("threatfox_hash", "Hash listed on ThreatFox", fam, 85)
        elif s == "URLhaus":
            ev("urlhaus_payload", "Payload distributed by malware URLs (URLhaus)", fam, 80, ["T1105"])
        elif s == "AlienVault OTX":
            n = r.get("pulses") or 0
            ev("otx_pulses", f"Referenced in {n} OTX threat pulse(s)",
               (fam + " — " if fam else "") + "pulses also list legitimate tools abused by attackers",
               25 if fam else 12)
        elif s == "CIRCL hashlookup" and (r.get("trust") or 0) >= 50:
            ev("known_good", "Known file in NSRL / CIRCL hashlookup",
               f"{r.get('file_name') or ''} {r.get('product') or ''} (trust {r.get('trust')})", 70, benign=True)

    bad = []
    for value, results in (indicators or {}).items():
        for r in results:
            if r.get("status") == "found" and r.get("verdict") == "malicious":
                bad.append(f"{value} ({r['source']}{': ' + r['family'] if r.get('family') else ''})")
                break
    if bad:
        ev("malicious_ioc", f"{len(bad)} embedded network indicator(s) are known-malicious",
           "; ".join(bad[:5]), min(90, 55 + 10 * (len(bad) - 1)), ["T1071"])
    return out


def compute(evidence: list[dict[str, Any]], intel_hash: list[dict[str, Any]] | None = None,
            coverage: dict[str, str] | None = None, file_type: dict[str, Any] | None = None) -> dict[str, Any]:
    ev = _dedupe(evidence)
    bad = sorted((e for e in ev if not e.get("benign") and e["severity"] > 0), key=lambda e: -e["severity"] * _weight(e))
    good = [e for e in ev if e.get("benign")]

    survive = 1.0
    factors = []
    for e in bad:
        p = min(0.97, _weight(e) * e["severity"] / 100)
        before = 1 - survive
        survive *= (1 - p)
        factors.append({"title": e["title"], "detail": e.get("detail", ""), "source": e["source"],
                        "severity": e["severity"], "contribution": round(100 * ((1 - survive) - before), 1),
                        "attck": e.get("attck", []), "kind": "risk"})
    raw = 100 * (1 - survive)
    score = raw

    adjustments = []
    intel_bad = max((e["severity"] for e in bad if e["source"] == "intel"), default=0)
    strong_bad = max((e["severity"] for e in bad if e["source"] in ("intel", "emulation", "yara")), default=0)

    for g in sorted(good, key=lambda e: -e["severity"]):
        if intel_bad >= 75:
            adjustments.append({"title": g["title"], "detail": "ignored: intel reports this file as malicious",
                                "effect": 0, "kind": "trust"})
            continue
        factor = 1 - g["severity"] / 100 * (0.55 if strong_bad >= 70 else 1.0)
        new = score * factor
        adjustments.append({"title": g["title"], "detail": g.get("detail", ""), "effect": round(new - score, 1),
                            "kind": "trust"})
        score = new

    floor_reason = None
    if intel_bad >= 85:
        floor = 85 if intel_bad < 90 else 90
        if score < floor:
            floor_reason = f"Floor {floor}: high-confidence threat intelligence"
            score = floor
    critical_mask = [e for e in bad if e["category"] in ("extension_mismatch",) and e["severity"] >= 75]
    if critical_mask and score < 75:
        score = 75
        floor_reason = "Floor 75: executable disguised as a document/media file"
    if floor_reason:
        adjustments.append({"title": floor_reason, "detail": "", "effect": 0, "kind": "floor"})

    score = int(round(max(0, min(100, score))))
    label = next(l for t, l in LABELS if score >= t)

    cov = coverage or {}
    executable = bool((file_type or {}).get("executable"))
    ran = [k for k, v in cov.items() if v == "ok"]
    intel_found = any(r.get("status") == "found" for r in (intel_hash or []))
    if intel_found or ("emulation" in ran and "capa" in ran):
        confidence = "high"
    elif not executable or "emulation" in ran or "capa" in ran or strong_bad >= 70:
        confidence = "medium"
    else:
        confidence = "low"

    families = Counter()
    weights = {"MalwareBazaar": 3, "Triage": 3, "ThreatFox": 2, "VirusTotal": 2, "Hybrid Analysis": 2, "URLhaus": 1,
               "AlienVault OTX": 1}
    for r in intel_hash or []:
        if r.get("status") == "found" and r.get("family"):
            for fam in str(r["family"]).split(","):
                f = fam.strip().split("/")[-1].strip()
                if f and f.lower() not in ("unknown", "none", "malware", "trojan", "generic"):
                    families[f.lower()] += weights.get(r["source"], 1)
    for e in bad:
        if e["source"] == "yara" and e.get("family"):
            families[e["family"].lower()] += 2
    family = None
    if families:
        top, _n = families.most_common(1)[0]
        family = top.title() if top.islower() else top

    summary = _summary(label, score, factors, adjustments, family)
    return {
        "score": score,
        "label": label,
        "confidence": confidence,
        "family": family,
        "raw_score": round(raw, 1),
        "summary": summary,
        "factors": factors[:40],
        "adjustments": adjustments,
        "benign_factors": [{"title": g["title"], "detail": g.get("detail", "")} for g in good],
        "evidence_count": len(ev),
        "formula": "score = 100 × (1 − Π(1 − weight × severity/100)), then trust scaling and intel floors",
    }


def _summary(label: str, score: int, factors: list[dict], adj: list[dict], family: str | None) -> str:
    top = [f["title"] for f in factors[:3]]
    if label == "malicious":
        head = f"Malicious{' (' + family + ')' if family else ''}"
    elif label == "suspicious":
        head = "Suspicious"
    elif label == "low":
        head = "Low risk"
    else:
        head = "No malicious indicators found"
    if top and label != "clean":
        return f"{head} — {score}/100. Main reasons: " + "; ".join(top) + "."
    trust = [a["title"] for a in adj if a["kind"] == "trust" and a["effect"] < 0]
    if trust:
        return f"{head} — {score}/100. Trust signals: " + "; ".join(trust[:2]) + "."
    return f"{head} — {score}/100."
