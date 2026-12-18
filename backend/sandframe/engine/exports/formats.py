"""Report exports: STIX 2.1 bundle, MISP event, IOC CSV, generated YARA rule, Sigma-style hunting notes."""

from __future__ import annotations

import csv
import datetime as dt
import io
import re
import uuid
from typing import Any

NS = uuid.UUID("6a3c2d58-1f3e-4b8a-9b2a-5f3c6a1e7d10")


def _sid(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + ':' + value)}"


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def stix_bundle(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    now = _now()
    v = report.get("verdict", {})
    h = (report.get("subject") or {}).get("hashes") or {}
    objs: list[dict[str, Any]] = []
    identity = {"type": "identity", "spec_version": "2.1", "id": _sid("identity", "sandframe"), "created": now,
                "modified": now, "name": "Sandframe", "identity_class": "system"}
    objs.append(identity)
    sha = h.get("sha256") or analysis.get("sha256") or ""
    malicious = v.get("label") in ("malicious", "suspicious")
    malware = None
    if sha:
        pattern = f"[file:hashes.'SHA-256' = '{sha}']"
        if h.get("md5"):
            pattern = f"[file:hashes.'SHA-256' = '{sha}' OR file:hashes.MD5 = '{h['md5']}']"
        ind = {"type": "indicator", "spec_version": "2.1", "id": _sid("indicator", sha), "created": now,
               "modified": now, "created_by_ref": identity["id"],
               "name": f"{(report.get('subject') or {}).get('filename') or sha[:16]} ({v.get('label')})",
               "description": v.get("summary", ""), "pattern": pattern, "pattern_type": "stix",
               "valid_from": now, "indicator_types": ["malicious-activity" if malicious else "anomalous-activity"],
               "confidence": {"high": 85, "medium": 60, "low": 30}.get(v.get("confidence"), 50),
               "labels": [v.get("label", "unknown")]}
        objs.append(ind)
        if malicious:
            malware = {"type": "malware", "spec_version": "2.1", "id": _sid("malware", v.get("family") or sha),
                       "created": now, "modified": now, "created_by_ref": identity["id"],
                       "name": v.get("family") or f"Sample {sha[:12]}", "is_family": bool(v.get("family")),
                       "malware_types": ["unknown"]}
            objs.append(malware)
            objs.append({"type": "relationship", "spec_version": "2.1", "id": _sid("relationship", ind["id"] + "ind"),
                         "created": now, "modified": now, "relationship_type": "indicates",
                         "source_ref": ind["id"], "target_ref": malware["id"]})
    iocs = report.get("iocs", {})
    for kind, values, pat in (
        ("domain", iocs.get("domains", [])[:50], "[domain-name:value = '{}']"),
        ("url", iocs.get("urls", [])[:50], "[url:value = '{}']"),
        ("ip", [i["value"].split(":")[0] for i in iocs.get("ips", []) if i.get("scope") == "public"][:50],
         "[ipv4-addr:value = '{}']"),
    ):
        for val in values:
            bad = any(r.get("verdict") == "malicious" for r in (report.get("intel", {}).get("indicators", {})
                                                              .get(val, [])))
            o = {"type": "indicator", "spec_version": "2.1", "id": _sid("indicator", kind + val), "created": now,
                 "modified": now, "created_by_ref": identity["id"], "name": f"{kind}: {val}",
                 "pattern": pat.format(_esc(val)), "pattern_type": "stix", "valid_from": now,
                 "indicator_types": ["malicious-activity" if bad else "anomalous-activity"],
                 "description": "Extracted from sample" + (" — known malicious" if bad else "")}
            objs.append(o)
            if malware:
                objs.append({"type": "relationship", "spec_version": "2.1",
                             "id": _sid("relationship", o["id"] + malware["id"]), "created": now, "modified": now,
                             "relationship_type": "indicates", "source_ref": o["id"], "target_ref": malware["id"]})
    for t in report.get("attck", []):
        ap = {"type": "attack-pattern", "spec_version": "2.1", "id": _sid("attack-pattern", t["id"]), "created": now,
              "modified": now, "name": t["name"],
              "external_references": [{"source_name": "mitre-attack", "external_id": t["id"], "url": t.get("url")}]}
        objs.append(ap)
        if malware:
            objs.append({"type": "relationship", "spec_version": "2.1", "id": _sid("relationship", malware["id"] + t["id"]),
                         "created": now, "modified": now, "relationship_type": "uses", "source_ref": malware["id"],
                         "target_ref": ap["id"], "description": "; ".join(t["evidence"][:3])})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


def misp_event(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    v = report.get("verdict", {})
    subj = report.get("subject") or {}
    h = subj.get("hashes") or {}
    attrs = []

    def add(t: str, cat: str, val: str, ids: bool = True, comment: str = "") -> None:
        attrs.append({"uuid": str(uuid.uuid5(NS, t + val)), "type": t, "category": cat, "value": val, "to_ids": ids,
                      "comment": comment})

    for t in ("md5", "sha1", "sha256", "ssdeep"):
        if h.get(t):
            add(t, "Payload delivery", h[t], t != "ssdeep")
    if subj.get("filename"):
        add("filename", "Payload delivery", subj["filename"], False)
    pe = (report.get("static") or {}).get("pe") or {}
    if pe.get("imphash"):
        add("imphash", "Payload delivery", pe["imphash"], False)
    iocs = report.get("iocs", {})
    for d in iocs.get("domains", [])[:100]:
        add("domain", "Network activity", d)
    for u in iocs.get("urls", [])[:100]:
        add("url", "Network activity", u)
    for i in iocs.get("ips", [])[:100]:
        if i.get("scope") == "public":
            add("ip-dst", "Network activity", i["value"].split(":")[0])
    for m in iocs.get("mutexes", [])[:30]:
        add("mutex", "Artifacts dropped", m)
    for r in iocs.get("registry_keys", [])[:30]:
        add("regkey", "Persistence mechanism", r, False)
    for w in iocs.get("wallets", [])[:20]:
        add("btc" if w["coin"] == "BTC" else "text", "Financial fraud", w["address"])
    tags = [{"name": f"sandframe:verdict=\"{v.get('label')}\""}]
    if v.get("family"):
        tags.append({"name": f"malware-family:\"{v['family']}\""})
    tags += [{"name": f"misp-galaxy:mitre-attack-pattern=\"{t['name']} - {t['id']}\""} for t in report.get("attck", [])[:30]]
    return {"Event": {
        "uuid": str(uuid.uuid5(NS, "event" + str(h.get("sha256") or analysis.get("id", "")))),
        "info": f"Sandframe: {subj.get('filename') or analysis.get('source_url') or h.get('sha256')} — "
                f"{v.get('label')} {v.get('score')}/100",
        "date": dt.date.today().isoformat(), "threat_level_id": {"malicious": "1", "suspicious": "2"}.get(
            v.get("label"), "3"), "analysis": "2", "distribution": "0", "Attribute": attrs, "Tag": tags,
    }}


def ioc_csv(report: dict[str, Any]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["type", "value", "reputation", "source"])
    h = (report.get("subject") or {}).get("hashes") or {}
    for t in ("sha256", "sha1", "md5"):
        if h.get(t):
            w.writerow([t, h[t], report.get("verdict", {}).get("label", ""), "sample"])
    ind = report.get("intel", {}).get("indicators", {})

    def rep(v: str) -> str:
        return "malicious" if any(r.get("verdict") == "malicious" for r in ind.get(v, [])) else ""

    iocs = report.get("iocs", {})
    for kind in ("urls", "domains", "emails", "mutexes", "registry_keys", "file_paths", "user_agents"):
        for v in iocs.get(kind, []):
            w.writerow([kind.rstrip("s"), v, rep(v), "extracted"])
    for i in iocs.get("ips", []):
        w.writerow(["ip", i["value"], rep(i["value"].split(":")[0]), i["scope"]])
    for wl in iocs.get("wallets", []):
        w.writerow([f"wallet-{wl['coin'].lower()}", wl["address"], "", "extracted"])
    for p in report.get("payloads", []):
        w.writerow(["sha256", p["sha256"], "", p["label"]])
    for ch in report.get("children", []):
        w.writerow(["sha256", ch["sha256"], ch["verdict"]["label"], f"archive member {ch['name']}"])
    return out.getvalue()


def _yara_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def generate_yara(report: dict[str, Any]) -> str:
    """A starting-point hunting rule from distinctive strings, imphash and section hashes."""
    subj = report.get("subject") or {}
    h = subj.get("hashes") or {}
    ft = subj.get("file_type") or {}
    name = re.sub(r"[^A-Za-z0-9_]", "_", (report.get("verdict", {}).get("family") or subj.get("filename") or "sample"))
    name = f"SF_{name[:40]}_{h.get('sha256', '')[:8]}"
    candidates: list[str] = []
    iocs = report.get("iocs", {})
    for key in ("urls", "domains", "mutexes", "pdb_paths", "user_agents"):
        candidates += iocs.get(key, [])[:4]
    for s in (report.get("strings") or {}).get("interesting", []):
        if 8 <= len(s) <= 80 and not re.search(r"(microsoft|windows\\system32|kernel32|ntdll|\.dll$)", s, re.I):
            candidates.append(s)
    seen, picked = set(), []
    for c in candidates:
        if c not in seen and 6 <= len(c) <= 120:
            seen.add(c)
            picked.append(c)
        if len(picked) >= 12:
            break
    lines = [f"rule {name}", "{", "    meta:",
             '        author = "Sandframe (auto-generated — review before deploying)"',
             f'        date = "{dt.date.today().isoformat()}"',
             f'        hash = "{h.get("sha256", "")}"',
             f'        description = "{_yara_str(report.get("verdict", {}).get("summary", ""))[:200]}"']
    pe = (report.get("static") or {}).get("pe") or {}
    uses_pe = ft.get("family") == "pe"
    if picked:
        lines.append("    strings:")
        for i, s in enumerate(picked):
            lines.append(f'        $s{i} = "{_yara_str(s)}" ascii wide')
    lines.append("    condition:")
    conds = []
    if uses_pe:
        conds.append("uint16(0) == 0x5A4D")
    elif ft.get("family") == "elf":
        conds.append("uint32(0) == 0x464C457F")
    conds.append(f"filesize < {max(1, (subj.get('size') or 1024) * 3 // 1024)}KB")
    alt = []
    if picked:
        alt.append(f"{max(1, min(len(picked), (len(picked) + 1) // 2))} of ($s*)")
    if uses_pe and pe.get("imphash"):
        alt.append(f'pe.imphash() == "{pe["imphash"]}"')
    if alt:
        conds.append("(" + " or ".join(alt) + ")")
    if uses_pe and pe.get("imphash"):
        lines.insert(0, 'import "pe"\n')
    lines.append("        " + " and\n        ".join(conds))
    lines.append("}")
    return "\n".join(lines) + "\n"
