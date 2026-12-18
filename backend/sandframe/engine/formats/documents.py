"""Office (OLE2 / OOXML / RTF), PDF and LNK analysis."""

from __future__ import annotations

import io
import re
import zipfile
import zlib
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence

# Keyword types reported by olevba → (category, severity, attck)
OLEVBA_KEYWORDS = {
    "AutoExec": ("macro_autoexec", 30, ["T1204.002"]),
    "Suspicious": ("macro_suspicious", 0, []),
    "IOC": ("macro_ioc", 0, []),
    "Hex String": ("macro_obfuscation", 10, ["T1027"]),
    "Base64 String": ("macro_obfuscation", 10, ["T1027"]),
    "Dridex String": ("macro_obfuscation", 25, ["T1027"]),
    "VBA string": ("macro_obfuscation", 10, ["T1027"]),
}
SUSPICIOUS_MACRO_KEYWORDS = {
    "shell": ("Runs a shell command", 35, ["T1059.005"]),
    "wscript.shell": ("Uses WScript.Shell", 35, ["T1059.005"]),
    "run": ("Runs a program", 15, ["T1059.005"]),
    "createobject": ("Creates COM objects", 10, ["T1559.001"]),
    "getobject": ("Gets COM objects (WMI?)", 15, ["T1047"]),
    "powershell": ("Launches PowerShell", 45, ["T1059.001"]),
    "urldownloadtofile": ("Downloads a file", 45, ["T1105"]),
    "xmlhttp": ("Makes HTTP requests", 30, ["T1105"]),
    "msxml2.xmlhttp": ("Makes HTTP requests", 30, ["T1105"]),
    "adodb.stream": ("Writes binary files", 30, ["T1105"]),
    "savetofile": ("Writes files to disk", 20, []),
    "kill": ("Deletes files", 5, ["T1070.004"]),
    "environ": ("Reads environment variables", 3, ["T1082"]),
    "callbyname": ("Indirect calls (CallByName)", 20, ["T1027"]),
    "chr": ("Builds strings from character codes", 5, ["T1027"]),
    "strreverse": ("Reverses strings (obfuscation)", 20, ["T1027"]),
    "virtualalloc": ("Allocates executable memory from VBA", 50, ["T1055"]),
    "rtlmovememory": ("Copies shellcode in memory", 50, ["T1055"]),
    "createthread": ("Starts a thread from VBA", 50, ["T1055"]),
    "lib": ("Declares native API imports", 25, ["T1106"]),
    "executeexcel4macro": ("Runs Excel 4.0 macros", 40, ["T1059"]),
    "regwrite": ("Writes registry", 20, ["T1112"]),
    "schtasks": ("Creates scheduled tasks", 35, ["T1053.005"]),
    "winmgmts": ("Uses WMI", 25, ["T1047"]),
    "certutil": ("Abuses certutil", 40, ["T1140"]),
    "mshta": ("Launches mshta", 40, ["T1218.005"]),
    "regsvr32": ("Launches regsvr32", 35, ["T1218.010"]),
    "rundll32": ("Launches rundll32", 30, ["T1218.011"]),
}

EQUATION_CLSID = "0002ce02-0000-0000-c000-000000000046"


def analyze_vba(ctx: AnalysisContext) -> dict[str, Any]:
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return {"error": "oletools not installed"}
    out: dict[str, Any] = {"has_vba": False, "has_xlm": False, "modules": [], "keywords": [], "iocs": [],
                           "stomping": False}
    try:
        vp = VBA_Parser(ctx.filename or "sample", data=ctx.data, relaxed=True)
    except Exception as e:
        out["error"] = f"olevba: {e}"[:200]
        return out
    try:
        out["has_vba"] = bool(vp.detect_vba_macros())
        try:
            out["has_xlm"] = bool(vp.detect_xlm_macros())
        except Exception:
            pass
        try:
            out["encrypted"] = bool(vp.detect_is_encrypted())
        except Exception:
            pass
        if out["has_vba"] or out["has_xlm"]:
            code_all = []
            for (_fname, stream, vba_name, code) in vp.extract_macros():
                if code and code.strip():
                    code = code if isinstance(code, str) else code.decode("latin-1", "replace")
                    out["modules"].append({"name": vba_name, "stream": stream, "lines": code.count("\n") + 1,
                                           "code": code[:20000]})
                    code_all.append(code)
                if len(out["modules"]) >= 30:
                    break
            results = vp.analyze_macros(show_decoded_strings=True, deobfuscate=False) or []
            for kw_type, keyword, description in results[:300]:
                out["keywords"].append({"type": kw_type, "keyword": keyword, "description": description})
                if kw_type == "IOC":
                    out["iocs"].append(keyword)
            try:
                out["stomping"] = bool(vp.detect_vba_stomping())
            except Exception:
                pass
            ctx.report.setdefault("_extra_text", []).append("\n".join(code_all))
    finally:
        try:
            vp.close()
        except Exception:
            pass

    # Evidence
    if out["has_vba"] or out["has_xlm"]:
        kws = {k["keyword"].lower(): k for k in out["keywords"]}
        autoexec = [k["keyword"] for k in out["keywords"] if k["type"] == "AutoExec"]
        ctx.add(Evidence("static", "macros_present", "Contains VBA macros" if out["has_vba"] else "Contains Excel 4.0 macros",
                         f"{len(out['modules'])} module(s)", 15 if out["has_vba"] else 35, ["T1059.005"]))
        if autoexec:
            ctx.add(Evidence("static", "macro_autoexec", "Macro runs automatically on open",
                             ", ".join(autoexec[:5]), 30, ["T1204.002"]))
        for key, (title, sev, attck) in SUSPICIOUS_MACRO_KEYWORDS.items():
            if key in kws and sev >= 10:
                ctx.add(Evidence("static", f"macro_{key.replace('.', '_')}", f"Macro: {title}",
                                 kws[key]["description"][:200], sev, attck))
        obf = [k for k in out["keywords"] if k["type"] in ("Hex String", "Base64 String", "Dridex String")]
        if len(obf) >= 3:
            ctx.add(Evidence("static", "macro_obfuscation", "Obfuscated macro strings",
                             f"{len(obf)} encoded strings", 20, ["T1027"]))
        if out["stomping"]:
            ctx.add(Evidence("static", "vba_stomping", "VBA stomping (source does not match p-code)",
                             "", 55, ["T1564.007"]))
    return out


def analyze_ooxml(ctx: AnalysisContext) -> dict[str, Any]:
    out: dict[str, Any] = {"external_relationships": [], "embedded_objects": [], "activex": False, "dde": []}
    try:
        zf = zipfile.ZipFile(io.BytesIO(ctx.data))
    except Exception as e:
        return {"error": f"zip: {e}"}
    names = zf.namelist()
    for n in names:
        lower = n.lower()
        if lower.endswith(".rels"):
            try:
                xml = zf.read(n).decode("utf-8", "ignore")
            except Exception:
                continue
            for m in re.finditer(r'<Relationship\b[^>]*?TargetMode="External"[^>]*>', xml, re.I):
                tag = m.group()
                target = re.search(r'Target="([^"]+)"', tag)
                rtype = re.search(r'Type="([^"]+)"', tag)
                out["external_relationships"].append({
                    "part": n, "target": target.group(1) if target else "",
                    "type": (rtype.group(1).rsplit("/", 1)[-1] if rtype else ""),
                })
        if "/embeddings/" in lower or lower.endswith((".bin",)) and "vbaproject" not in lower:
            info = zf.getinfo(n)
            out["embedded_objects"].append({"name": n, "size": info.file_size})
        if "/activex/" in lower:
            out["activex"] = True
        if lower.endswith(".xml") and lower.startswith(("word/document", "xl/", "word/")):
            try:
                xml = zf.read(n)[:5_000_000].decode("utf-8", "ignore")
            except Exception:
                continue
            for m in re.finditer(r"DDEAUTO|\bDDE\b\s+\"?[^<]{0,200}", xml):
                out["dde"].append(m.group()[:200])
    # Macros inside OOXML (vbaProject.bin) are handled by olevba on the whole file.
    if ctx.file_type.get("macros") or any(n.lower().endswith("vbaproject.bin") for n in names):
        out["vba"] = analyze_vba(ctx)

    for rel in out["external_relationships"]:
        t = rel["type"].lower()
        target = rel["target"]
        if t in {"attachedtemplate", "oleobject", "frame", "subdocument"} or target.lower().startswith(("http", "\\\\")):
            sev = 55 if t in {"attachedtemplate", "oleobject"} else 30
            if "hyperlink" in t:
                continue
            ctx.add(Evidence("static", "remote_template", f"Loads remote content ({rel['type']})",
                             target[:300], sev, ["T1221"]))
    if out["dde"]:
        ctx.add(Evidence("static", "dde", "DDE field (command execution without macros)", out["dde"][0], 55,
                         ["T1559.002"]))
    if out["embedded_objects"]:
        ctx.add(Evidence("static", "embedded_ole", f"{len(out['embedded_objects'])} embedded object(s)",
                         ", ".join(o["name"] for o in out["embedded_objects"][:5]), 10, ["T1027.009"]))
    if out["activex"]:
        ctx.add(Evidence("static", "activex", "ActiveX controls present", "", 15, ["T1559.001"]))
    return out


def analyze_ole(ctx: AnalysisContext) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        import olefile

        ole = olefile.OleFileIO(io.BytesIO(ctx.data))
        streams = ["/".join(s) for s in ole.listdir()]
        out["streams"] = [{"name": s, "size": ole.get_size(s)} for s in streams[:200]]
        meta = ole.get_metadata()
        out["metadata"] = {k: (v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v))
                           for k in ("author", "last_saved_by", "title", "subject", "company", "create_time",
                                     "last_saved_time", "creating_application", "num_pages", "codepage")
                           if (v := getattr(meta, k, None)) not in (None, b"", "")}
        if any("equation native" in s.lower() for s in streams) or EQUATION_CLSID in str(ole.root.clsid).lower():
            ctx.add(Evidence("static", "equation_editor", "Equation Editor object (CVE-2017-11882 family)",
                             "Equation Native stream present", 70, ["T1203"]))
        if any(s.lower().endswith("\x01ole10native") for s in streams):
            ctx.add(Evidence("static", "ole_package", "Embedded OLE Package (file dropper)", "", 30, ["T1027.009"]))
        ole.close()
    except Exception as e:
        out["error"] = f"olefile: {e}"[:200]
    out["vba"] = analyze_vba(ctx)
    return out


def analyze_rtf(ctx: AnalysisContext) -> dict[str, Any]:
    out: dict[str, Any] = {"objects": []}
    try:
        from oletools.rtfobj import RtfObjParser

        p = RtfObjParser(ctx.data)
        p.parse()
        for obj in p.objects[:30]:
            entry = {
                "class": (obj.class_name.decode("latin-1", "ignore") if isinstance(obj.class_name, bytes)
                          else obj.class_name) if obj.is_ole else None,
                "size": len(obj.rawdata) if obj.rawdata else 0,
                "is_package": bool(obj.is_package),
                "filename": obj.filename.decode("latin-1", "ignore") if isinstance(obj.filename, bytes) else obj.filename,
                "clsid": getattr(obj, "clsid", None),
                "clsid_desc": getattr(obj, "clsid_desc", None),
            }
            out["objects"].append(entry)
            cls = (entry["class"] or "").lower()
            desc = (entry["clsid_desc"] or "").lower()
            if "equation" in cls or "equation" in desc or "cve" in desc:
                ctx.add(Evidence("static", "equation_editor", "RTF embeds an exploit-prone OLE object",
                                 f"{entry['class']} {entry['clsid_desc'] or ''}", 70, ["T1203"]))
            if entry["is_package"]:
                ctx.add(Evidence("static", "ole_package", "RTF embeds a packaged file",
                                 entry["filename"] or "", 35, ["T1027.009"]))
    except Exception as e:
        out["error"] = f"rtfobj: {e}"[:200]
    if re.search(rb"\\objupdate", ctx.data[:2_000_000]):
        ctx.add(Evidence("static", "rtf_objupdate", "RTF object auto-updates on open (\\objupdate)", "", 35, ["T1203"]))
    return out


# ── PDF ─────────────────────────────────────────────────────────────────────

PDF_KEYWORDS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/EmbeddedFiles",
                "/XFA", "/AcroForm", "/RichMedia", "/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ObjStm",
                "/Encrypt", "/JBIG2Decode", "/Colors", "/Page"]


def _pdf_streams(data: bytes, limit: int = 400) -> list[bytes]:
    out = []
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0:
            break
        raw = data[start:end]
        try:
            out.append(zlib.decompress(raw))
        except Exception:
            try:
                out.append(zlib.decompressobj().decompress(raw))
            except Exception:
                pass
        if len(out) >= limit:
            break
    return out


def analyze_pdf(ctx: AnalysisContext) -> dict[str, Any]:
    data = ctx.data
    decoded = _pdf_streams(data)
    blob = data + b"\n".join(decoded)
    # Names can be hex-escaped (/J#61vaScript) to dodge naive scanners: normalise.
    norm = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), blob)
    counts = {k: len(re.findall(re.escape(k.encode()) + rb"(?![A-Za-z])", norm)) for k in PDF_KEYWORDS}
    obfuscated_names = len(re.findall(rb"/[A-Za-z]*#[0-9a-fA-F]{2}", data))
    version = re.match(rb"%PDF-(\d\.\d)", data[data.find(b"%PDF-"):][:16])
    uris = sorted({u.decode("latin-1", "ignore") for u in re.findall(rb"/URI\s*\(([^)]{4,500})\)", norm)})[:100]
    js_snippets = []
    for m in re.finditer(rb"/JS\s*\((.{1,4000}?)\)\s*>>", norm, re.S):
        js_snippets.append(m.group(1)[:2000].decode("latin-1", "ignore"))
    for s in decoded:
        if re.search(rb"(app\.|this\.|eval\s*\(|unescape\s*\(|String\.fromCharCode|getAnnots|util\.printf)", s):
            js_snippets.append(s[:2000].decode("latin-1", "ignore"))
        if len(js_snippets) >= 10:
            break
    out = {
        "version": version.group(1).decode() if version else None,
        "keywords": counts,
        "pages": counts.get("/Page", 0),
        "obfuscated_names": obfuscated_names,
        "streams_decoded": len(decoded),
        "uris": uris,
        "javascript": js_snippets[:10],
        "encrypted": counts["/Encrypt"] > 0,
    }
    if js_snippets:
        ctx.report.setdefault("_extra_text", []).append("\n".join(js_snippets))

    has_js = counts["/JavaScript"] + counts["/JS"] > 0
    auto = counts["/OpenAction"] + counts["/AA"] > 0
    if has_js:
        ctx.add(Evidence("static", "pdf_javascript", "PDF contains JavaScript",
                         f"/JS×{counts['/JS']} /JavaScript×{counts['/JavaScript']}", 30 if auto else 15,
                         ["T1059.007"]))
    if has_js and auto:
        ctx.add(Evidence("static", "pdf_auto_js", "JavaScript runs automatically when the PDF opens",
                         "/OpenAction or /AA with JavaScript", 35, ["T1204.002"]))
    if counts["/Launch"]:
        ctx.add(Evidence("static", "pdf_launch", "PDF /Launch action (runs a program)", "", 55, ["T1204.002"]))
    if counts["/EmbeddedFile"] or counts["/EmbeddedFiles"]:
        ctx.add(Evidence("static", "pdf_embedded", "PDF has embedded files", "", 20, ["T1027.009"]))
    if counts["/JBIG2Decode"] or counts["/RichMedia"] or counts["/XFA"]:
        ctx.add(Evidence("static", "pdf_exploit_surface", "Uses historically exploited PDF features",
                         ", ".join(k for k in ("/JBIG2Decode", "/RichMedia", "/XFA") if counts[k]), 15, ["T1203"]))
    if obfuscated_names > 2:
        ctx.add(Evidence("static", "pdf_obfuscated_names", "Hex-escaped PDF names (scanner evasion)",
                         f"{obfuscated_names} escaped names", 25, ["T1027"]))
    if counts["/SubmitForm"] and counts["/AcroForm"]:
        ctx.add(Evidence("static", "pdf_submitform", "Form that submits data to a remote server", "", 15,
                         ["T1566.001"]))
    return out


# ── LNK ────────────────────────────────────────────────────────────────────

def analyze_lnk(ctx: AnalysisContext) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        import LnkParse3

        lnk = LnkParse3.lnk_file(indata=ctx.data)
        info = lnk.get_json()
        data = info.get("data", {})
        link_info = info.get("link_info", {})
        header = info.get("header", {})
        extra = info.get("extra", {})
        target = (link_info.get("local_base_path") or link_info.get("common_path_suffix") or
                  data.get("relative_path") or "")
        out = {
            "target": target,
            "arguments": data.get("command_line_arguments"),
            "working_dir": data.get("working_directory"),
            "icon": data.get("icon_location"),
            "description": data.get("description"),
            "show_command": header.get("show_command") or header.get("window_style"),
            "created": str(header.get("creation_time") or ""),
            "machine_id": (extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK") or {}).get("machine_identifier"),
            "mac": (extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK") or {}).get("mac_address"),
        }
    except Exception as e:
        out["error"] = f"LnkParse3: {e}"[:200]
        # Fall back to raw strings so the LNK is still mined for commands.
    args = (out.get("arguments") or "")
    tgt = (out.get("target") or "").lower()
    ctx.report.setdefault("_extra_text", []).append(f"{out.get('target', '')} {args}")
    lolbins = ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
               "bitsadmin", "conhost", "forfiles", "msiexec", "curl.exe", "wmic")
    hit = next((b for b in lolbins if b in tgt or b in args.lower()), None)
    if hit:
        ctx.add(Evidence("static", "lnk_lolbin", f"Shortcut launches {hit}", f"{out.get('target')} {args}"[:400],
                         50, ["T1204.002", "T1059"]))
    if len(args) > 250:
        ctx.add(Evidence("static", "lnk_long_args", "Shortcut with very long hidden arguments",
                         f"{len(args)} characters", 25, ["T1027"]))
    if str(out.get("show_command", "")).upper().find("MINNOACTIVE") >= 0 or "7" == str(out.get("show_command")):
        ctx.add(Evidence("static", "lnk_hidden", "Shortcut runs minimized/hidden", "", 15, ["T1564.003"]))
    icon = (out.get("icon") or "").lower()
    if icon and any(x in icon for x in (".pdf", ".doc", "shell32.dll", "imageres.dll")) and hit:
        ctx.add(Evidence("static", "lnk_icon_masquerade", "Shortcut uses a document icon to disguise itself",
                         out.get("icon") or "", 20, ["T1036"]))
    return out
