"""Windows PE deep analysis (pefile + signify + dnfile)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import re
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence
from sandframe.engine.hashing import entropy_fast

# ── Import capability groups ───────────────────────────────────────────────────
# Each group: (title, severity, attck, apis). Severity is what the group suggests on its own;
# combinations below raise it. Many legitimate programs import some of these — severities are
# deliberately modest for single groups.
API_GROUPS: dict[str, tuple[str, int, list[str], set[str]]] = {
    "injection": ("Remote process memory write / thread creation", 30, ["T1055"], {
        "virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex",
        "ntwritevirtualmemory", "zwwritevirtualmemory", "rtlcreateuserthread", "ntcreatethreadex", "queueuserapc",
        "ntqueueapcthread", "setthreadcontext", "ntmapviewofsection", "zwmapviewofsection", "virtualprotectex",
    }),
    "hollowing": ("Process hollowing primitives", 35, ["T1055.012"], {
        "ntunmapviewofsection", "zwunmapviewofsection", "setthreadcontext", "getthreadcontext", "resumethread",
        "wow64setthreadcontext",
    }),
    "anti_debug": ("Debugger detection", 10, ["T1622"], {
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa",
        "outputdebugstringw", "ntsetinformationthread", "zwsetinformationthread",
    }),
    "keylogging": ("Keyboard hooking / key state polling", 30, ["T1056.001"], {
        "setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeyboardstate", "registerrawinputdevices",
        "getrawinputdata",
    }),
    "screen_capture": ("Screen capture", 10, ["T1113"], {"bitblt", "getdc", "createcompatiblebitmap",
                                                         "getdesktopwindow", "printwindow"}),
    "clipboard": ("Clipboard access", 8, ["T1115"], {"getclipboarddata", "setclipboarddata", "openclipboard"}),
    "crypto": ("Cryptography APIs", 5, [], {
        "cryptencrypt", "cryptdecrypt", "cryptgenkey", "cryptimportkey", "cryptacquirecontexta",
        "cryptacquirecontextw", "bcryptencrypt", "bcryptdecrypt", "bcryptgeneratesymmetrickey", "cryptderivekey",
    }),
    "file_enum": ("File system enumeration", 3, ["T1083"], {"findfirstfilea", "findfirstfilew", "findnextfilea",
                                                           "findnextfilew", "findfirstfileexa", "findfirstfileexw"}),
    "privilege": ("Token privilege adjustment", 10, ["T1134"], {"adjusttokenprivileges", "lookupprivilegevaluea",
                                                               "lookupprivilegevaluew", "openprocesstoken",
                                                               "duplicatetokenex", "impersonateloggedonuser"}),
    "service": ("Service creation / control", 15, ["T1543.003"], {"createservicea", "createservicew",
                                                                 "startservicea", "startservicew",
                                                                 "changeserviceconfiga", "changeserviceconfigw"}),
    "download": ("Downloads files from URLs", 30, ["T1105"], {"urldownloadtofilea", "urldownloadtofilew",
                                                             "urldownloadtocachefilea", "urldownloadtocachefilew"}),
    "network": ("Network communication", 3, ["T1071"], {
        "internetopena", "internetopenw", "internetopenurla", "internetopenurlw", "internetconnecta",
        "internetconnectw", "httpopenrequesta", "httpopenrequestw", "httpsendrequesta", "httpsendrequestw",
        "winhttpopen", "winhttpconnect", "winhttpsendrequest", "wsastartup", "socket", "connect", "send", "recv",
        "gethostbyname", "getaddrinfo", "internetreadfile",
    }),
    "dynamic_resolution": ("Runtime API resolution", 5, ["T1106"], {"getprocaddress", "loadlibrarya",
                                                                    "loadlibraryw", "loadlibraryexa",
                                                                    "loadlibraryexw", "ldrloaddll",
                                                                    "ldrgetprocedureaddress"}),
    "execution": ("Process creation", 3, ["T1106"], {"createprocessa", "createprocessw", "winexec",
                                                    "shellexecutea", "shellexecutew", "shellexecuteexa",
                                                    "shellexecuteexw", "createprocessasusera",
                                                    "createprocessasuserw", "createprocesswithtokenw"}),
    "registry_write": ("Registry modification", 3, ["T1112"], {"regsetvalueexa", "regsetvalueexw",
                                                              "regcreatekeyexa", "regcreatekeyexw",
                                                              "ntsetvaluekey"}),
    "process_enum": ("Process enumeration", 5, ["T1057"], {"createtoolhelp32snapshot", "process32first",
                                                          "process32firstw", "process32next", "process32nextw",
                                                          "enumprocesses"}),
    "memory_exec": ("Allocates/changes executable memory", 8, ["T1620"], {"virtualalloc", "virtualprotect",
                                                                        "ntallocatevirtualmemory",
                                                                        "ntprotectvirtualmemory", "heapcreate"}),
    "credential": ("Credential API access", 25, ["T1003", "T1555"], {
        "credenumeratea", "credenumeratew", "cryptunprotectdata", "lsaenumeratelogonsessions",
        "samiconnect", "lsaretrieveprivatedata", "minidumpwritedump",
    }),
    "shadow_copy": ("Volume shadow copy / backup APIs", 15, ["T1490"], {"createvssbackupcomponentsinternal"}),
    "sleep_evasion": ("Long sleeps / timing checks", 3, ["T1497.003"], {"sleep", "sleepex", "ntdelayexecution",
                                                                       "gettickcount", "queryperformancecounter"}),
    "driver_load": ("Kernel driver loading", 25, ["T1543.003", "T1014"], {"ntloaddriver", "zwloaddriver"}),
    "self_delete": ("Delete-on-reboot / file move primitives", 8, ["T1070.004"], {"movefileexa", "movefileexw"}),
}

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".enigma1": "Enigma", ".enigma2": "Enigma",
    ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack", "pec2": "PECompact", "pec1": "PECompact",
    ".pec": "PECompact", ".packed": "Generic packer", ".rlpack": "RLPack", ".yp": "Y0da", ".ccg": "CCG",
    ".boom": "Boomerang", ".perplex": "Perplex", ".spack": "SimplePack", ".mew": "MEW", "mew": "MEW",
    ".fsg": "FSG", ".kkrunchy": "kkrunchy", ".sforce3": "StarForce", ".svkp": "SVKP", ".taz": "PESpin",
    ".ndata": "NSIS (installer)",
}
STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss", ".crt",
    ".didat", ".gfids", ".00cfg", ".xdata", ".code", "code", "data", "bss", ".sxdata", ".textbss", ".orpc",
    ".ndata", "init", "page", ".rodata", ".buildid", ".gehcont", ".retplne", ".fptable", ".voltbl", ".shared",
    ".debug", ".wixburn", ".qtmetad", ".managed", "hydrated", ".tls$", ".cfguard", ".symtab", ".eh_fram",
}

INSTALLER_MARKERS = [
    (rb"Nullsoft\.NSIS|NullsoftInst", "NSIS installer"),
    (rb"Inno Setup Setup Data|InnoSetupLdrWindow", "Inno Setup installer"),
    (rb"InstallShield", "InstallShield installer"),
    (rb"WixBurn|\.wixburn", "WiX Burn bundle"),
    (rb"_MEIPASS|PyInstaller|pyi-windows-manifest-filename", "PyInstaller (Python) bundle"),
    (rb"Nuitka", "Nuitka (Python) compiled"),
    (rb"AU3!EA06|AutoIt v3", "AutoIt compiled script"),
    (rb"Go build ID: \"|runtime\.gopanic", "Go binary"),
    (rb"/rustc/[0-9a-f]{40}|rust_panic", "Rust binary"),
    (rb"electron\.asar|Electron Framework", "Electron app"),
    (rb"7zSFX|7-Zip SFX", "7-Zip self-extractor"),
    (rb"WinRAR SFX", "WinRAR self-extractor"),
    (rb"Delphi|Borland|Embarcadero", "Delphi binary"),
    (rb"Py2exe|PYTHONSCRIPT", "py2exe bundle"),
]

KNOWN_PUBLISHERS = (
    "Microsoft Corporation", "Microsoft Windows", "Google LLC", "Apple Inc.", "Mozilla Corporation", "Adobe Inc.",
    "Oracle America", "Intel Corporation", "NVIDIA Corporation", "Advanced Micro Devices", "Valve Corp.",
    "Zoom Video Communications", "Dropbox, Inc", "Slack Technologies", "Cisco Systems", "VMware, Inc.",
    "Citrix Systems", "JetBrains s.r.o.", "GitHub, Inc.", "Docker Inc", "Spotify AB", "Logitech",
    "Realtek Semiconductor", "Dell Inc", "HP Inc.", "Lenovo",
)

SYSTEM_BINARY_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "explorer.exe", "services.exe", "smss.exe",
    "spoolsv.exe", "taskhost.exe", "taskhostw.exe", "dllhost.exe", "rundll32.exe", "conhost.exe", "wininit.exe",
    "notepad.exe", "cmd.exe", "powershell.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "searchindexer.exe", "msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "sihost.exe",
}


def _dn_cn(dn: str) -> str:
    m = re.search(r"CN=((?:\\,|[^,])+)", dn or "")
    return m.group(1).replace("\\,", ",").strip() if m else (dn or "")


def verify_authenticode(data: bytes) -> dict[str, Any]:
    """Cryptographic Authenticode verification (signify: chain to Microsoft's trusted root store)."""
    out: dict[str, Any] = {"signed": False, "valid": False, "status": "not_signed", "signers": [], "error": None,
                           "verifier": "signify"}
    try:
        from signify.authenticode import AuthenticodeFile, AuthenticodeVerificationResult

        af = AuthenticodeFile.from_stream(io.BytesIO(data))
        result, err = af.explain_verify()
        out["status"] = result.name.lower()
        out["valid"] = result == AuthenticodeVerificationResult.OK
        out["signed"] = result != AuthenticodeVerificationResult.NOT_SIGNED
        if err and not out["valid"]:
            out["error"] = str(err)[:300]
        for sig in af.iter_embedded_signatures():
            si = sig.signer_info
            subj = ""
            not_after = None
            for c in sig.certificates:
                if c.serial_number == si.serial_number:
                    subj = c.subject.dn
                    try:
                        not_after = c.valid_to.isoformat()
                    except Exception:
                        pass
                    break
            signing_time = None
            try:
                cs = si.countersigner
                if cs is not None and getattr(cs, "signing_time", None):
                    signing_time = cs.signing_time.isoformat()
            except Exception:
                pass
            out["signers"].append({
                "subject": _dn_cn(subj),
                "subject_dn": subj,
                "issuer": _dn_cn(si.issuer.dn),
                "serial": format(si.serial_number, "x"),
                "program_name": si.program_name,
                "signing_time": signing_time,
                "cert_valid_to": not_after,
                "digest": getattr(si.digest_algorithm, "__name__", str(si.digest_algorithm)),
            })
            if len(out["signers"]) >= 3:
                break
    except Exception as e:  # malformed signature blobs are themselves interesting
        out["error"] = f"{type(e).__name__}: {e}"[:300]
        out["status"] = "error"
    return out


def _rich_header(pe) -> dict[str, Any] | None:
    try:
        rich = pe.parse_rich_header()
    except Exception:
        return None
    if not rich:
        return None
    clear = rich.get("clear_data", b"")
    vals = rich.get("values", [])
    entries = []
    for i in range(0, len(vals) - 1, 2):
        comp_id = vals[i]
        entries.append({"product_id": comp_id >> 16, "build": comp_id & 0xFFFF, "count": vals[i + 1]})
    return {"hash": hashlib.md5(clear).hexdigest() if clear else None, "entries": entries[:40],
            "key": hex(rich.get("key", 0)) if isinstance(rich.get("key"), int) else None}


def _version_info(pe) -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                if getattr(entry, "Key", b"") == b"StringFileInfo":
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            key = k.decode("utf-8", "ignore") if isinstance(k, bytes) else str(k)
                            val = v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v)
                            if val.strip():
                                info[key] = val.strip()[:300]
    except Exception:
        pass
    return info


def _resources(pe, data: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return out
    import pefile

    def walk(entry, path):
        if len(out) >= 200:
            return
        if hasattr(entry, "directory"):
            for e in entry.directory.entries:
                name = str(e.name) if e.name is not None else pefile.RESOURCE_TYPE.get(e.id, str(e.id))
                walk(e, path + [name])
        elif hasattr(entry, "data"):
            st = entry.data.struct
            off = pe.get_offset_from_rva(st.OffsetToData) if st.OffsetToData else 0
            blob = data[off:off + st.Size] if off and st.Size else b""
            lang = pefile.LANG.get(entry.data.lang, entry.data.lang) if entry.data.lang is not None else None
            out.append({
                "type": path[0] if path else "?",
                "name": "/".join(path[1:]),
                "size": st.Size,
                "lang": str(lang) if lang is not None else None,
                "entropy": round(entropy_fast(blob), 3) if blob else 0,
                "magic": blob[:4].hex() if blob else "",
                "embedded_pe": blob[:2] == b"MZ" and b"PE\0\0" in blob[:1024],
                "sha256": hashlib.sha256(blob).hexdigest() if blob else None,
            })

    try:
        for e in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(e.name) if e.name is not None else pefile.RESOURCE_TYPE.get(e.id, str(e.id))
            walk(e, [tname.replace("RT_", "")])
    except Exception:
        pass
    return out


def _dotnet(data: bytes) -> dict[str, Any] | None:
    try:
        import dnfile
    except ImportError:
        return None
    try:
        dn = dnfile.dnPE(data=data)
    except Exception as e:
        return {"error": f"dnfile: {e}"[:200]}
    out: dict[str, Any] = {}
    try:
        net = dn.net
        if net is None:
            return None
        md = net.mdtables
        if md.Assembly and md.Assembly.rows:
            row = md.Assembly.rows[0]
            out["assembly"] = str(row.Name)
            out["version"] = f"{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}"
        if md.AssemblyRef:
            out["references"] = [str(r.Name) for r in md.AssemblyRef.rows][:60]
        if md.TypeDef:
            out["type_count"] = md.TypeDef.num_rows
            names = [f"{r.TypeNamespace}.{r.TypeName}".strip(".") for r in md.TypeDef.rows[:4000]]
            # Obfuscated names: mostly non-ASCII or very short random identifiers.
            weird = sum(1 for n in names if n and (any(ord(c) > 127 for c in n) or re.fullmatch(r"[A-Za-z]{1,2}", n)))
            out["obfuscated_name_ratio"] = round(weird / max(1, len(names)), 3)
        if md.MemberRef:
            members = {str(r.Name) for r in md.MemberRef.rows}
            out["notable_members"] = sorted(members & {
                "Load", "LoadFile", "LoadFrom", "Invoke", "InvokeMember", "GetMethod", "CreateInstance",
                "FromBase64String", "DownloadData", "DownloadString", "DownloadFile", "UploadValues", "Decompress",
                "CreateDecryptor", "TransformFinalBlock", "Start", "GetDelegateForFunctionPointer", "VirtualAlloc",
                "SetValue", "Exec", "Kill", "GetProcessesByName", "Sleep", "Serialize", "Deserialize",
                "set_UseShellExecute", "set_CreateNoWindow", "GetCurrentProcess", "WriteAllBytes", "Copy",
                "OpenSubKey", "SetValue", "Encrypt", "Decrypt", "Screen", "CopyFromScreen",
            })
        if md.ManifestResource:
            out["resources"] = [str(r.Name) for r in md.ManifestResource.rows][:40]
        if md.CustomAttribute or md.TypeRef:
            typerefs = {str(r.TypeName) for r in (md.TypeRef.rows if md.TypeRef else [])}
            obf = []
            for marker, name in (("ConfusedByAttribute", "ConfuserEx"), ("DotfuscatorAttribute", "Dotfuscator"),
                                 ("SmartAssembly", "SmartAssembly"), ("BabelObfuscatorAttribute", "Babel"),
                                 ("ObfuscatedByGoliath", "Goliath"), ("YanoAttribute", "Yano"),
                                 ("CryptoObfuscator", "Crypto Obfuscator"), ("NETGuard", ".NETGuard"),
                                 ("Xenocode", "Xenocode"), ("EazfuscatorAttribute", "Eazfuscator")):
                if any(marker in t for t in typerefs) or marker.encode() in data:
                    obf.append(name)
            if b"\x00.NET Reactor" in data or b"<PrivateImplementationDetails>{" in data:
                obf.append(".NET Reactor (heuristic)")
            out["obfuscators"] = sorted(set(obf))
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"[:200]
    finally:
        try:
            dn.close()
        except Exception:
            pass
    return out


def analyze(ctx: AnalysisContext) -> dict[str, Any]:
    import pefile

    data = ctx.data
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        ctx.add(Evidence("static", "pe_malformed", "Malformed PE file", str(e)[:200], 20, ["T1027"]))
        return {"error": f"PE parse failed: {e}"}

    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    out: dict[str, Any] = {}

    # ── Header facts ──
    ts = fh.TimeDateStamp
    compile_time = None
    try:
        compile_time = dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat() if ts else None
    except (OverflowError, OSError, ValueError):
        pass
    dllchars = oh.DllCharacteristics
    out["header"] = {
        "machine": hex(fh.Machine),
        "compile_time": compile_time,
        "timestamp_raw": ts,
        "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)),
        "image_base": hex(oh.ImageBase),
        "entry_point": hex(oh.AddressOfEntryPoint),
        "linker": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
        "checksum": hex(oh.CheckSum),
        "checksum_valid": (oh.CheckSum == 0) or (oh.CheckSum == pe.generate_checksum()),
        "characteristics": [k for k, v in pefile.image_characteristics if fh.Characteristics & v],
        "aslr": bool(dllchars & 0x40),
        "dep": bool(dllchars & 0x100),
        "cfg": bool(dllchars & 0x4000),
        "high_entropy_va": bool(dllchars & 0x20),
        "no_seh": bool(dllchars & 0x400),
        "size_of_image": oh.SizeOfImage,
    }

    # ── Sections ──
    ep = oh.AddressOfEntryPoint
    sections = []
    ep_section = None
    packers: set[str] = set()
    for i, s in enumerate(pe.sections):
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        raw = s.get_data()
        ch = s.Characteristics
        r, w, x = bool(ch & 0x40000000), bool(ch & 0x80000000), bool(ch & 0x20000000)
        ent = round(entropy_fast(raw), 3) if raw else 0.0
        contains_ep = s.contains_rva(ep) if ep else False
        if contains_ep:
            ep_section = {"index": i, "name": name}
        if name.lower() in PACKER_SECTIONS:
            packers.add(PACKER_SECTIONS[name.lower()])
        sections.append({
            "name": name, "virtual_address": hex(s.VirtualAddress), "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData, "entropy": ent, "perms": ("r" if r else "-") + ("w" if w else "-") + (
                "x" if x else "-"), "md5": hashlib.md5(raw).hexdigest() if raw else None,
            "contains_entry_point": contains_ep,
            "nonstandard": name.lower() not in STANDARD_SECTIONS and not name.lower().startswith((".idata", ".rsrc")),
        })
    out["sections"] = sections
    out["entry_point_section"] = ep_section

    # ── Imports ──
    imports: dict[str, list[str]] = {}
    ordinal_only = 0
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("latin-1", "replace").lower()
            funcs = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("latin-1", "replace"))
                else:
                    funcs.append(f"ord{imp.ordinal}")
                    ordinal_only += 1
            imports[dll] = funcs
    except Exception:
        pass
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
            dll = entry.dll.decode("latin-1", "replace").lower()
            imports.setdefault(dll, []).extend(
                imp.name.decode("latin-1", "replace") for imp in entry.imports if imp.name)
    except Exception:
        pass
    out["imports"] = imports
    total_imports = sum(len(v) for v in imports.values())
    out["import_count"] = total_imports
    try:
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        out["imphash"] = None

    flat_exact = {f.lower() for funcs in imports.values() for f in funcs}
    groups: dict[str, list[str]] = {}
    for key, (_title, _sev, _att, apis) in API_GROUPS.items():
        hit = sorted(a for a in apis if a in flat_exact or a + "a" in flat_exact or a + "w" in flat_exact)
        if hit:
            groups[key] = hit
    out["capability_imports"] = groups

    # ── Exports ──
    exports = []
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            out["export_dll_name"] = pe.DIRECTORY_ENTRY_EXPORT.name.decode("latin-1", "replace") \
                if pe.DIRECTORY_ENTRY_EXPORT.name else None
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:500]:
                exports.append({"name": exp.name.decode("latin-1", "replace") if exp.name else None,
                                "ordinal": exp.ordinal, "forwarder": exp.forwarder.decode("latin-1", "replace")
                                if exp.forwarder else None})
    except Exception:
        pass
    out["exports"] = exports

    # ── TLS callbacks ──
    tls_callbacks = []
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
            if cb_va:
                ptr_size = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
                rva = cb_va - oh.ImageBase
                for i in range(16):
                    raw = pe.get_data(rva + i * ptr_size, ptr_size)
                    addr = int.from_bytes(raw, "little")
                    if not addr:
                        break
                    tls_callbacks.append(hex(addr))
    except Exception:
        pass
    out["tls_callbacks"] = tls_callbacks

    # ── Debug / PDB ──
    pdb = None
    reproducible = False
    try:
        for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            if d.struct.Type == 16:  # IMAGE_DEBUG_TYPE_REPRO: timestamp is a content hash, not a time
                reproducible = True
            entry = getattr(d, "entry", None)
            if pdb is None and entry is not None and hasattr(entry, "PdbFileName"):
                pdb = entry.PdbFileName.rstrip(b"\x00").decode("latin-1", "replace")
    except Exception:
        pass
    out["pdb_path"] = pdb
    out["header"]["reproducible_build"] = reproducible

    # ── Rich header, version info, resources ──
    out["rich_header"] = _rich_header(pe)
    out["version_info"] = _version_info(pe)
    out["resources"] = _resources(pe, data)

    # ── Overlay ──
    overlay_off = pe.get_overlay_data_start_offset()
    sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    overlay = None
    if overlay_off is not None and overlay_off < len(data):
        ov = data[overlay_off:]
        # The Authenticode blob lives in the overlay; exclude it.
        if sec_dir.VirtualAddress and sec_dir.VirtualAddress >= overlay_off:
            ov_wo_sig = data[overlay_off:sec_dir.VirtualAddress]
        else:
            ov_wo_sig = ov
        if len(ov_wo_sig) > 0:
            overlay = {
                "offset": overlay_off,
                "size": len(ov_wo_sig),
                "entropy": round(entropy_fast(ov_wo_sig[:4_000_000]), 3),
                "magic": ov_wo_sig[:8].hex(),
                "embedded_pe": ov_wo_sig[:2] == b"MZ",
                "embedded_zip": ov_wo_sig[:4] == b"PK\x03\x04",
            }
    out["overlay"] = overlay

    # ── Toolchain / installer / packer markers ──
    markers = [label for rx, label in INSTALLER_MARKERS if re.search(rx, data[:20_000_000])]
    out["toolchain"] = sorted(set(markers))
    if b"UPX!" in data[:4096] or any(s["name"].upper().startswith("UPX") for s in sections):
        packers.add("UPX")
    out["packers"] = sorted(packers)

    # ── .NET ──
    if ctx.file_type.get("dotnet"):
        out["dotnet"] = _dotnet(data)

    # ── Authenticode ──
    out["signature"] = verify_authenticode(data)

    pe.close()
    _evidence(ctx, out, total_imports, ordinal_only)
    return out


def _evidence(ctx: AnalysisContext, pe: dict[str, Any], total_imports: int, ordinal_only: int) -> None:
    sig = pe["signature"]
    groups = pe["capability_imports"]
    is_installer = any("installer" in t.lower() or "self-extractor" in t.lower() or "WiX" in t for t in pe["toolchain"])

    # Signature
    if sig["valid"]:
        signer = sig["signers"][0]["subject"] if sig["signers"] else "unknown"
        known = any(p.lower() in signer.lower() for p in KNOWN_PUBLISHERS)
        ctx.add(Evidence("static", "signature_valid",
                         f"Valid Authenticode signature ({signer})",
                         f"Chain verified to a trusted root by signify; issuer {sig['signers'][0]['issuer']}"
                         if sig["signers"] else "", 60 if known else 30, benign=True))
    elif sig["signed"]:
        ctx.add(Evidence("static", "signature_invalid", "Authenticode signature does not verify",
                         sig.get("error") or sig["status"], 30, ["T1553.002"]))

    # Masquerading as a system binary via version info
    vi = pe["version_info"]
    orig = (vi.get("OriginalFilename") or vi.get("InternalName") or "").lower()
    company = vi.get("CompanyName", "")
    if orig in SYSTEM_BINARY_NAMES and not sig["valid"]:
        ctx.add(Evidence("static", "fake_system_binary", f"Claims to be {orig} but is not validly signed",
                         f"OriginalFilename={vi.get('OriginalFilename')}, CompanyName={company}", 55, ["T1036.005"]))
    elif "microsoft" in company.lower() and not sig["valid"] and sig["status"] != "not_signed":
        ctx.add(Evidence("static", "fake_publisher", "Claims Microsoft as company but signature is invalid",
                         f"CompanyName={company}", 40, ["T1036"]))

    # Packers & entropy
    real_packers = [p for p in pe["packers"] if "installer" not in p.lower()]
    if real_packers:
        ctx.add(Evidence("static", "packer", f"Packed with {', '.join(real_packers)}",
                         "Packer section names / signatures present", 30 if not sig["valid"] else 10,
                         ["T1027.002"]))
    hi_exec = [s for s in pe["sections"] if "x" in s["perms"] and s["entropy"] >= 7.2 and s["raw_size"] > 1024]
    if hi_exec and not real_packers:
        ctx.add(Evidence("static", "high_entropy_code",
                         "Executable section with near-random entropy",
                         ", ".join(f"{s['name']} ({s['entropy']})" for s in hi_exec), 25, ["T1027.002"]))
    rwx = [s["name"] for s in pe["sections"] if s["perms"] == "rwx"]
    if rwx:
        ctx.add(Evidence("static", "rwx_section", "Section is writable and executable",
                         ", ".join(rwx), 15, ["T1027"]))
    eps = pe["entry_point_section"]
    if eps is None and pe["header"]["entry_point"] != "0x0":
        ctx.add(Evidence("static", "ep_outside", "Entry point is outside every section",
                         pe["header"]["entry_point"], 30, ["T1027"]))
    elif eps and eps["index"] == len(pe["sections"]) - 1 and len(pe["sections"]) > 2 and \
            not pe["sections"][eps["index"]]["name"].lower().startswith(".text"):
        ctx.add(Evidence("static", "ep_last_section", "Entry point in the last section",
                         f"{eps['name']} — typical of packers/appended loaders", 20, ["T1027.002"]))
    if pe["tls_callbacks"]:
        ctx.add(Evidence("static", "tls_callbacks", f"{len(pe['tls_callbacks'])} TLS callback(s)",
                         "Code that runs before the entry point (often anti-debug)", 8, ["T1622"]))

    # Imports
    if total_imports == 0 and not ctx.file_type.get("dotnet"):
        ctx.add(Evidence("static", "no_imports", "No import table", "Imports resolved at runtime or packed", 20,
                         ["T1027", "T1106"]))
    elif total_imports < 10 and "dynamic_resolution" in groups and not ctx.file_type.get("dotnet"):
        ctx.add(Evidence("static", "minimal_imports", "Tiny import table with LoadLibrary/GetProcAddress",
                         f"{total_imports} imports — APIs are resolved at runtime", 20, ["T1027", "T1106"]))

    combos = []
    if {"injection"} <= groups.keys() and len(groups["injection"]) >= 2:
        combos.append(("injection", 45))
    if "hollowing" in groups and any(a.startswith(("ntunmap", "zwunmap")) for a in groups["hollowing"]):
        combos.append(("hollowing", 50))
    if "crypto" in groups and "file_enum" in groups and ("self_delete" in groups or "shadow_copy" in groups):
        ctx.add(Evidence("static", "ransomware_imports", "Encryption + file enumeration + file replace APIs",
                         ", ".join(groups["crypto"][:3] + groups["file_enum"][:2]), 25, ["T1486"]))
    if "keylogging" in groups and any(a.startswith("setwindowshookex") for a in groups["keylogging"]) and \
            any(a in groups["keylogging"] for a in ("getasynckeystate", "getkeyboardstate")):
        combos.append(("keylogging", 40))
    for key, sev in combos:
        title, _s, attck, _apis = API_GROUPS[key]
        ctx.add(Evidence("static", f"imports_{key}", title, ", ".join(groups[key]), sev, attck))
    for key in ("download", "credential", "driver_load", "service", "privilege", "screen_capture", "clipboard",
                "anti_debug", "process_enum"):
        if key in groups and key not in dict(combos):
            title, sev, attck, _apis = API_GROUPS[key]
            ctx.add(Evidence("static", f"imports_{key}", title, ", ".join(groups[key][:6]), sev, attck))

    # Resources / overlay
    emb = [r for r in pe["resources"] if r["embedded_pe"]]
    if emb:
        ctx.add(Evidence("static", "resource_pe", f"{len(emb)} executable(s) embedded in resources",
                         ", ".join(f"{r['type']}/{r['name']}" for r in emb[:5]), 30, ["T1027.009"]))
    enc_res = [r for r in pe["resources"] if r["entropy"] > 7.5 and r["size"] > 20_000 and r["type"] in
               {"RCDATA", "10", "BIN", "DATA"}]
    if enc_res and not is_installer:
        ctx.add(Evidence("static", "encrypted_resource", "Large high-entropy raw resource",
                         ", ".join(f"{r['type']}/{r['name']} {r['size']}B H={r['entropy']}" for r in enc_res[:3]),
                         15, ["T1027.009"]))
    ov = pe["overlay"]
    if ov and not is_installer and not sig["valid"]:
        if ov["embedded_pe"]:
            ctx.add(Evidence("static", "overlay_pe", "Executable appended after the PE image",
                             f"{ov['size']} bytes at offset {ov['offset']}", 35, ["T1027.009"]))
        elif ov["entropy"] > 7.2 and (ov["size"] > 4096 or ov["size"] > len(ctx.data) * 0.4):
            ctx.add(Evidence("static", "overlay_encrypted", "High-entropy data appended after the PE image",
                             f"{ov['size']} bytes ({ov['size'] * 100 // len(ctx.data)}% of the file), "
                             f"entropy {ov['entropy']}", 15, ["T1027"]))

    # Timestamps
    ts = pe["header"]["timestamp_raw"]
    if ts and ts > dt.datetime.now(dt.timezone.utc).timestamp() + 86400 * 2 and not pe.get("dotnet") \
            and not pe["header"].get("reproducible_build"):
        ctx.add(Evidence("static", "future_timestamp", "Compile timestamp is in the future",
                         pe["header"]["compile_time"] or str(ts), 5, ["T1070.006"]))

    # .NET obfuscation
    dn = pe.get("dotnet") or {}
    if dn.get("obfuscators"):
        ctx.add(Evidence("static", "dotnet_obfuscator", f".NET obfuscator: {', '.join(dn['obfuscators'])}",
                         "", 25 if not sig["valid"] else 5, ["T1027"]))
    elif dn.get("obfuscated_name_ratio", 0) > 0.5 and dn.get("type_count", 0) > 10:
        ctx.add(Evidence("static", "dotnet_obfuscated_names", "Mostly unreadable .NET type names",
                         f"{int(dn['obfuscated_name_ratio'] * 100)}% of types", 20, ["T1027"]))
    notable = set(dn.get("notable_members") or [])
    if {"Load", "Invoke"} <= notable and ({"FromBase64String", "Decompress", "CreateDecryptor"} & notable):
        ctx.add(Evidence("static", "dotnet_reflective_load", "Decodes and loads an assembly in memory",
                         ", ".join(sorted(notable))[:300], 40, ["T1620", "T1140"]))
