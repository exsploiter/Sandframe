"""Script analysis: PowerShell, JavaScript/JScript, VBScript, batch, shell, HTA, Python.

A static deobfuscator peels common layers (Base64 -EncodedCommand, char-code arrays,
string concatenation, reversed strings, `-replace` tricks, hex/URL escapes) up to a few
rounds. Every decoded layer is kept so an analyst can see what was hidden.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any

from sandframe.engine.context import AnalysisContext, Evidence
from sandframe.engine.hashing import entropy_fast

MAX_TEXT = 2_000_000


def _decode_text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    if len(data) > 8 and data[1:8:2] == b"\x00\x00\x00\x00":
        try:
            return data.decode("utf-16le")
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _b64_utf16(s: str) -> str | None:
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    for enc in ("utf-16le", "utf-8"):
        try:
            t = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if t and sum(c.isprintable() or c in "\r\n\t" for c in t) / len(t) > 0.9:
            return t
    return None


def _peel(text: str) -> tuple[str, list[dict[str, str]]]:
    layers: list[dict[str, str]] = []
    cur = text
    for _round in range(5):
        new = cur
        # PowerShell -EncodedCommand
        for m in re.finditer(r"-(?:e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{16,})", new, re.I):
            dec = _b64_utf16(m.group(1))
            if dec:
                layers.append({"technique": "PowerShell -EncodedCommand (Base64/UTF-16LE)", "output": dec[:5000]})
                new = new.replace(m.group(0), dec)
        # FromBase64String('...')
        for m in re.finditer(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)", new, re.I):
            dec = _b64_utf16(m.group(1))
            if dec:
                layers.append({"technique": "FromBase64String", "output": dec[:5000]})
                new = new.replace(m.group(0), "'" + dec + "'")
        # atob('...')
        for m in re.finditer(r"atob\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)", new):
            dec = _b64_utf16(m.group(1))
            if dec:
                layers.append({"technique": "atob (Base64)", "output": dec[:5000]})
                new = new.replace(m.group(0), "'" + dec + "'")
        # [char]72+[char]101 / [char[]](72,101) / String.fromCharCode(72,101) / Chr(72) & Chr(101)
        def chars(nums: str) -> str:
            try:
                return "".join(chr(int(n, 0) if n.lower().startswith("0x") else int(n))
                               for n in re.findall(r"0x[0-9a-f]+|\d+", nums, re.I) if int(n, 0) < 0x110000)
            except ValueError:
                return ""
        for rx, name in (
            (r"String\.fromCharCode\(([\d,\s]+)\)", "String.fromCharCode"),
            (r"\[char\[\]\]\s*\(([\d,\s]+)\)", "[char[]] array"),
        ):
            for m in re.finditer(rx, new, re.I):
                dec = chars(m.group(1))
                if len(dec) >= 3:
                    layers.append({"technique": name, "output": dec[:5000]})
                    new = new.replace(m.group(0), "'" + dec + "'")
        seq = re.findall(r"(?:\[char\]\s*\d{1,3}\s*\+?\s*){4,}", new, re.I)
        for s in seq:
            dec = chars(s)
            layers.append({"technique": "[char] concatenation", "output": dec[:5000]})
            new = new.replace(s, "'" + dec + "'")
        seq = re.findall(r"(?:Chrw?\(\s*\d{1,5}\s*\)\s*&?\s*){4,}", new, re.I)
        for s in seq:
            dec = chars(s)
            layers.append({"technique": "Chr() concatenation", "output": dec[:5000]})
            new = new.replace(s, '"' + dec + '"')
        # 'abc'+'def'  "abc" & "def"
        before = new
        new = re.sub(r"(['\"])([^'\"\r\n]{0,200})\1\s*[+&]\s*(['\"])([^'\"\r\n]{0,200})\3",
                     lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), new)
        if new != before:
            layers.append({"technique": "String concatenation", "output": ""})
        # StrReverse("...") / -join ('...')[-1..-N]
        for m in re.finditer(r"StrReverse\(\s*\"([^\"]{4,})\"\s*\)", new, re.I):
            layers.append({"technique": "StrReverse", "output": m.group(1)[::-1][:5000]})
            new = new.replace(m.group(0), '"' + m.group(1)[::-1] + '"')
        # %XX URL escapes inside unescape()/decodeURIComponent()
        for m in re.finditer(r"(?:unescape|decodeURIComponent)\(\s*['\"]((?:%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}|[^'\"]){8,})['\"]\s*\)", new):
            raw = m.group(1)
            dec = re.sub(r"%u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), raw)
            dec = urllib.parse.unquote(dec)
            layers.append({"technique": "unescape / URL encoding", "output": dec[:5000]})
            new = new.replace(m.group(0), "'" + dec + "'")
        # \xNN escapes
        if re.search(r"(?:\\x[0-9a-fA-F]{2}){8,}", new):
            dec_new = re.sub(r"(?:\\x[0-9a-fA-F]{2})+",
                             lambda m: bytes.fromhex(m.group().replace("\\x", "")).decode("latin-1"), new)
            layers.append({"technique": "Hex escapes", "output": ""})
            new = dec_new
        # 'xxABCxx' -replace 'xx',''
        for m in re.finditer(r"(['\"])([^'\"]{6,})\1\s*-replace\s*(['\"])([^'\"]{1,20})\3\s*,\s*(['\"])([^'\"]{0,20})\5",
                             new, re.I):
            try:
                dec = re.sub(m.group(4), m.group(6), m.group(2))
            except re.error:
                dec = m.group(2).replace(m.group(4), m.group(6))
            layers.append({"technique": "-replace substitution", "output": dec[:5000]})
            new = new.replace(m.group(0), "'" + dec + "'")
        if new == cur:
            break
        cur = new
    return cur, [l for l in layers if l["output"] or l["technique"]][:40]


def _metrics(text: str) -> dict[str, Any]:
    lines = text.splitlines() or [""]
    longest = max(len(l) for l in lines)
    specials = sum(1 for c in text if c in "`^+&'\"[](){}$%")
    return {
        "lines": len(lines),
        "chars": len(text),
        "longest_line": longest,
        "entropy": round(entropy_fast(text.encode("utf-8", "ignore")[:500_000]), 3),
        "special_char_ratio": round(specials / max(1, len(text)), 3),
        "backtick_count": text.count("`"),
        "caret_count": text.count("^"),
    }


LANG_PATTERNS: dict[str, list[tuple[str, str, int, list[str]]]] = {
    "powershell": [
        (r"\b(?:iex|invoke-expression)\b", "Invoke-Expression (runs dynamic code)", 25, ["T1059.001"]),
        (r"reflection\.assembly\]::load|\[system\.reflection\.assembly\]::load", "Loads .NET assembly in memory", 45,
         ["T1620"]),
        (r"amsiutils|amsiinitfailed|amsiscanbuffer", "AMSI bypass", 65, ["T1562.001"]),
        (r"add-type\s+[^\r\n]{0,100}dllimport|virtualalloc|createthread", "Calls native APIs (shellcode loader)", 45,
         ["T1106", "T1055"]),
        (r"start-process\s+[^\r\n]{0,80}-windowstyle\s+hidden", "Starts hidden processes", 30, ["T1564.003"]),
        (r"get-wmiobject|get-ciminstance|invoke-wmimethod", "Uses WMI", 10, ["T1047"]),
        (r"\bsystem\.net\.sockets\.tcpclient\b", "Raw TCP client (reverse shell?)", 45, ["T1095"]),
        (r"convertto-securestring|get-credential", "Handles credentials", 10, ["T1552"]),
        (r"compress-archive|\.uploadfile\(|\.uploadstring\(", "Packages/uploads data", 25, ["T1560", "T1041"]),
    ],
    "javascript": [
        (r"new\s+activexobject|wscript\.createobject", "Creates ActiveX/COM objects", 30, ["T1559.001"]),
        (r"wscript\.shell|\.run\(", "Runs commands via WScript.Shell", 35, ["T1059.007"]),
        (r"\beval\s*\(", "eval() of dynamic code", 15, ["T1027"]),
        (r"scripting\.filesystemobject", "Accesses the file system", 15, ["T1083"]),
        (r"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest", "Makes HTTP requests", 25, ["T1105"]),
        (r"adodb\.stream", "Writes binary data to disk", 30, ["T1105"]),
    ],
    "vbscript": [
        (r"createobject\(\s*\"wscript\.shell\"\s*\)", "Creates WScript.Shell", 35, ["T1059.005"]),
        (r"\bexecute(?:global)?\b", "Execute/ExecuteGlobal of dynamic code", 25, ["T1027"]),
        (r"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest", "Makes HTTP requests", 25, ["T1105"]),
        (r"adodb\.stream", "Writes binary data to disk", 30, ["T1105"]),
        (r"getobject\(\s*\"winmgmts", "Uses WMI", 20, ["T1047"]),
    ],
    "batch": [
        (r"%[a-z]:~\d+,\d+%", "Variable substring obfuscation", 30, ["T1027"]),
        (r"\bstart\s+/b|\bstart\s+\"\"\s+/min", "Starts hidden/background processes", 10, ["T1564.003"]),
    ],
    "shell": [
        (r"base64\s+(?:-d|--decode)", "Decodes Base64 payloads", 20, ["T1140"]),
        (r"/dev/tcp/\S+/\d+", "Bash /dev/tcp reverse shell", 60, ["T1059.004", "T1095"]),
        (r"\bnc\b[^\r\n]{0,40}-e\s+/bin/(?:ba)?sh|ncat\s[^\r\n]{0,40}--exec", "Netcat reverse shell", 60,
         ["T1059.004"]),
        (r"history\s+-c|unset\s+histfile|histfile=/dev/null", "Clears shell history", 40, ["T1070.003"]),
        (r"iptables\s+-f|ufw\s+disable|setenforce\s+0", "Disables host firewall/SELinux", 45, ["T1562.004"]),
        (r"pkill\s+-9|killall\s+-9", "Kills competing processes", 15, ["T1489"]),
    ],
}
LANG_PATTERNS["hta"] = LANG_PATTERNS["javascript"] + LANG_PATTERNS["vbscript"]
LANG_PATTERNS["wsf"] = LANG_PATTERNS["hta"]
LANG_PATTERNS["python"] = [
    (r"exec\s*\(\s*(?:base64|zlib|marshal|codecs)", "exec() of decoded payload", 50, ["T1027", "T1059.006"]),
    (r"ctypes\.windll|virtualalloc", "Calls native Windows APIs", 35, ["T1106"]),
    (r"socket\.socket\([^)]*\)[\s\S]{0,200}subprocess", "Socket + subprocess (reverse shell?)", 50, ["T1059.006"]),
]


def analyze(ctx: AnalysisContext) -> dict[str, Any]:
    lang = ctx.file_type.get("subtype", "unknown")
    text = _decode_text(ctx.data[:MAX_TEXT])
    deob, layers = _peel(text)
    metrics = _metrics(text)
    out: dict[str, Any] = {
        "language": lang,
        "metrics": metrics,
        "layers": layers,
        "deobfuscated": deob[:50_000] if deob != text else None,
        "preview": text[:20_000],
    }
    ctx.report.setdefault("_extra_text", []).append(deob[:MAX_TEXT])

    low = deob.lower()
    patterns = LANG_PATTERNS.get(lang, [])
    if lang in ("hta", "wsf"):
        patterns = LANG_PATTERNS["hta"]
    for rx, title, sev, attck in patterns:
        m = re.search(rx, low, re.I)
        if m:
            ctx.add(Evidence("static", f"script_{re.sub(r'[^a-z]+', '_', title.lower())[:30]}", title,
                             deob[max(0, m.start() - 60):m.end() + 100].strip()[:300], sev, attck))

    real_layers = [l for l in layers if l["output"]]
    if real_layers:
        ctx.add(Evidence("static", "script_obfuscation_layers", f"{len(real_layers)} obfuscation layer(s) decoded",
                         ", ".join(sorted({l['technique'] for l in real_layers}))[:300],
                         min(15 + 10 * len(real_layers), 45), ["T1027", "T1140"]))
    if metrics["longest_line"] > 3000 and metrics["entropy"] > 5.2:
        ctx.add(Evidence("static", "script_long_line", "Very long high-entropy line",
                         f"{metrics['longest_line']} chars, entropy {metrics['entropy']}", 20, ["T1027"]))
    if metrics["backtick_count"] > 20 and lang == "powershell":
        ctx.add(Evidence("static", "ps_backticks", "PowerShell backtick obfuscation",
                         f"{metrics['backtick_count']} backticks", 25, ["T1027"]))
    if metrics["caret_count"] > 30 and lang == "batch":
        ctx.add(Evidence("static", "batch_carets", "Batch caret obfuscation", f"{metrics['caret_count']} carets", 25,
                         ["T1027"]))
    return out


def analyze_html(ctx: AnalysisContext) -> dict[str, Any]:
    text = _decode_text(ctx.data[:MAX_TEXT])
    low = text.lower()
    scripts = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", text, re.I)[:30]
    forms = re.findall(r"<form\b[^>]*>", text, re.I)[:20]
    out = {
        "title": (re.search(r"<title[^>]*>([^<]{0,200})", text, re.I) or [None, None])[1],
        "scripts": len(scripts),
        "external_scripts": re.findall(r"<script\b[^>]*src=['\"]([^'\"]+)", text, re.I)[:30],
        "forms": forms,
        "password_fields": len(re.findall(r"type=['\"]?password", low)),
        "iframes": re.findall(r"<iframe\b[^>]*src=['\"]([^'\"]+)", text, re.I)[:20],
        "meta_refresh": re.findall(r"http-equiv=['\"]?refresh[^>]*content=['\"]([^'\"]+)", text, re.I)[:5],
    }
    js = "\n".join(scripts)
    deob, layers = _peel(js)
    out["layers"] = layers
    ctx.report.setdefault("_extra_text", []).append(deob + "\n" + text[:500_000])
    # HTML smuggling: Blob + download attribute / msSaveOrOpenBlob building a file client-side.
    if re.search(r"new\s+blob\s*\(", low) and re.search(r"\.download\s*=|mssaveoropenblob|createobjecturl", low):
        ctx.add(Evidence("static", "html_smuggling", "HTML smuggling (builds and downloads a file in the browser)",
                         "Blob + download/createObjectURL", 55, ["T1027.006"]))
    if out["password_fields"] and any(re.search(r"action=['\"]https?://", f, re.I) for f in forms):
        ctx.add(Evidence("static", "html_credential_form", "Password form posting to an external site",
                         forms[0][:200], 40, ["T1566.002", "T1056.003"]))
    if re.search(r"atob\(|unescape\(|eval\(|document\.write\(\s*unescape", js, re.I) and len(js) > 2000:
        ctx.add(Evidence("static", "html_obfuscated_js", "Obfuscated inline JavaScript", "", 25, ["T1027"]))
    return out
