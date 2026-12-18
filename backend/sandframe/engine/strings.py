"""String extraction and IOC mining.

Extracts ASCII and UTF-16LE strings, then pulls typed indicators out of them with validation
(real TLDs, valid IPs, checksum-valid wallets) so names like `kernel32.dll` or version strings like
`1.2.3.4` in a manifest are not reported as network indicators.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\\^`{|}]{3,2000}", re.I)
DOMAIN_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})\b", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?(?![\d.])")
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I)
REGKEY_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU|HKCR|HKU)"
    r"(?:\\[^\\\r\n\"'<>|]{1,120}){1,12}",
    re.I,
)
WINPATH_RE = re.compile(r"\b[a-z]:\\(?:[^\\/:*?\"<>|\r\n]{1,120}\\){0,15}[^\\/:*?\"<>|\r\n]{1,120}", re.I)
ENVPATH_RE = re.compile(r"%(?:appdata|localappdata|temp|tmp|programdata|userprofile|windir|systemroot|public|"
                        r"startup|allusersprofile)%\\[^\s\"'<>|]{1,200}", re.I)
UNIXPATH_RE = re.compile(r"(?<![\w/])/(?:etc|tmp|var|usr|bin|sbin|dev|proc|root|home|opt|lib|Library|"
                         r"System|Users|Applications)/[\w./@+-]{1,200}")
BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4}){12,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
PDB_RE = re.compile(r"[\w:\\/ .-]{3,240}\.pdb\b", re.I)
UA_RE = re.compile(r"Mozilla/\d\.\d \([^)]{5,200}\)[^\r\n\"]{0,200}")
ONION_RE = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.I)
TELEGRAM_RE = re.compile(r"\b(?:api\.telegram\.org/bot\d{6,12}:[\w-]{30,}|t\.me/[\w+]{3,64})", re.I)
DISCORD_WEBHOOK_RE = re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", re.I)
MUTEX_HINT_RE = re.compile(r"^(?:Global\\|Local\\)[\w{}\-.]{4,120}$")
CVE_RE = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.I)

# File extensions that the domain regex would otherwise mistake for TLDs.
FILE_EXT_TLDS = {
    "exe", "dll", "sys", "com", "bat", "cmd", "ps1", "vbs", "js", "txt", "log", "dat", "tmp", "ini", "cfg", "xml",
    "json", "zip", "rar", "py", "sh", "so", "doc", "pdf", "png", "jpg", "gif", "htm", "html", "php", "asp", "aspx",
    "jsp", "cpp", "hpp", "pdb", "lib", "obj", "manifest", "mui", "ocx", "drv", "inf", "cab", "msi", "lnk", "scr",
    "csv", "db", "sql", "bin", "md", "pl", "rb", "go", "rs", "cs", "vb", "java", "class", "jar", "yml", "yaml", "ts",
    "css", "svg", "map", "lock", "conf", "bak", "old", "new", "dylib", "app", "pkg", "dmg", "img", "iso",
}
# Domains that show up in almost every binary (certificate CRLs, schemas) and are not indicators.
COMMON_BENIGN_DOMAINS = {
    "schemas.microsoft.com", "www.w3.org", "w3.org", "ns.adobe.com", "purl.org", "xml.org", "crl.microsoft.com",
    "www.microsoft.com", "microsoft.com", "go.microsoft.com", "ocsp.digicert.com", "crl3.digicert.com",
    "crl4.digicert.com", "www.digicert.com", "ocsp.verisign.com", "crl.verisign.com", "ocsp.sectigo.com",
    "crl.sectigo.com", "ocsp.comodoca.com", "crl.comodoca.com", "ocsp.globalsign.com", "crl.globalsign.com",
    "secure.globalsign.com", "www.globalsign.com", "ocsp.entrust.net", "crl.entrust.net", "ocsp.usertrust.com",
    "crl.usertrust.com", "cacerts.digicert.com", "www.apache.org", "openxmlformats.org", "schemas.openxmlformats.org",
    "sectigo.com", "digicert.com", "symantec.com", "ts-ocsp.ws.symantec.com", "ts-crl.ws.symantec.com",
    "ts-aia.ws.symantec.com", "s.symcb.com", "s.symcd.com", "sv.symcb.com", "sv.symcd.com", "www.example.com",
    "example.com", "example.org", "localhost", "ocsp.thawte.com", "crl.thawte.com", "pki.goog", "crl.pki.goog",
    "ocsp.pki.goog", "www.openssl.org", "gcc.gnu.org", "www.gnu.org", "gnu.org", "sourceware.org",
    "bugs.launchpad.net", "github.com", "docs.python.org", "www.python.org", "python.org",
}

SUSPICIOUS_COMMANDS: list[tuple[str, str, str, int, list[str]]] = [
    # (regex, category, title, severity, attck)
    (r"vssadmin(?:\.exe)?\s+delete\s+shadows", "shadow_delete", "Deletes Volume Shadow Copies", 75, ["T1490"]),
    (r"wmic(?:\.exe)?\s+shadowcopy\s+delete", "shadow_delete", "Deletes shadow copies via WMIC", 75, ["T1490"]),
    (r"bcdedit(?:\.exe)?\s+/set\s+\{?default\}?\s+(?:recoveryenabled\s+no|bootstatuspolicy)", "recovery_disable",
     "Disables Windows recovery", 70, ["T1490"]),
    (r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)", "backup_delete", "Deletes backups", 70, ["T1490"]),
    (r"cipher(?:\.exe)?\s+/w", "wipe", "Wipes free disk space", 40, ["T1485"]),
    (r"(?:powershell|pwsh)(?:\.exe)?[^\r\n]{0,60}\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
     "ps_encoded", "Runs Base64-encoded PowerShell", 55, ["T1059.001", "T1027"]),
    (r"(?:powershell|pwsh)(?:\.exe)?[^\r\n]{0,80}-(?:w|windowstyle)\s+hidden", "ps_hidden",
     "Runs hidden PowerShell window", 40, ["T1059.001", "T1564.003"]),
    (r"(?:powershell|pwsh)[^\r\n]{0,80}-(?:ep|executionpolicy)\s+bypass", "ps_bypass",
     "Bypasses PowerShell execution policy", 35, ["T1059.001"]),
    (r"(?:iex|invoke-expression)\s*\(?\s*\(?\s*new-object\s+(?:system\.)?net\.webclient\)?\.download(?:string|data)",
     "download_cradle", "PowerShell download-and-execute cradle", 70, ["T1059.001", "T1105"]),
    (r"(?:invoke-webrequest|iwr|wget|curl)\s[^\r\n]{0,200}(?:-outfile|-o\s)", "download_file",
     "Downloads a file from the internet", 35, ["T1105"]),
    (r"certutil(?:\.exe)?\s+[^\r\n]{0,40}-urlcache\s+[^\r\n]{0,40}-f", "certutil_download",
     "Abuses certutil to download files", 65, ["T1105", "T1218"]),
    (r"certutil(?:\.exe)?\s+[^\r\n]{0,20}-decode", "certutil_decode", "Abuses certutil to decode payloads", 50,
     ["T1140"]),
    (r"bitsadmin(?:\.exe)?\s+/transfer", "bits_download", "Uses BITS to download files", 50, ["T1197", "T1105"]),
    (r"mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)", "mshta", "Runs remote/inline code with mshta", 65,
     ["T1218.005"]),
    (r"regsvr32(?:\.exe)?\s+[^\r\n]{0,40}/i:https?:", "squiblydoo", "regsvr32 remote scriptlet (Squiblydoo)", 70,
     ["T1218.010"]),
    (r"rundll32(?:\.exe)?\s+[^\r\n]{0,80}javascript:", "rundll32_js", "rundll32 executing JavaScript", 70,
     ["T1218.011"]),
    (r"schtasks(?:\.exe)?\s+/create", "schtask", "Creates a scheduled task", 40, ["T1053.005"]),
    (r"\\CurrentVersion\\Run(?:Once)?\b", "run_key", "References Run/RunOnce autostart key", 35, ["T1547.001"]),
    (r"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", "startup_folder", "References the Startup folder", 30,
     ["T1547.001"]),
    (r"sc(?:\.exe)?\s+create\s+\S+\s+binpath=", "service_create", "Creates a Windows service", 40, ["T1543.003"]),
    (r"netsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)", "firewall_off",
     "Disables the Windows firewall", 60, ["T1562.004"]),
    (r"Set-MpPreference\s+-Disable(?:RealtimeMonitoring|IOAVProtection|BehaviorMonitoring)", "defender_off",
     "Disables Microsoft Defender", 70, ["T1562.001"]),
    (r"Add-MpPreference\s+-ExclusionPath", "defender_exclusion", "Adds a Defender exclusion", 60, ["T1562.001"]),
    (r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)", "log_clear", "Clears Windows event logs", 60, ["T1070.001"]),
    (r"net\s+user\s+\S+\s+\S+\s+/add", "account_add", "Adds a local user account", 50, ["T1136.001"]),
    (r"net\s+localgroup\s+administrators\s+\S+\s+/add", "admin_add", "Adds a user to Administrators", 55,
     ["T1098"]),
    (r"mimikatz|sekurlsa::|lsadump::|privilege::debug", "mimikatz", "Mimikatz credential theft strings", 85,
     ["T1003.001"]),
    (r"procdump(?:64)?(?:\.exe)?\s+[^\r\n]{0,40}lsass", "lsass_dump", "Dumps LSASS memory", 80, ["T1003.001"]),
    (r"comsvcs(?:\.dll)?[,\s]+minidump", "lsass_dump", "Dumps process memory via comsvcs.dll", 80, ["T1003.001"]),
    (r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)", "hive_dump", "Saves SAM/SECURITY registry hives", 75,
     ["T1003.002"]),
    (r"chmod\s+(?:\+x|[0-7]*7[0-7]{2})\s+/tmp/", "tmp_exec", "Makes a /tmp file executable", 35, ["T1222.002"]),
    (r"(?:curl|wget)\s+[^\r\n|;]{1,200}\|\s*(?:ba|z|da)?sh\b", "pipe_to_shell", "Downloads and pipes into a shell", 65,
     ["T1059.004", "T1105"]),
    (r"/etc/(?:cron\.d|crontab)|crontab\s+-", "cron", "Modifies cron", 40, ["T1053.003"]),
    (r"/etc/rc\.local|systemctl\s+enable|/etc/systemd/system/", "systemd", "Installs a boot-time service", 35,
     ["T1543.002"]),
    (r"\.ssh/authorized_keys", "ssh_keys", "Touches SSH authorized_keys", 50, ["T1098.004"]),
    (r"LD_PRELOAD|/etc/ld\.so\.preload", "ld_preload", "Uses LD_PRELOAD hijacking", 55, ["T1574.006"]),
    (r"stratum\+tcp://|xmrig|cryptonight|minerd|nicehash", "miner", "Cryptocurrency miner indicators", 70, ["T1496"]),
    (r"your (?:important )?files (?:have been|are) encrypted|decrypt(?:ion)? (?:key|tool)|bitcoin wallet|"
     r"readme_for_decrypt|how_to_decrypt|ransom", "ransom_note", "Ransom note language", 70, ["T1486"]),
    (r"keylog|GetAsyncKeyState|SetWindowsHookEx.{0,20}WH_KEYBOARD", "keylogger", "Keylogging indicators", 55,
     ["T1056.001"]),
    (r"\\Google\\Chrome\\User Data\\Default\\(?:Login Data|Cookies)|\\Mozilla\\Firefox\\Profiles|logins\.json|"
     r"Local State", "browser_creds", "Targets browser credential stores", 60, ["T1555.003"]),
    (r"wallet\.dat|\\Exodus\\|\\Electrum\\|\\Ethereum\\keystore|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn",
     "wallet_theft", "Targets cryptocurrency wallets", 60, ["T1005"]),
    (r"VBoxService|VBoxTray|vmtoolsd|vmware|qemu-ga|SbieDll\.dll|wine_get_unix_file_name|cuckoomon",
     "anti_vm", "Virtual machine / sandbox detection strings", 35, ["T1497.001"]),
    (r"\b(?:OllyDbg|x64dbg|x32dbg|ImmunityDebugger|ida64?\.exe|windbg|ProcessHacker|procmon|wireshark|fiddler)\b",
     "anti_analysis_tools", "Looks for analysis tools", 35, ["T1518.001"]),
]
_SUSPICIOUS = [(re.compile(p, re.I), c, t, s, a) for p, c, t, s, a in SUSPICIOUS_COMMANDS]


@lru_cache(maxsize=1)
def _tlds() -> frozenset[str]:
    try:
        return frozenset((DATA_DIR / "tlds.txt").read_text(encoding="utf-8").split())
    except OSError:
        return frozenset({"com", "net", "org", "ru", "cn", "io", "info", "biz", "xyz", "top", "onion"})


def extract_strings(data: bytes, min_len: int = 5, limit: int = 60000) -> list[str]:
    out: list[str] = []
    for m in ASCII_RE.finditer(data):
        if len(m.group()) >= min_len:
            out.append(m.group().decode("ascii", "ignore"))
            if len(out) >= limit:
                return out
    for m in WIDE_RE.finditer(data):
        out.append(m.group().decode("utf-16le", "ignore"))
        if len(out) >= limit:
            break
    return out


def _valid_domain(d: str) -> bool:
    d = d.lower().strip(".")
    if len(d) > 253 or "." not in d:
        return False
    labels = d.split(".")
    tld = labels[-1]
    if tld in FILE_EXT_TLDS and tld not in {"com"}:
        return False
    if tld not in _tlds():
        return False
    if tld == "com" and len(labels) == 2 and labels[0] in {"cmd", "command", "win", "mscoree", "comdlg32"}:
        return False
    if all(lbl.isdigit() for lbl in labels[:-1]):
        return False
    if len(labels[-2]) < 2:
        return False
    return True


def _ip_kind(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_private:
        return "private"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved or addr.is_link_local:
        return "reserved"
    return "public"


def _looks_like_version(ip: str, context: str) -> bool:
    ctx = context.lower()
    return any(k in ctx for k in ("version", "assemblyversion", "fileversion", "productversion", "v=", "build"))


def _btc_valid(addr: str) -> bool:
    if addr.startswith("bc1"):
        return True  # bech32 checksum not verified; length/charset already strict
    try:
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        num = 0
        for ch in addr:
            num = num * 58 + alphabet.index(ch)
        raw = num.to_bytes(25, "big")
        import hashlib

        return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]
    except Exception:
        return False


def refang(value: str) -> str:
    return (value.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
            .replace("[dot]", "."))


def _decode_base64_candidates(strings: Iterable[str], limit: int = 40) -> list[dict[str, str]]:
    out = []
    seen = set()
    for s in strings:
        for m in B64_RE.finditer(s):
            blob = m.group()
            if len(blob) < 48 or blob in seen:
                continue
            seen.add(blob)
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            except Exception:
                continue
            text = None
            if raw[:2] == b"MZ":
                text = "[PE executable embedded as Base64]"
            else:
                for enc in ("utf-16le", "utf-8"):
                    try:
                        t = raw.decode(enc)
                    except UnicodeDecodeError:
                        continue
                    printable = sum(1 for c in t if c.isprintable() or c in "\r\n\t")
                    if t and printable / len(t) > 0.92:
                        text = t
                        break
            if text:
                out.append({"encoded": blob[:120] + ("…" if len(blob) > 120 else ""), "decoded": text[:2000]})
                if len(out) >= limit:
                    return out
    return out


def mine(strings: list[str], extra_text: str = "") -> dict[str, Any]:
    """Return typed indicators + suspicious command hits from a list of strings."""
    corpus = strings + ([extra_text] if extra_text else [])
    urls: dict[str, None] = {}
    domains: dict[str, None] = {}
    ips: dict[str, str] = {}
    emails: dict[str, None] = {}
    regkeys: dict[str, None] = {}
    paths: dict[str, None] = {}
    wallets: list[dict[str, str]] = []
    pdbs: dict[str, None] = {}
    uas: dict[str, None] = {}
    mutexes: dict[str, None] = {}
    cves: dict[str, None] = {}
    messengers: dict[str, None] = {}

    for raw in corpus:
        s = refang(raw)
        for m in URL_RE.finditer(s):
            u = m.group().rstrip(".,;)]}'\"")
            urls[u] = None
        for m in DOMAIN_RE.finditer(s):
            d = m.group(1).lower().rstrip(".")
            if _valid_domain(d) and d not in COMMON_BENIGN_DOMAINS:
                domains[d] = None
        for m in IPV4_RE.finditer(s):
            ip = m.group().split(":")[0]
            if _looks_like_version(ip, s):
                continue
            kind = _ip_kind(ip)
            if kind in ("public", "private"):
                ips[m.group()] = kind
        for m in EMAIL_RE.finditer(s):
            if _valid_domain(m.group().split("@", 1)[1]):
                emails[m.group().lower()] = None
        for m in REGKEY_RE.finditer(s):
            regkeys[m.group()] = None
        for rx in (WINPATH_RE, ENVPATH_RE, UNIXPATH_RE):
            for m in rx.finditer(s):
                p = m.group()
                if len(p) > 6:
                    paths[p] = None
        for m in PDB_RE.finditer(s):
            pdbs[m.group().strip()] = None
        for m in UA_RE.finditer(s):
            uas[m.group()] = None
        for m in CVE_RE.finditer(s):
            cves[m.group().upper()] = None
        for rx in (TELEGRAM_RE, DISCORD_WEBHOOK_RE, ONION_RE):
            for m in rx.finditer(s):
                messengers[m.group()] = None
        if MUTEX_HINT_RE.match(s):
            mutexes[s] = None
        for m in BTC_RE.finditer(s):
            if _btc_valid(m.group()):
                wallets.append({"coin": "BTC", "address": m.group()})
        for m in ETH_RE.finditer(s):
            wallets.append({"coin": "ETH", "address": m.group()})
        for m in XMR_RE.finditer(s):
            wallets.append({"coin": "XMR", "address": m.group()})

    # Domains that only appear as a URL host are still useful; add them.
    for u in urls:
        host = re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/")[0].split(":")[0].split("@")[-1].lower()
        if host and _valid_domain(host) and host not in COMMON_BENIGN_DOMAINS:
            domains[host] = None
    urls_list = [u for u in urls if not any(b in u.lower() for b in COMMON_BENIGN_DOMAINS)]

    hits: dict[str, dict[str, Any]] = {}
    for s in corpus:
        for rx, cat, title, sev, attck in _SUSPICIOUS:
            m = rx.search(s)
            if m and cat not in hits:
                hits[cat] = {"category": cat, "title": title, "severity": sev, "attck": attck,
                             "match": m.group()[:300], "context": s[:400]}

    seen_w = set()
    wallets_u = []
    for w in wallets:
        if w["address"] not in seen_w:
            seen_w.add(w["address"])
            wallets_u.append(w)

    return {
        "urls": urls_list[:200],
        "domains": list(domains)[:200],
        "ips": [{"value": k, "scope": v} for k, v in list(ips.items())[:200]],
        "emails": list(emails)[:100],
        "registry_keys": list(regkeys)[:150],
        "file_paths": list(paths)[:150],
        "pdb_paths": list(pdbs)[:10],
        "user_agents": list(uas)[:20],
        "mutexes": list(mutexes)[:50],
        "cves": list(cves)[:50],
        "messaging": list(messengers)[:30],
        "wallets": wallets_u[:30],
        "base64": _decode_base64_candidates(corpus),
        "suspicious": list(hits.values()),
    }


INTERESTING_RE = re.compile(
    r"(?:https?://|\\\\|[a-z]:\\|HKEY_|HKLM|HKCU|cmd\.exe|powershell|\.exe\b|\.dll\b|\.ps1|password|passwd|"
    r"token|secret|api[_-]?key|bitcoin|wallet|encrypt|decrypt|inject|hook|debug|sandbox|virtual|vmware|vbox|"
    r"mutex|global\\|user-agent|mozilla/|socket|connect|download|upload|shell|exec|/bin/|/tmp/|cron|ssh|sudo)",
    re.I,
)


def interesting(strings: list[str], limit: int = 400) -> list[str]:
    seen: dict[str, None] = {}
    for s in strings:
        t = s.strip()
        if 6 <= len(t) <= 400 and INTERESTING_RE.search(t):
            seen[t] = None
            if len(seen) >= limit:
                break
    return list(seen)
