/*
 * Sandframe rules — small, high-signal rules that complement YARA-Forge.
 * Each rule carries a `score` (0-100) used by the verdict engine and optional ATT&CK ids.
 */

rule SF_EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file"
        score = 100
        family = "EICAR-Test-File"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 or ($eicar and filesize < 256)
}

rule SF_PowerShell_Download_Execute
{
    meta:
        description = "PowerShell downloads and executes code in one line"
        score = 70
        attck = "T1059.001,T1105"
    strings:
        $dl1 = "DownloadString(" nocase
        $dl2 = "DownloadData(" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Net.WebClient" nocase
        $ex1 = "IEX" nocase fullword
        $ex2 = "Invoke-Expression" nocase
        $ex3 = "| iex" nocase
    condition:
        filesize < 5MB and any of ($dl*) and any of ($ex*)
}

rule SF_AMSI_Bypass_Strings
{
    meta:
        description = "AMSI bypass technique strings"
        score = 75
        attck = "T1562.001"
    strings:
        $a1 = "AmsiScanBuffer" ascii wide
        $a2 = "amsiInitFailed" ascii wide nocase
        $a3 = "AmsiUtils" ascii wide
        $p1 = "VirtualProtect" ascii wide
        $p2 = "SetValue($null,$true)" ascii wide nocase
        $p3 = "GetField(" ascii wide nocase
    condition:
        filesize < 10MB and (($a2 and $p2) or ($a1 and $p1 and uint16(0) != 0x5A4D) or ($a3 and $p3))
}

rule SF_Shellcode_Loader_Win_API
{
    meta:
        description = "Script or document that allocates memory and starts a thread (shellcode loader)"
        score = 70
        attck = "T1055,T1106"
    strings:
        $va = "VirtualAlloc" ascii wide nocase
        $ct1 = "CreateThread" ascii wide nocase
        $ct2 = "EnumSystemLocales" ascii wide nocase
        $ct3 = "CallWindowProc" ascii wide nocase
        $mv1 = "RtlMoveMemory" ascii wide nocase
        $mv2 = "Marshal]::Copy" ascii wide nocase
        $mv3 = "WriteProcessMemory" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and $va and any of ($ct*) and any of ($mv*)
}

rule SF_Ransom_Note_Language
{
    meta:
        description = "Ransom note phrases"
        score = 60
        attck = "T1486"
    strings:
        $s1 = "files have been encrypted" nocase ascii wide
        $s2 = "files are encrypted" nocase ascii wide
        $s3 = "to decrypt your files" nocase ascii wide
        $s4 = "decryption key" nocase ascii wide
        $s5 = "bitcoin" nocase ascii wide
        $s6 = ".onion" nocase ascii wide
        $s7 = "tor browser" nocase ascii wide
    condition:
        3 of them
}

rule SF_Shadow_Copy_Deletion
{
    meta:
        description = "Commands that destroy Windows recovery data"
        score = 75
        attck = "T1490"
    strings:
        $v1 = "vssadmin delete shadows" nocase ascii wide
        $v2 = "vssadmin.exe delete shadows" nocase ascii wide
        $w1 = "shadowcopy delete" nocase ascii wide
        $b1 = "recoveryenabled no" nocase ascii wide
        $b2 = "wbadmin delete catalog" nocase ascii wide
    condition:
        any of them
}

rule SF_Mimikatz_Strings
{
    meta:
        description = "Mimikatz / credential theft tooling strings"
        score = 85
        family = "Mimikatz"
        attck = "T1003.001"
    strings:
        $s1 = "sekurlsa::logonpasswords" nocase ascii wide
        $s2 = "lsadump::sam" nocase ascii wide
        $s3 = "privilege::debug" nocase ascii wide
        $s4 = "gentilkiwi" ascii wide
        $s5 = "mimikatz" nocase ascii wide
        $s6 = "kerberos::golden" nocase ascii wide
    condition:
        2 of them
}

rule SF_Linux_Reverse_Shell
{
    meta:
        description = "Linux reverse shell one-liners"
        score = 70
        attck = "T1059.004"
    strings:
        $r1 = /bash -i >& ?\/dev\/tcp\/[0-9a-z.\-]+\/[0-9]+/ nocase
        $r2 = /nc(at)? [^\n]{0,40}-e \/bin\/(ba)?sh/ nocase
        $r3 = "socket.socket(socket.AF_INET" ascii
        $r4 = "pty.spawn(" ascii
        $r5 = /\/dev\/tcp\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]+/
    condition:
        filesize < 5MB and (any of ($r1, $r2, $r5) or ($r3 and $r4))
}

rule SF_Coinminer_Strings
{
    meta:
        description = "Cryptocurrency miner configuration strings"
        score = 70
        attck = "T1496"
    strings:
        $s1 = "stratum+tcp://" nocase ascii wide
        $s2 = "stratum+ssl://" nocase ascii wide
        $s3 = "xmrig" nocase ascii wide
        $s4 = "\"donate-level\"" ascii
        $s5 = "cryptonight" nocase ascii wide
        $s6 = "randomx" nocase ascii wide fullword
    condition:
        2 of them
}

rule SF_Browser_Credential_Stealer
{
    meta:
        description = "Accesses several browser credential and cookie stores"
        score = 65
        attck = "T1555.003,T1539"
    strings:
        $b1 = "\\Google\\Chrome\\User Data" nocase ascii wide
        $b2 = "\\Microsoft\\Edge\\User Data" nocase ascii wide
        $b3 = "\\BraveSoftware\\Brave-Browser\\User Data" nocase ascii wide
        $b4 = "\\Mozilla\\Firefox\\Profiles" nocase ascii wide
        $b5 = "\\Opera Software\\Opera Stable" nocase ascii wide
        $f1 = "Login Data" ascii wide
        $f2 = "Cookies" ascii wide fullword
        $f3 = "logins.json" ascii wide
        $f4 = "Local State" ascii wide
        $f5 = "encrypted_key" ascii wide
    condition:
        3 of ($b*) and 2 of ($f*)
}

rule SF_Telegram_Discord_Exfil
{
    meta:
        description = "Exfiltration through Telegram bot API or Discord webhooks"
        score = 60
        attck = "T1567"
    strings:
        $t1 = /api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_\-]{30,}/ ascii wide
        $t2 = "api.telegram.org/bot" ascii wide
        $d1 = /discord(app)?\.com\/api\/webhooks\/[0-9]{10,}\/[A-Za-z0-9_\-]{20,}/ ascii wide
    condition:
        $t1 or $d1 or ($t2 and filesize < 5MB and uint16(0) == 0x5A4D)
}

rule SF_HTML_Smuggling
{
    meta:
        description = "HTML smuggling — assembles a file in the browser and saves it"
        score = 65
        attck = "T1027.006"
    strings:
        $h = "<html" nocase
        $b1 = "new Blob(" nocase
        $b2 = "msSaveOrOpenBlob" nocase
        $d1 = ".download =" nocase
        $d2 = ".download=" nocase
        $d3 = "createObjectURL" nocase
        $c1 = "atob(" nocase
        $c2 = "Uint8Array" nocase
    condition:
        filesize < 20MB and $h and any of ($b*) and any of ($d*) and any of ($c*)
}

rule SF_Office_Remote_Template
{
    meta:
        description = "OOXML relationship pointing to a remote template or OLE object"
        score = 60
        attck = "T1221"
    strings:
        $r = /Target="https?:\/\/[^"]{4,300}"[^>]{0,200}TargetMode="External"/ nocase
        $t1 = "attachedTemplate" ascii
        $t2 = "oleObject" ascii
    condition:
        $r and any of ($t*)
}

rule SF_Packed_UPX
{
    meta:
        description = "UPX-packed executable"
        score = 25
        attck = "T1027.002"
    strings:
        $u1 = "UPX!" ascii
        $u2 = "UPX0" ascii
        $u3 = "UPX1" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and 2 of them
}
