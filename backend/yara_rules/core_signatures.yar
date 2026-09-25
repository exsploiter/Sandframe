rule EICAR_Test_File
{
    meta:
        description = "Detects the EICAR anti-virus test file"
        author = "Sandframe"
        reference = "https://www.eicar.org/"
        severity = "informational"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded
{
    meta:
        description = "Detects encoded PowerShell command patterns"
        author = "Sandframe"
        technique = "T1059.001"
        severity = "high"

    strings:
        $ps1 = "-EncodedCommand" nocase
        $ps2 = "-enc " nocase
        $ps3 = "Invoke-Expression" nocase
        $ps4 = "IEX(" nocase
        $ps5 = "powershell.exe -e " nocase

    condition:
        any of them
}

rule Suspicious_Network_Downloader
{
    meta:
        description = "Detects download/fetch patterns in executables"
        author = "Sandframe"
        technique = "T1105"
        severity = "medium"

    strings:
        $url1 = "URLDownloadToFile" nocase
        $url2 = "InternetOpenUrl" nocase
        $url3 = "HttpSendRequest" nocase
        $wget = "wget " nocase
        $curl = "curl " nocase

    condition:
        any of them
}

rule Process_Injection_APIs
{
    meta:
        description = "Detects process injection API imports"
        author = "Sandframe"
        technique = "T1055"
        severity = "high"

    strings:
        $api1 = "VirtualAllocEx"
        $api2 = "WriteProcessMemory"
        $api3 = "CreateRemoteThread"
        $api4 = "NtMapViewOfSection"

    condition:
        2 of them
}

rule Anti_Debug_Evasion
{
    meta:
        description = "Detects anti-debugging API usage"
        author = "Sandframe"
        technique = "T1622"
        severity = "medium"

    strings:
        $dbg1 = "IsDebuggerPresent"
        $dbg2 = "CheckRemoteDebuggerPresent"
        $dbg3 = "NtQueryInformationProcess"
        $dbg4 = "OutputDebugString"

    condition:
        2 of them
}

rule Registry_Persistence
{
    meta:
        description = "Detects registry Run key persistence strings"
        author = "Sandframe"
        technique = "T1547.001"
        severity = "high"

    strings:
        $reg1 = "CurrentVersion\\Run" nocase
        $reg2 = "CurrentVersion\\RunOnce" nocase
        $reg3 = "RegSetValueEx" nocase

    condition:
        any of ($reg1, $reg2) and $reg3
}
