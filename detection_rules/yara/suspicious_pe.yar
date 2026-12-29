rule pe_suspicious_api_strings
{
    meta:
        severity = "medium"
        description = "PE file referencing APIs commonly abused for injection/download"
    strings:
        $mz = { 4D 5A }
        $a1 = "VirtualAllocEx" ascii nocase
        $a2 = "WriteProcessMemory" ascii nocase
        $a3 = "CreateRemoteThread" ascii nocase
        $a4 = "URLDownloadToFile" ascii nocase
        $a5 = "WinExec" ascii nocase
    condition:
        $mz at 0 and 2 of ($a*)
}
