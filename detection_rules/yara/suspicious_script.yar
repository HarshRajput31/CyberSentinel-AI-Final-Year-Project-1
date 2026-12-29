rule suspicious_script_constructs
{
    meta:
        severity = "medium"
        description = "Script contains download/execute or encoded-command constructs"
    strings:
        $s1 = "FromBase64String" ascii nocase
        $s2 = "Invoke-Expression" ascii nocase
        $s3 = "DownloadString" ascii nocase
        $s4 = "-EncodedCommand" ascii nocase
        $s5 = "powershell -enc" ascii nocase
    condition:
        any of them
}
