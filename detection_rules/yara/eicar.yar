rule eicar_test_file
{
    meta:
        severity = "high"
        description = "EICAR standard anti-malware test file (harmless; confirms the detection pipeline works)"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        // Benign descriptive fragments only — the full runnable EICAR string is never
        // stored contiguously in this repository (see app/malware/identify.py).
        $desc = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
        $tail = "$H+H*"
    condition:
        all of them
}
