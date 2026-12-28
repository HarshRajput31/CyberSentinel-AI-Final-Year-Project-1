"""Request anomaly detection over synthetic HTTP transactions.

Deterministic, signature- and threshold-based heuristics. These are *detections*
on prerecorded/synthetic traffic — they never generate or replay attack traffic.
Findings are grouped per (signature, source IP) so volume does not explode.
"""

from __future__ import annotations

import re
from collections import defaultdict

from app.websec.schema import Finding, FindingType, HttpTransaction, Severity

_SIGNATURES: list[tuple[str, re.Pattern[str], Severity, str]] = [
    ("path_traversal", re.compile(r"\.\./|\.\.%2f|%2e%2e%2f", re.IGNORECASE), Severity.high,
     "Directory traversal sequence in request path/query."),
    ("sql_injection", re.compile(r"union(\s|\+)+select|'\s*or\s*'?1'?\s*=\s*'?1|;\s*--|/\*.*\*/", re.IGNORECASE),
     Severity.high, "SQL-injection signature in request."),
    ("xss", re.compile(r"<script|onerror\s*=|javascript:|%3cscript", re.IGNORECASE), Severity.high,
     "Cross-site-scripting signature in request."),
    ("cmd_injection", re.compile(r";\s*(cat|ls|id|whoami|curl|wget)\b|\|\s*(sh|bash)\b", re.IGNORECASE),
     Severity.high, "Command-injection signature in request."),
]

_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_LONG_QUERY = 1024
_SCANNER_4XX_THRESHOLD = 15  # distinct 4xx from one IP => likely scanning


def detect_anomalies(txns: list[HttpTransaction]) -> list[Finding]:
    findings: list[Finding] = []
    # (signature_name, src_ip) -> [sample paths]
    sig_hits: dict[tuple[str, str], list[str]] = defaultdict(list)
    method_hits: dict[tuple[str, str], int] = defaultdict(int)
    long_query: dict[str, int] = defaultdict(int)
    errors_by_ip: dict[str, int] = defaultdict(int)

    for t in txns:
        ip = t.src_ip or "unknown"
        haystack = f"{t.path}"
        for name, rx, _sev, _desc in _SIGNATURES:
            if rx.search(haystack):
                sig_hits[(name, ip)].append(t.path)
        if t.method.upper() not in _ALLOWED_METHODS:
            method_hits[(t.method.upper(), ip)] += 1
        if len(t.path) > _LONG_QUERY:
            long_query[ip] += 1
        # Count application-level client errors only; WAF-blocked requests are
        # surfaced separately by WAF classification, not as scanning noise.
        if 400 <= t.status < 500 and t.waf_decision not in ("block", "deny"):
            errors_by_ip[ip] += 1

    sev_by_name = {name: sev for name, _rx, sev, _d in _SIGNATURES}
    desc_by_name = {name: d for name, _rx, _s, d in _SIGNATURES}
    for (name, ip), paths in sorted(sig_hits.items()):
        findings.append(
            Finding(
                finding_type=FindingType.request_anomaly,
                severity=sev_by_name[name],
                title=f"{name.replace('_', ' ').title()} attempts from {ip}",
                description=f"{desc_by_name[name]} {len(paths)} request(s) observed.",
                target=f"anomaly:{name}:{ip}",
                recommendation="Confirm WAF coverage for this signature; block or rate-limit the source.",
                evidence={"source_ip": ip, "count": len(paths), "samples": paths[:3]},
            )
        )
    for (method, ip), count in sorted(method_hits.items()):
        findings.append(
            Finding(
                finding_type=FindingType.request_anomaly,
                severity=Severity.medium,
                title=f"Unusual HTTP method '{method}' from {ip}",
                description=f"{count} request(s) used a non-standard/unexpected method.",
                target=f"anomaly:method_{method}:{ip}",
                recommendation="Restrict allowed HTTP methods at the web server / WAF.",
                evidence={"source_ip": ip, "method": method, "count": count},
            )
        )
    for ip, count in sorted(long_query.items()):
        findings.append(
            Finding(
                finding_type=FindingType.request_anomaly,
                severity=Severity.medium,
                title=f"Oversized request path from {ip}",
                description=f"{count} request(s) exceeded {_LONG_QUERY} characters.",
                target=f"anomaly:long_query:{ip}",
                recommendation="Enforce request-size limits; inspect for buffer/DoS abuse.",
                evidence={"source_ip": ip, "count": count},
            )
        )
    for ip, count in sorted(errors_by_ip.items()):
        if count >= _SCANNER_4XX_THRESHOLD:
            findings.append(
                Finding(
                    finding_type=FindingType.request_anomaly,
                    severity=Severity.medium,
                    title=f"Probable scanning from {ip}",
                    description=f"{count} client-error (4xx) responses from one source.",
                    target=f"anomaly:scanner:{ip}",
                    recommendation="Rate-limit or block the source; review for enumeration.",
                    evidence={"source_ip": ip, "error_4xx": count},
                )
            )
    return findings
