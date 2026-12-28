"""PII masking validation and sensitive-information exposure detection.

`validate_masking` runs predefined defensive test cases: each asserts that a
synthetic sensitive value is masked in the response. `detect_exposure` scans
synthetic response bodies for leaked secrets, verbose internal errors and unmasked
PII. All inputs are synthetic identities and fixtures.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.websec import detectors
from app.websec.schema import Finding, FindingType, HttpTransaction, MaskingCase, Severity


def validate_masking(cases: list[MaskingCase]) -> tuple[list[dict[str, Any]], list[Finding]]:
    """Run masking test cases. Returns (per-case results, failure findings)."""
    results: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for case in cases:
        leaked = detectors.value_leaks(case.response_body, case.raw_value)
        masked_present = detectors.looks_masked(case.response_body)
        if case.should_mask:
            passed = (not leaked) and masked_present
        else:
            passed = True  # masking not required for this case
        results.append(
            {
                "case_id": case.case_id,
                "field": case.field,
                "should_mask": case.should_mask,
                "leaked": leaked,
                "masked_present": masked_present,
                "passed": passed,
            }
        )
        if not passed:
            findings.append(
                Finding(
                    finding_type=FindingType.masking_failure,
                    severity=Severity.high,
                    title=f"PII masking failed for '{case.field}' ({case.case_id})",
                    description="A synthetic sensitive value was returned unmasked to the client.",
                    target=f"masking:{case.field}:{case.case_id}",
                    recommendation="Mask sensitive fields server-side before serialization; never rely on the client.",
                    evidence={"field": case.field, "case_id": case.case_id, "leaked": leaked},
                )
            )
    return results, findings


def masking_pass_rate(results: list[dict[str, Any]]) -> float:
    required = [r for r in results if r["should_mask"]]
    if not required:
        return 100.0
    passed = sum(1 for r in required if r["passed"])
    return round(100 * passed / len(required), 2)


def detect_exposure(txns: list[HttpTransaction], sensitive_paths: set[str]) -> list[Finding]:
    """Scan response bodies for secrets, internal leaks and unmasked PII."""
    # group -> sample paths
    secret_hits: dict[str, list[str]] = defaultdict(list)
    internal_hits: dict[str, list[str]] = defaultdict(list)
    pii_hits: dict[str, list[str]] = defaultdict(list)

    for t in txns:
        body = t.resp_body or ""
        if not body:
            continue
        for name in detectors.scan_secrets(body):
            secret_hits[name].append(t.endpoint_template())
        for name in detectors.scan_internal_leaks(body):
            internal_hits[name].append(t.endpoint_template())
        tmpl = t.endpoint_template()
        if tmpl in sensitive_paths:
            for field in detectors.scan_unmasked_pii(body):
                pii_hits[f"{field}:{tmpl}"].append(tmpl)

    findings: list[Finding] = []
    for name, paths in sorted(secret_hits.items()):
        findings.append(
            Finding(
                finding_type=FindingType.sensitive_exposure,
                severity=Severity.critical,
                title=f"Secret exposed in response: {name}",
                description=f"A response body contained a {name.replace('_', ' ')} signature.",
                target=f"exposure:secret:{name}",
                recommendation="Remove secrets from responses and logs; rotate any real credential immediately.",
                evidence={"signature": name, "endpoints": sorted(set(paths))[:5]},
            )
        )
    for name, paths in sorted(internal_hits.items()):
        findings.append(
            Finding(
                finding_type=FindingType.sensitive_exposure,
                severity=Severity.medium,
                title=f"Internal detail leaked in response: {name}",
                description=f"A response body contained a {name.replace('_', ' ')} signature.",
                target=f"exposure:internal:{name}",
                recommendation="Return generic errors; disable verbose stack traces/SQL errors in production.",
                evidence={"signature": name, "endpoints": sorted(set(paths))[:5]},
            )
        )
    for key, paths in sorted(pii_hits.items()):
        field, tmpl = key.split(":", 1)
        findings.append(
            Finding(
                finding_type=FindingType.sensitive_exposure,
                severity=Severity.high,
                title=f"Unmasked {field} on sensitive endpoint {tmpl}",
                description=f"Unmasked {field} value(s) returned on a sensitive endpoint.",
                target=f"exposure:pii:{field}:{tmpl}",
                url=tmpl,
                recommendation="Mask or omit PII on responses; apply least-exposure to sensitive endpoints.",
                evidence={"field": field, "endpoint": tmpl, "count": len(paths)},
            )
        )
    return findings
