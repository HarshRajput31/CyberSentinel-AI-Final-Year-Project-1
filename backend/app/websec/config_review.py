"""Static configuration review: security headers, TLS, session cookies, authz.

All checks run against the declared `AppProfile` (and, for headers, the response
headers actually observed in transactions). They never touch a live system.
"""

from __future__ import annotations

from app.websec.schema import AppProfile, Finding, FindingType, HttpTransaction, Severity

# Required response security headers and the severity of their absence.
REQUIRED_HEADERS: dict[str, Severity] = {
    "content-security-policy": Severity.high,
    "strict-transport-security": Severity.high,
    "x-content-type-options": Severity.medium,
    "x-frame-options": Severity.medium,
    "referrer-policy": Severity.low,
    "permissions-policy": Severity.low,
}

_HEADER_FIX = {
    "content-security-policy": "Set a restrictive Content-Security-Policy (avoid 'unsafe-inline').",
    "strict-transport-security": "Send Strict-Transport-Security with a long max-age and includeSubDomains.",
    "x-content-type-options": "Send 'X-Content-Type-Options: nosniff'.",
    "x-frame-options": "Send 'X-Frame-Options: DENY' (or a CSP frame-ancestors directive).",
    "referrer-policy": "Send a Referrer-Policy such as 'strict-origin-when-cross-origin'.",
    "permissions-policy": "Send a Permissions-Policy restricting unused browser features.",
}


def _observed_headers(profile: AppProfile, txns: list[HttpTransaction]) -> dict[str, str]:
    """Merge declared headers with headers observed in responses (lower-cased keys)."""
    headers = {k.lower(): v for k, v in profile.response_headers.items()}
    for t in txns:
        for k, v in t.resp_headers.items():
            headers.setdefault(k.lower(), v)
    return headers


def review_headers(profile: AppProfile, txns: list[HttpTransaction]) -> list[Finding]:
    headers = _observed_headers(profile, txns)
    findings: list[Finding] = []
    for name, severity in REQUIRED_HEADERS.items():
        if name not in headers:
            findings.append(
                Finding(
                    finding_type=FindingType.header_missing,
                    severity=severity,
                    title=f"Missing security header: {name}",
                    description=f"Responses do not send the '{name}' header.",
                    target=name,
                    recommendation=_HEADER_FIX[name],
                    evidence={"header": name},
                )
            )
    # Weak values on present headers.
    csp = headers.get("content-security-policy", "")
    if csp and "unsafe-inline" in csp.lower():
        findings.append(
            Finding(
                finding_type=FindingType.header_weak,
                severity=Severity.medium,
                title="Weak Content-Security-Policy ('unsafe-inline')",
                description="The CSP allows 'unsafe-inline', weakening XSS protection.",
                target="content-security-policy",
                recommendation="Remove 'unsafe-inline'; use nonces or hashes for inline scripts.",
                evidence={"value": csp},
            )
        )
    xcto = headers.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                finding_type=FindingType.header_weak,
                severity=Severity.low,
                title="X-Content-Type-Options not set to 'nosniff'",
                description=f"Header value is '{xcto}', expected 'nosniff'.",
                target="x-content-type-options",
                recommendation="Set 'X-Content-Type-Options: nosniff'.",
                evidence={"value": xcto},
            )
        )
    return findings


def header_grade(profile: AppProfile, txns: list[HttpTransaction]) -> tuple[int, str]:
    """Score headers 0-100 and map to a letter grade."""
    headers = _observed_headers(profile, txns)
    weights = {Severity.high: 30, Severity.medium: 15, Severity.low: 10}
    total = sum(weights[s] for s in REQUIRED_HEADERS.values())
    lost = sum(weights[s] for h, s in REQUIRED_HEADERS.items() if h not in headers)
    score = round(100 * (total - lost) / total) if total else 100
    return score, _letter(score)


def review_tls(profile: AppProfile) -> list[Finding]:
    tls = profile.tls
    findings: list[Finding] = []
    order = ["SSL3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
    deprecated = {"SSL3", "TLS1.0", "TLS1.1"}
    offered_deprecated = sorted(set(tls.protocols) & deprecated, key=order.index)
    if offered_deprecated:
        findings.append(
            Finding(
                finding_type=FindingType.tls_weak,
                severity=Severity.high,
                title="Deprecated TLS protocol(s) offered",
                description=f"Target offers deprecated protocol(s): {', '.join(offered_deprecated)}.",
                target="tls.protocols",
                recommendation="Disable TLS 1.1 and below; require TLS 1.2+.",
                evidence={"protocols": tls.protocols},
            )
        )
    if tls.min_protocol in deprecated:
        findings.append(
            Finding(
                finding_type=FindingType.tls_weak,
                severity=Severity.medium,
                title=f"Minimum TLS protocol too low ({tls.min_protocol})",
                description="The minimum negotiated protocol is below TLS 1.2.",
                target="tls.min_protocol",
                recommendation="Set the minimum protocol to TLS 1.2.",
                evidence={"min_protocol": tls.min_protocol},
            )
        )
    if tls.weak_ciphers:
        findings.append(
            Finding(
                finding_type=FindingType.tls_weak,
                severity=Severity.medium,
                title="Weak cipher suite(s) enabled",
                description=f"Weak ciphers offered: {', '.join(tls.weak_ciphers)}.",
                target="tls.ciphers",
                recommendation="Remove RC4/3DES/NULL/EXPORT ciphers; prefer AEAD suites.",
                evidence={"weak_ciphers": tls.weak_ciphers},
            )
        )
    if not tls.hsts:
        findings.append(
            Finding(
                finding_type=FindingType.tls_weak,
                severity=Severity.low,
                title="HSTS not enabled",
                description="HTTP Strict Transport Security is not advertised.",
                target="tls.hsts",
                recommendation="Enable HSTS to force HTTPS for returning clients.",
                evidence={},
            )
        )
    return findings


def tls_grade(profile: AppProfile) -> tuple[int, str]:
    score = 100
    tls = profile.tls
    if set(tls.protocols) & {"TLS1.0", "TLS1.1"}:
        score -= 30
    if "SSL3" in tls.protocols:
        score -= 40
    if tls.weak_ciphers:
        score -= 15
    if not tls.hsts:
        score -= 10
    score = max(0, score)
    return score, _letter(score)


def review_session(profile: AppProfile) -> list[Finding]:
    findings: list[Finding] = []
    for cookie in profile.cookies:
        if not cookie.http_only:
            findings.append(
                Finding(
                    finding_type=FindingType.session_insecure,
                    severity=Severity.high,
                    title=f"Session cookie '{cookie.name}' missing HttpOnly",
                    description="The session cookie is readable by JavaScript (XSS theft risk).",
                    target=f"cookie:{cookie.name}:httponly",
                    recommendation="Set the HttpOnly flag on session cookies.",
                    evidence={"cookie": cookie.name},
                )
            )
        if not cookie.secure:
            findings.append(
                Finding(
                    finding_type=FindingType.session_insecure,
                    severity=Severity.high,
                    title=f"Session cookie '{cookie.name}' missing Secure",
                    description="The session cookie may be sent over plaintext HTTP.",
                    target=f"cookie:{cookie.name}:secure",
                    recommendation="Set the Secure flag so cookies are HTTPS-only.",
                    evidence={"cookie": cookie.name},
                )
            )
        if cookie.same_site.lower() in ("", "none"):
            findings.append(
                Finding(
                    finding_type=FindingType.session_insecure,
                    severity=Severity.medium,
                    title=f"Session cookie '{cookie.name}' weak SameSite",
                    description=f"SameSite is '{cookie.same_site or 'unset'}' (CSRF exposure).",
                    target=f"cookie:{cookie.name}:samesite",
                    recommendation="Set SameSite=Lax or Strict on session cookies.",
                    evidence={"cookie": cookie.name, "same_site": cookie.same_site},
                )
            )
    return findings


def review_authz(profile: AppProfile, txns: list[HttpTransaction]) -> list[Finding]:
    """Flag sensitive endpoints reachable without authentication."""
    findings: list[Finding] = []
    for ep in profile.endpoints:
        if ep.sensitive and not ep.auth_required:
            findings.append(
                Finding(
                    finding_type=FindingType.authz_gap,
                    severity=Severity.critical,
                    title=f"Sensitive endpoint without auth: {ep.method} {ep.path}",
                    description="A sensitive endpoint is declared as not requiring authentication.",
                    target=f"{ep.method} {ep.path}",
                    url=ep.path,
                    recommendation="Require authentication and authorization on sensitive endpoints.",
                    evidence={"method": ep.method, "path": ep.path},
                )
            )
    # Observed: a sensitive endpoint answered 2xx with no Authorization/Cookie header.
    sensitive_paths = {ep.path for ep in profile.endpoints if ep.sensitive}
    reported: set[str] = {f.target for f in findings}
    for t in txns:
        tmpl = t.endpoint_template()
        if tmpl in sensitive_paths and 200 <= t.status < 300:
            has_auth = any(h.lower() in ("authorization", "cookie") for h in t.req_headers)
            key = f"{t.method} {tmpl}"
            if not has_auth and key not in reported:
                reported.add(key)
                findings.append(
                    Finding(
                        finding_type=FindingType.authz_gap,
                        severity=Severity.high,
                        title=f"Unauthenticated access observed: {t.method} {tmpl}",
                        description="A sensitive endpoint returned a success response with no auth credentials.",
                        target=key,
                        url=t.path,
                        recommendation="Enforce authentication server-side before returning sensitive data.",
                        evidence={"status": t.status},
                    )
                )
    return findings


def _letter(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"
