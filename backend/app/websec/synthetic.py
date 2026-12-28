"""Deterministic synthetic data generator for the web-security lab.

Produces two variants of a synthetic target application and its traffic:

* ``baseline``   — a deliberately weak configuration (missing headers, weak TLS,
  insecure cookies, an unauthenticated sensitive endpoint, masking disabled,
  PII/secret exposure, an untuned WAF).
* ``remediated`` — the same application after defensive fixes.

Running a scan over each variant yields a reproducible before/after remediation
story. Everything is synthetic: non-routable hosts, reserved test identities
(SSNs in the 900 range, the 4111… test card, ``*.example.test`` emails).
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from app.websec.schema import (
    AppProfile,
    CookieProfile,
    Endpoint,
    HttpTransaction,
    MaskingCase,
    MaskingPolicy,
    TlsProfile,
)

Variant = str  # "baseline" | "remediated"

_BASE_TIME = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)

_ENDPOINTS = [
    Endpoint(method="GET", path="/", auth_required=False, sensitive=False),
    Endpoint(method="GET", path="/health", auth_required=False, sensitive=False),
    Endpoint(method="GET", path="/static/app.js", auth_required=False, sensitive=False),
    Endpoint(method="POST", path="/login", auth_required=False, sensitive=False),
    Endpoint(method="GET", path="/api/products", auth_required=False, sensitive=False),
    Endpoint(method="GET", path="/api/products/:id", auth_required=False, sensitive=False),
    Endpoint(method="GET", path="/api/users/:id", auth_required=True, sensitive=True),
    Endpoint(method="GET", path="/api/orders", auth_required=True, sensitive=True),
    Endpoint(method="GET", path="/admin", auth_required=True, sensitive=True),
]

_SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
}


def build_profile(variant: Variant = "baseline") -> AppProfile:
    if variant == "remediated":
        endpoints = [
            e.model_copy(update={"auth_required": True}) if e.sensitive else e
            for e in _ENDPOINTS
        ]
        return AppProfile(
            name="synthetic-shop",
            base_url="https://shop.local.test",
            endpoints=endpoints,
            response_headers=dict(_SECURE_HEADERS),
            tls=TlsProfile(min_protocol="TLS1.2", protocols=["TLS1.2", "TLS1.3"], weak_ciphers=[], hsts=True),
            cookies=[CookieProfile(name="session", http_only=True, secure=True, same_site="Strict")],
            masking=MaskingPolicy(enabled=True, fields=["email", "phone", "ssn", "card"]),
        )
    # baseline (weak): sensitive endpoints are misconfigured as unauthenticated.
    endpoints = [
        e.model_copy(update={"auth_required": False}) if e.sensitive else e.model_copy()
        for e in _ENDPOINTS
    ]
    return AppProfile(
        name="synthetic-shop",
        base_url="https://shop.local.test",
        endpoints=endpoints,
        response_headers={"X-Frame-Options": "SAMEORIGIN"},  # most headers missing
        tls=TlsProfile(
            min_protocol="TLS1.0",
            protocols=["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"],
            weak_ciphers=["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA"],
            hsts=False,
        ),
        cookies=[CookieProfile(name="session", http_only=False, secure=False, same_site="None")],
        masking=MaskingPolicy(enabled=False, fields=["email", "phone", "ssn", "card"]),
    )


def _user_record(variant: Variant, uid: int) -> str:
    if variant == "remediated":
        return (
            f'{{"id":{uid},"email":"u***@example.test",'
            f'"phone":"***-***-0142","ssn":"***-**-{uid:04d}","card":"**** **** **** 1111"}}'
        )
    return (
        f'{{"id":{uid},"email":"user{uid}@example.test",'
        f'"phone":"555-013-0142","ssn":"900-55-{uid:04d}","card":"4111 1111 1111 1111"}}'
    )


def _debug_body(variant: Variant) -> str:
    if variant == "remediated":
        return '{"error":"internal_error","request_id":"r-123"}'
    return (
        'Traceback (most recent call last):\n  File "/var/www/app/views.py", line 42\n'
        'psql: ERROR: relation "orders" does not exist\n'
        'config: api_key="AKIAIOSFODNN7EXAMPLE"'
    )


def generate_transactions(
    variant: Variant, *, scale: float = 1.0, seed: int = 1337
) -> list[HttpTransaction]:
    rng = random.Random(seed)
    txns: list[HttpTransaction] = []
    t = _BASE_TIME
    remediated = variant == "remediated"

    def step() -> datetime:
        nonlocal t
        t = t + timedelta(seconds=rng.randint(1, 20))
        return t

    n_benign = max(1, int(600 * scale))
    benign_paths = [
        ("GET", "/", 200), ("GET", "/health", 200), ("GET", "/static/app.js", 200),
        ("GET", "/api/products", 200), ("GET", "/api/products/42", 200),
        ("POST", "/login", 200), ("GET", "/api/products/99", 404),
    ]
    client_ips = [f"10.0.0.{i}" for i in range(10, 40)]

    for _ in range(n_benign):
        method, path, status = rng.choice(benign_paths)
        txns.append(
            HttpTransaction(
                event_time=step(),
                method=method,
                path=path,
                status=status,
                src_ip=rng.choice(client_ips),
                user="shopper" if method == "POST" else None,
                req_bytes=rng.randint(100, 800),
                resp_bytes=rng.randint(200, 4000),
                duration_ms=rng.randint(3, 120),
                req_headers={"User-Agent": "Mozilla/5.0", "Cookie": "session=abc"},
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                waf_decision="allow",
                is_attack=False,
            )
        )

    # Sensitive-endpoint reads (carry PII in the body; masked only when remediated).
    for i in range(max(1, int(40 * scale))):
        uid = 100 + i
        has_auth = remediated
        txns.append(
            HttpTransaction(
                event_time=step(),
                method="GET",
                path=f"/api/users/{uid}",
                status=200,
                src_ip=rng.choice(client_ips),
                user="shopper" if has_auth else None,
                resp_bytes=rng.randint(200, 600),
                duration_ms=rng.randint(5, 60),
                req_headers=({"Authorization": "Bearer tok", "Cookie": "session=abc"} if has_auth else {}),
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                resp_body=_user_record(variant, uid),
                waf_decision="allow",
                is_attack=False,
            )
        )

    # A debug/error endpoint that leaks internals + a secret in the baseline.
    for _ in range(max(1, int(6 * scale))):
        txns.append(
            HttpTransaction(
                event_time=step(),
                method="GET",
                path="/api/debug",
                status=500 if not remediated else 404,
                src_ip=rng.choice(client_ips),
                resp_bytes=rng.randint(100, 900),
                duration_ms=rng.randint(5, 40),
                req_headers={"User-Agent": "Mozilla/5.0"},
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                resp_body=_debug_body(variant),
                waf_decision="allow",
                is_attack=False,
            )
        )

    # FP-prone benign traffic: a legitimate product search that contains 'select'.
    for _ in range(max(1, int(8 * scale))):
        txns.append(
            HttpTransaction(
                event_time=step(),
                method="GET",
                path="/api/products?q=select+a+blue+shirt",
                status=200,
                src_ip=rng.choice(client_ips),
                resp_bytes=rng.randint(200, 1200),
                duration_ms=rng.randint(5, 50),
                req_headers={"User-Agent": "Mozilla/5.0"},
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                # Untuned baseline WAF blocks this benign request (false positive).
                waf_decision="block" if not remediated else "allow",
                waf_rule="942100" if not remediated else None,
                attack_type=None,
                is_attack=False,
            )
        )

    # Labelled attack traffic from attacker IPs.
    attackers = ["203.0.113.7", "198.51.100.23"]
    attack_specs = [
        ("sqli", "/api/products?id=1'+union+select+1,2,3--", "942100"),
        ("xss", "/search?q=<script>alert(1)</script>", "941100"),
        ("traversal", "/static/../../etc/passwd", "930100"),
        ("cmd_injection", "/api/ping?host=127.0.0.1;cat+/etc/passwd", "932100"),
    ]
    n_attack = max(1, int(30 * scale))
    for i in range(n_attack):
        atype, path, rule = attack_specs[i % len(attack_specs)]
        # Remediated WAF blocks every attack; untuned baseline misses ~30%.
        blocked = remediated or (rng.random() < 0.7)
        txns.append(
            HttpTransaction(
                event_time=step(),
                method="GET",
                path=path,
                status=403 if blocked else 200,
                src_ip=attackers[i % len(attackers)],
                req_bytes=rng.randint(200, 1500),
                resp_bytes=rng.randint(0, 500),
                duration_ms=rng.randint(2, 30),
                req_headers={"User-Agent": "sqlmap/1.6"},
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                waf_decision="block" if blocked else "allow",
                waf_rule=rule if blocked else None,
                attack_type=atype,
                is_attack=True,
            )
        )

    # Scanner behaviour: one IP generating many 4xx.
    for i in range(max(1, int(25 * scale))):
        txns.append(
            HttpTransaction(
                event_time=step(),
                method="GET",
                path=f"/{rng.choice(['wp-admin', 'phpmyadmin', '.env', 'backup.zip', 'config.php'])}/{i}",
                status=404,
                src_ip="203.0.113.7",
                req_bytes=rng.randint(80, 300),
                resp_bytes=rng.randint(0, 200),
                duration_ms=rng.randint(1, 20),
                req_headers={"User-Agent": "Nmap Scripting Engine"},
                resp_headers=dict(_SECURE_HEADERS) if remediated else {"X-Frame-Options": "SAMEORIGIN"},
                waf_decision="allow",
                is_attack=False,
            )
        )

    txns.sort(key=lambda x: x.event_time)
    return txns


def build_masking_cases(variant: Variant) -> list[MaskingCase]:
    remediated = variant == "remediated"
    spec = [
        ("mask-email-01", "email", "user7@example.test", "u***@example.test"),
        ("mask-phone-01", "phone", "555-013-0199", "***-***-0199"),
        ("mask-ssn-01", "ssn", "900-55-0199", "***-**-0199"),
        ("mask-card-01", "card", "4111 1111 1111 1111", "**** **** **** 1111"),
    ]
    cases: list[MaskingCase] = []
    for case_id, field, raw, masked in spec:
        body = f'{{"{field}":"{masked if remediated else raw}"}}'
        cases.append(
            MaskingCase(case_id=case_id, field=field, raw_value=raw, response_body=body, should_mask=True)
        )
    return cases


def generate_scan_data(
    variant: Variant = "baseline", *, scale: float = 1.0, seed: int = 1337
) -> tuple[AppProfile, list[HttpTransaction], list[MaskingCase]]:
    return (
        build_profile(variant),
        generate_transactions(variant, scale=scale, seed=seed),
        build_masking_cases(variant),
    )
