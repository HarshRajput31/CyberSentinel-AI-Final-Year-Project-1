"""Domain models for the web-security lab.

An `AppProfile` is a declared description of a synthetic target application
(endpoints, the response headers it emits, its TLS and cookie configuration and its
PII-masking policy). `HttpTransaction` records one synthetic request/response.
`Finding` is the unit of defensive output produced by the analyzers.

Everything here is synthetic. Nothing describes or targets a real system.
"""

from __future__ import annotations

import enum
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class FindingType(str, enum.Enum):
    header_missing = "header_missing"
    header_weak = "header_weak"
    tls_weak = "tls_weak"
    session_insecure = "session_insecure"
    authz_gap = "authz_gap"
    request_anomaly = "request_anomaly"
    waf_false_positive = "waf_false_positive"
    masking_failure = "masking_failure"
    sensitive_exposure = "sensitive_exposure"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


# Minimal, defensive OWASP Top-10 (2021) mapping for reporting context only.
OWASP = {
    FindingType.header_missing: "A05:2021 Security Misconfiguration",
    FindingType.header_weak: "A05:2021 Security Misconfiguration",
    FindingType.tls_weak: "A02:2021 Cryptographic Failures",
    FindingType.session_insecure: "A07:2021 Identification & Authentication Failures",
    FindingType.authz_gap: "A01:2021 Broken Access Control",
    FindingType.request_anomaly: "A03:2021 Injection",
    FindingType.waf_false_positive: "A05:2021 Security Misconfiguration",
    FindingType.masking_failure: "A02:2021 Cryptographic Failures",
    FindingType.sensitive_exposure: "A04:2021 Insecure Design",
}


class Endpoint(BaseModel):
    method: str = "GET"
    path: str = "/"
    auth_required: bool = False
    sensitive: bool = False  # exposes PII / privileged data


class TlsProfile(BaseModel):
    min_protocol: str = "TLS1.2"
    protocols: list[str] = Field(default_factory=lambda: ["TLS1.2", "TLS1.3"])
    weak_ciphers: list[str] = Field(default_factory=list)
    hsts: bool = True


class CookieProfile(BaseModel):
    name: str = "session"
    http_only: bool = True
    secure: bool = True
    same_site: str = "Lax"  # Strict | Lax | None


class MaskingPolicy(BaseModel):
    enabled: bool = True
    fields: list[str] = Field(default_factory=lambda: ["email", "phone", "ssn", "card"])


class AppProfile(BaseModel):
    """Declared configuration of a synthetic target application."""

    name: str = "synthetic-app"
    base_url: str = "https://app.local.test"  # synthetic, non-routable test host
    endpoints: list[Endpoint] = Field(default_factory=list)
    response_headers: dict[str, str] = Field(default_factory=dict)
    tls: TlsProfile = Field(default_factory=TlsProfile)
    cookies: list[CookieProfile] = Field(default_factory=list)
    masking: MaskingPolicy = Field(default_factory=MaskingPolicy)


class HttpTransaction(BaseModel):
    """One synthetic HTTP request/response pair."""

    event_time: datetime
    method: str = "GET"
    path: str = "/"
    status: int = 200
    src_ip: str | None = None
    user: str | None = None
    req_bytes: int = 0
    resp_bytes: int = 0
    duration_ms: int = 0
    req_headers: dict[str, str] = Field(default_factory=dict)
    resp_headers: dict[str, str] = Field(default_factory=dict)
    resp_body: str = ""              # synthetic body sample (may contain seeded PII)
    waf_decision: str | None = None  # allow | block | log
    waf_rule: str | None = None      # CRS-style rule id, synthetic
    attack_type: str | None = None   # label for the *generated* traffic
    is_attack: bool = False          # ground-truth label (synthetic only)

    def endpoint_template(self) -> str:
        """Normalize a path into an endpoint template (numeric / uuid ids -> :id)."""
        return normalize_path(self.path)


class MaskingCase(BaseModel):
    """A predefined defensive masking test case (synthetic identities only)."""

    case_id: str
    field: str                 # email | phone | ssn | card
    raw_value: str             # synthetic sensitive value that must NOT leak
    response_body: str         # what the app returned for this case
    should_mask: bool = True


class Finding(BaseModel):
    """A single defensive finding produced by an analyzer."""

    finding_type: FindingType
    severity: Severity
    title: str
    description: str = ""
    target: str = ""  # endpoint / header name / cookie name — the thing to fix
    url: str | None = None
    recommendation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    def key(self) -> str:
        """Stable identity for de-duplication and cross-scan remediation tracking."""
        return f"{self.finding_type.value}:{self.target}"


_ID_SEG = re.compile(r"^(\d+|[0-9a-fA-F-]{8,})$")


def normalize_path(path: str) -> str:
    """Collapse the query string and id-like segments so endpoints group cleanly."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path:
        return "/"
    segs = [(":id" if _ID_SEG.match(s) else s) for s in path.split("/")]
    norm = "/".join(segs)
    return norm or "/"
