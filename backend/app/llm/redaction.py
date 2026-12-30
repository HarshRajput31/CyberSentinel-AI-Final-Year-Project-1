"""Redaction for anything sent to SVC-LLM (FR-029: no secrets/PII in prompts).

Best-effort masking of email local-parts, secret-like tokens, long digit runs and
bearer/API keys before a prompt leaves the gateway. Host names, IPs (synthetic,
RFC-5737) and ATT&CK/rule metadata are preserved because they are the analytic context
and are not personal data in this synthetic platform.
"""

from __future__ import annotations

import re
from collections.abc import Callable

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
# API-key / token-like: long opaque strings, bearer tokens, sk-/key= patterns
_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,}|[A-Za-z0-9_-]{32,})\b")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|pw|secret|api[_-]?key|token|authorization)\b\s*[:=]\s*\S+"
)
# long digit runs (e.g. card/account/phone-like) — 7+ digits
_DIGITS_RE = re.compile(r"\b\d{7,}\b")


def redact(text: str) -> tuple[str, int]:
    """Return (redacted_text, redaction_count). Order matters: secrets → tokens → emails → digits."""
    count = 0

    def _sub(pattern: re.Pattern[str], repl: str | Callable[[re.Match[str]], str], s: str) -> str:
        nonlocal count
        s2, n = pattern.subn(repl, s)
        count += n
        return s2

    out = text
    out = _sub(_SECRET_KV_RE, r"\1: [REDACTED]", out)
    out = _sub(_TOKEN_RE, "[REDACTED_TOKEN]", out)
    # keep the domain for context, mask the local part
    out = _sub(_EMAIL_RE, lambda m: f"[user]@{m.group(2)}", out)
    out = _sub(_DIGITS_RE, "[REDACTED_NUM]", out)
    return out, count
