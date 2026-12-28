"""Regex detectors for PII and sensitive-data exposure in synthetic response bodies.

These are deliberately conservative, defensive detectors used to *verify* that a
synthetic application masks sensitive values and does not leak secrets or internals.
They run only over synthetic fixtures.
"""

from __future__ import annotations

import re

# --- PII patterns ---------------------------------------------------------------
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# Credit-card-like 16-digit groups (synthetic test numbers only).
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,16}\b")

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": EMAIL_RE,
    "phone": PHONE_RE,
    "ssn": SSN_RE,
    "card": CARD_RE,
}

# A value is considered masked if what remains shows masking characters.
_MASK_CHARS = re.compile(r"[*x•]", re.IGNORECASE)


def looks_masked(value: str) -> bool:
    """True if the string appears to be a masked token (e.g. ``***-**-1234``)."""
    return bool(_MASK_CHARS.search(value))


def value_leaks(body: str, raw_value: str) -> bool:
    """True if the exact sensitive value appears unmasked in the body."""
    return raw_value in body


# --- secret / internal-leak patterns --------------------------------------------
# Signatures for things a response should never contain. All synthetic.
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "bearer_token": re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._-]{20,}\b"),
    "generic_api_key": re.compile(r"\b(?:api[_-]?key|secret)\b\s*[=:]\s*['\"]?[A-Za-z0-9]{16,}", re.IGNORECASE),
}

# Internal detail / verbose-error leakage.
INTERNAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "stack_trace": re.compile(r"Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)"),
    "sql_error": re.compile(r"SQLSTATE|SQL syntax.*MySQL|psql:|ORA-\d{5}|PG::\w+Error"),
    "internal_path": re.compile(r"(?:/var/www/|/home/\w+/|C:\\\\inetpub\\\\|/usr/local/app/)"),
}


def scan_secrets(body: str) -> list[str]:
    """Return the names of any secret signatures present in the body."""
    return [name for name, rx in SECRET_PATTERNS.items() if rx.search(body)]


def scan_internal_leaks(body: str) -> list[str]:
    """Return the names of any internal/verbose-error signatures present."""
    return [name for name, rx in INTERNAL_PATTERNS.items() if rx.search(body)]


def scan_unmasked_pii(body: str) -> dict[str, int]:
    """Count unmasked PII occurrences by type in a response body."""
    out: dict[str, int] = {}
    for field, rx in PII_PATTERNS.items():
        hits = [m for m in rx.findall(body) if not looks_masked(m if isinstance(m, str) else "")]
        if hits:
            out[field] = len(hits)
    return out
