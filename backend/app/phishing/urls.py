"""URL feature extraction and suspicious-domain indicators.

Pure string analysis of the synthetic URLs attached to a message — no network
request is ever made (no resolution, no fetching).
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlsplit

from app.phishing.schema import KNOWN_BRANDS, SUSPICIOUS_TLDS, URL_SHORTENERS, EmailMessage

_IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PUNYCODE = "xn--"


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _levenshtein_le1(a: str, b: str) -> bool:
    """True if `a` is within edit distance 1 of `b` (cheap typo-squat check)."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    # try to find a single-edit alignment
    i = j = edits = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if la == lb:
            i += 1
            j += 1
        elif la > lb:
            i += 1
        else:
            j += 1
    edits += (la - i) + (lb - j)
    return edits <= 1


def analyze_url(url: str) -> dict[str, bool | float]:
    parts = urlsplit(url if "://" in url else f"http://{url}")
    host = (parts.hostname or "").lower()
    labels = host.split(".") if host else []
    reg = ".".join(labels[-2:]) if len(labels) >= 2 else host
    tld = labels[-1] if labels else ""
    sld = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")

    lookalike = any(
        sld and sld != brand and _levenshtein_le1(sld, brand) for brand in KNOWN_BRANDS
    )
    return {
        "is_ip": bool(_IP_HOST.match(host)),
        "is_punycode": _PUNYCODE in host,
        "has_at": "@" in url,
        "is_shortener": reg in URL_SHORTENERS,
        "suspicious_tld": tld in SUSPICIOUS_TLDS,
        "is_https": parts.scheme == "https",
        "lookalike_brand": lookalike,
        "subdomain_depth": float(max(0, len(labels) - 2)),
        "host_entropy": _entropy(host),
        "length": float(len(url)),
    }


def url_features(msg: EmailMessage) -> dict[str, float]:
    """Aggregate URL features across all URLs in a message."""
    analyses = [analyze_url(u) for u in msg.urls]
    n = len(analyses)
    feats: dict[str, float] = {"url_count": float(n)}
    if n == 0:
        for k in (
            "url_has_ip", "url_has_punycode", "url_has_at", "url_has_shortener",
            "url_has_suspicious_tld", "url_lookalike_brand", "url_any_http",
            "url_max_subdomain_depth", "url_max_entropy", "url_max_length",
        ):
            feats[k] = 0.0
        return feats
    feats["url_has_ip"] = 1.0 if any(a["is_ip"] for a in analyses) else 0.0
    feats["url_has_punycode"] = 1.0 if any(a["is_punycode"] for a in analyses) else 0.0
    feats["url_has_at"] = 1.0 if any(a["has_at"] for a in analyses) else 0.0
    feats["url_has_shortener"] = 1.0 if any(a["is_shortener"] for a in analyses) else 0.0
    feats["url_has_suspicious_tld"] = 1.0 if any(a["suspicious_tld"] for a in analyses) else 0.0
    feats["url_lookalike_brand"] = 1.0 if any(a["lookalike_brand"] for a in analyses) else 0.0
    feats["url_any_http"] = 1.0 if any(not a["is_https"] for a in analyses) else 0.0
    feats["url_max_subdomain_depth"] = max(float(a["subdomain_depth"]) for a in analyses)
    feats["url_max_entropy"] = max(float(a["host_entropy"]) for a in analyses)
    feats["url_max_length"] = max(float(a["length"]) for a in analyses)
    return feats
