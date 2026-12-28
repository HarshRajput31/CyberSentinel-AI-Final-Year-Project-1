"""HTTP request/response analysis: API inventory and error-rate monitoring."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.websec.schema import AppProfile, HttpTransaction


def build_inventory(profile: AppProfile, txns: list[HttpTransaction]) -> list[dict[str, Any]]:
    """Derive an API endpoint inventory from observed traffic + the declared profile."""
    declared = {(e.method.upper(), e.path): e for e in profile.endpoints}
    agg: dict[tuple[str, str], dict[str, Any]] = {}

    for t in txns:
        key = (t.method.upper(), t.endpoint_template())
        row = agg.setdefault(
            key,
            {
                "method": key[0],
                "path": key[1],
                "hits": 0,
                "error_count": 0,
                "statuses": defaultdict(int),
                "first_seen": t.event_time,
                "last_seen": t.event_time,
                "auth_required": False,
                "sensitive": False,
            },
        )
        row["hits"] += 1
        row["statuses"][str(t.status)] += 1
        if t.status >= 400:
            row["error_count"] += 1
        row["first_seen"] = min(row["first_seen"], t.event_time)
        row["last_seen"] = max(row["last_seen"], t.event_time)
        ep = declared.get(key)
        if ep:
            row["auth_required"] = ep.auth_required
            row["sensitive"] = ep.sensitive

    # Include declared endpoints that were never exercised (observed=False).
    for (method, path), ep in declared.items():
        if (method, path) not in agg:
            agg[(method, path)] = {
                "method": method,
                "path": path,
                "hits": 0,
                "error_count": 0,
                "statuses": defaultdict(int),
                "first_seen": None,
                "last_seen": None,
                "auth_required": ep.auth_required,
                "sensitive": ep.sensitive,
            }

    out: list[dict[str, Any]] = []
    for row in agg.values():
        row["statuses"] = dict(row["statuses"])
        out.append(row)
    out.sort(key=lambda r: (-r["hits"], r["path"]))
    return out


def error_monitoring(txns: list[HttpTransaction]) -> dict[str, Any]:
    """Compute overall and per-endpoint HTTP error rates."""
    total = len(txns)
    c4 = sum(1 for t in txns if 400 <= t.status < 500)
    c5 = sum(1 for t in txns if t.status >= 500)
    per_ep: dict[str, dict[str, int]] = defaultdict(lambda: {"hits": 0, "e4xx": 0, "e5xx": 0})
    for t in txns:
        ep = per_ep[t.endpoint_template()]
        ep["hits"] += 1
        if 400 <= t.status < 500:
            ep["e4xx"] += 1
        elif t.status >= 500:
            ep["e5xx"] += 1
    rows: list[dict[str, Any]] = []
    for k, v in per_ep.items():
        errs = v["e4xx"] + v["e5xx"]
        rows.append(
            {
                "endpoint": k,
                "hits": v["hits"],
                "e4xx": v["e4xx"],
                "e5xx": v["e5xx"],
                "errors": errs,
                "error_rate_pct": round(100 * errs / v["hits"], 2) if v["hits"] else 0.0,
            }
        )
    top = sorted(rows, key=lambda r: (-int(r["errors"]), str(r["endpoint"])))[:10]
    return {
        "total_requests": total,
        "count_4xx": c4,
        "count_5xx": c5,
        "error_rate_pct": round(100 * (c4 + c5) / total, 2) if total else 0.0,
        "server_error_rate_pct": round(100 * c5 / total, 2) if total else 0.0,
        "top_error_endpoints": top,
    }
