"""Identity incident timelines: per-entity ordered view of events and findings."""

from __future__ import annotations

from typing import Any

from app.identity.schema import Finding, IdentityEvent


def _entity_in_finding(finding: Finding, entity: str) -> bool:
    # targets shaped like "user:<sam>:..." or "host:<host>:..."
    parts = finding.target.split(":")
    return len(parts) >= 2 and parts[1] == entity


def timeline_for(events: list[IdentityEvent], findings: list[Finding], entity: str) -> list[dict[str, Any]]:
    """Build a chronological timeline for one entity (user sAMAccountName or host)."""
    items: list[dict[str, Any]] = []
    for e in events:
        if e.user == entity or e.host == entity:
            items.append({
                "kind": "event",
                "time": e.event_time.isoformat(),
                "source": e.source,
                "event_id": e.event_id,
                "action": e.action,
                "outcome": e.outcome,
                "host": e.host,
                "user": e.user,
                "detail": e.command_line or e.target_group or "",
            })
    for f in findings:
        if _entity_in_finding(f, entity):
            items.append({
                "kind": "finding",
                "time": None,
                "finding_type": f.finding_type.value,
                "severity": f.severity.value,
                "title": f.title,
                "attack_technique": f.attack_technique,
            })
    # Events have timestamps; findings (no time) sort to the end.
    items.sort(key=lambda i: (i["time"] is None, i["time"] or ""))
    return items


def entities_with_activity(events: list[IdentityEvent], findings: list[Finding]) -> list[str]:
    """Entities (users/hosts) that appear in findings — the ones worth a timeline."""
    out: set[str] = set()
    for f in findings:
        parts = f.target.split(":")
        if len(parts) >= 2 and parts[0] in ("user", "host"):
            out.add(parts[1])
    return sorted(out)
