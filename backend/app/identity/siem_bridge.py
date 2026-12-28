"""Forward identity (Windows/Sysmon) events into the central SIEM (SVC-SIEM).

Each scan converts its synthetic identity events into the SIEM's existing Windows
(structured) and Sysmon (structured) source formats and runs the normal ingest →
detect → correlate pipeline, using shared asset identifiers (host / user) so identity
activity correlates with the rest of the platform. One event store (ADR-0018 pattern).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.identity.schema import IdentityEvent
from app.siem.pipeline import process_bundle
from app.siem.schema import SourceType


def _windows_raw(e: IdentityEvent) -> dict[str, Any]:
    msg = e.action
    if e.target_group:
        msg = f"{e.action}: member added to {e.target_group}"
    return {
        "EventID": e.event_id,
        "TimeCreated": e.event_time.isoformat(),
        "Computer": e.host,
        "TargetUserName": e.user,
        "IpAddress": e.src_ip or "-",
        "Channel": "Security",
        "Message": msg,
        "LogonType": e.logon_type,
        "AuthenticationPackageName": e.auth_package,
        "TicketEncryptionType": e.ticket_encryption,
        "TargetGroup": e.target_group,
    }


def _sysmon_raw(e: IdentityEvent) -> dict[str, Any]:
    return {
        "EventID": e.event_id,
        "UtcTime": e.event_time.isoformat(),
        "Computer": e.host,
        "User": e.user,
        "Image": e.process,
        "CommandLine": e.command_line,
        "ParentImage": r"C:\Windows\explorer.exe",
    }


def forward_to_siem(db: Session, events: list[IdentityEvent]) -> dict[str, Any]:
    win = [_windows_raw(e) for e in events if e.source == "windows"]
    sysmon = [_sysmon_raw(e) for e in events if e.source == "sysmon"]
    bundle: dict[SourceType, list[Any]] = {SourceType.windows: win, SourceType.sysmon: sysmon}
    return process_bundle(db, bundle)
