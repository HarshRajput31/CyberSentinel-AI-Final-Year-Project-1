"""Authentication, Kerberos/NTLM, lockout, unusual-login and privilege-change analysis.

Operates over synthetic/prerecorded Windows + Sysmon events. These are *detections*
on recorded data — no authentication traffic is generated or replayed.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from typing import Any

from app.identity.schema import (
    PRIVILEGED_GROUPS,
    Domain,
    Finding,
    FindingType,
    IdentityEvent,
    Severity,
)

WORK_START = 7
WORK_END = 19
BRUTE_FORCE_FAILURES = 10
HIGH_NTLM_USAGE = 20


def _privileged_users(domain: Domain) -> set[str]:
    return {u.sam for u in domain.users if u.is_privileged()}


def _is_internal(ip: str | None) -> bool:
    if not ip:
        return True
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def _off_hours(ev: IdentityEvent) -> bool:
    t = ev.event_time
    return t.weekday() >= 5 or t.hour < WORK_START or t.hour >= WORK_END


def summarize(events: list[IdentityEvent]) -> dict[str, Any]:
    by_id: Counter[str] = Counter(e.event_id for e in events)
    return {
        "total_events": len(events),
        "logon_success": sum(1 for e in events if e.action == "logon" and e.outcome == "success"),
        "logon_failure": sum(1 for e in events if e.outcome == "failure" and e.event_id == "4625"),
        "ntlm": sum(1 for e in events if (e.auth_package or "").upper() == "NTLM"),
        "kerberos": sum(1 for e in events if (e.auth_package or "").upper() == "KERBEROS"),
        "rc4_tickets": sum(1 for e in events if (e.ticket_encryption or "").upper() == "RC4"),
        "lockouts": by_id.get("4740", 0),
        "by_event_id": dict(by_id),
    }


def analyze(domain: Domain, events: list[IdentityEvent]) -> list[Finding]:
    findings: list[Finding] = []
    privileged = _privileged_users(domain)

    # --- account lockouts + brute force ---
    failures: dict[str, int] = defaultdict(int)
    for e in events:
        if e.event_id == "4625" and e.user:
            failures[e.user] += 1
    for e in events:
        if e.event_id == "4740" and e.user:
            findings.append(
                Finding(
                    finding_type=FindingType.account_lockout,
                    severity=Severity.medium,
                    title=f"Account lockout: '{e.user}'",
                    description=f"Account locked out after repeated failures ({failures.get(e.user, 0)} seen).",
                    target=f"user:{e.user}:lockout",
                    recommendation="Investigate the source; confirm password spraying/brute force vs. misconfig.",
                    evidence={"account": e.user, "failures": failures.get(e.user, 0), "host": e.host},
                )
            )
    for user, count in failures.items():
        if count >= BRUTE_FORCE_FAILURES:
            findings.append(
                Finding(
                    finding_type=FindingType.account_lockout,
                    severity=Severity.high if user in privileged else Severity.medium,
                    title=f"Probable password attack on '{user}' ({count} failures)",
                    description="A high number of failed logons suggests brute force or password spraying.",
                    target=f"user:{user}:bruteforce",
                    recommendation="Block the source, reset if needed, verify lockout policy and MFA.",
                    evidence={"account": user, "failures": count},
                )
            )

    # --- Kerberos / NTLM ---
    ntlm = [e for e in events if (e.auth_package or "").upper() == "NTLM"]
    ntlm_priv = {e.user for e in ntlm if e.user in privileged}
    if len(ntlm) >= HIGH_NTLM_USAGE or ntlm_priv:
        findings.append(
            Finding(
                finding_type=FindingType.ntlm_usage,
                severity=Severity.medium,
                title=f"NTLM authentication in use ({len(ntlm)} events)",
                description="NTLM is weaker than Kerberos and enables relay attacks; privileged NTLM is higher risk.",
                target="domain:ntlm",
                recommendation="Reduce/eliminate NTLM; enable NTLM auditing then restrict; prefer Kerberos.",
                evidence={"ntlm_events": len(ntlm), "privileged_ntlm_accounts": sorted(x for x in ntlm_priv if x)},
            )
        )
    rc4_users = sorted({e.user for e in events if (e.ticket_encryption or "").upper() == "RC4" and e.user})
    if rc4_users:
        findings.append(
            Finding(
                finding_type=FindingType.weak_kerberos_encryption,
                severity=Severity.medium,
                title=f"Weak Kerberos encryption (RC4) for {len(rc4_users)} account(s)",
                description="RC4 Kerberos tickets are weaker than AES and aid offline cracking.",
                target="domain:kerberos_rc4",
                recommendation="Enforce AES; disable RC4 where compatible; review accounts still using RC4.",
                evidence={"accounts": rc4_users[:20]},
            )
        )

    # --- unusual logins (grouped per user+host) ---
    off_hours: dict[tuple[str, str], int] = defaultdict(int)
    priv_to_ws: set[tuple[str, str]] = set()
    external: dict[str, set[str]] = defaultdict(set)
    for e in events:
        if e.action != "logon" or e.outcome != "success" or not e.user:
            continue
        if _off_hours(e):
            off_hours[(e.user, e.host)] += 1
        if e.user in privileged and e.logon_type in (2, 10) and not _is_domain_controller(e.host):
            priv_to_ws.add((e.user, e.host))
        if not _is_internal(e.src_ip) and e.user in privileged:
            external[e.user].add(e.src_ip or "")
    for (user, host), count in sorted(off_hours.items()):
        findings.append(
            Finding(
                finding_type=FindingType.unusual_login,
                severity=Severity.medium if user in privileged else Severity.low,
                title=f"Off-hours logon: '{user}' on {host}",
                description=f"{count} successful logon(s) outside business hours.",
                target=f"user:{user}:offhours:{host}",
                recommendation="Confirm the activity is expected; alert on off-hours privileged logons.",
                evidence={"account": user, "host": host, "count": count},
            )
        )
    for user, host in sorted(priv_to_ws):
        findings.append(
            Finding(
                finding_type=FindingType.unusual_login,
                severity=Severity.high,
                title=f"Privileged interactive logon to workstation: '{user}' on {host}",
                description="A privileged account logged on interactively to a non-DC host, exposing its credentials.",
                target=f"user:{user}:privworkstation:{host}",
                recommendation="Use tiered administration / Privileged Access Workstations; "
                "avoid admin logon to workstations.",
                evidence={"account": user, "host": host},
            )
        )
    for user, ips in sorted(external.items()):
        findings.append(
            Finding(
                finding_type=FindingType.unusual_login,
                severity=Severity.high,
                title=f"Privileged logon from external address: '{user}'",
                description="A privileged account authenticated from a non-internal source address.",
                target=f"user:{user}:externalip",
                recommendation="Verify remote access path; enforce MFA and conditional access for admins.",
                evidence={"account": user, "source_ips": sorted(ips)},
            )
        )

    # --- privilege changes ---
    for e in events:
        if e.event_id == "4720":
            findings.append(
                Finding(
                    finding_type=FindingType.privilege_change,
                    severity=Severity.medium,
                    title=f"User account created: '{e.user}'",
                    description="A new account was created; verify it is authorized.",
                    target=f"user:{e.user}:created",
                    recommendation="Confirm the provisioning request; monitor new privileged accounts.",
                    evidence={"account": e.user, "host": e.host},
                )
            )
        elif e.event_id in ("4728", "4732", "4756") and (e.target_group in PRIVILEGED_GROUPS):
            findings.append(
                Finding(
                    finding_type=FindingType.privilege_change,
                    severity=Severity.high,
                    title=f"'{e.user}' added to privileged group '{e.target_group}'",
                    description="Membership change in a privileged group — a common persistence technique.",
                    target=f"user:{e.user}:added:{e.target_group}",
                    recommendation="Verify the change request; alert on privileged-group membership changes.",
                    evidence={"account": e.user, "group": e.target_group, "host": e.host},
                )
            )

    # --- audit log cleared ---
    for e in events:
        if e.event_id == "1102":
            findings.append(
                Finding(
                    finding_type=FindingType.audit_log_cleared,
                    severity=Severity.high,
                    title=f"Security audit log cleared on {e.host}",
                    description="Clearing the security log is a common anti-forensics action.",
                    target=f"host:{e.host}:log_cleared",
                    recommendation="Investigate immediately; forward logs off-host to the SIEM to resist tampering.",
                    evidence={"host": e.host, "account": e.user},
                )
            )

    # --- suspicious processes on domain controllers (Sysmon) ---
    for e in events:
        if e.source == "sysmon" and _is_domain_controller(e.host) and e.command_line:
            cl = e.command_line.lower()
            if "-enc" in cl or "encodedcommand" in cl or "certutil" in cl and "urlcache" in cl:
                findings.append(
                    Finding(
                        finding_type=FindingType.suspicious_process,
                        severity=Severity.high,
                        title=f"Suspicious process on domain controller {e.host}",
                        description="Encoded/LOLBIN command execution on a DC is high risk.",
                        target=f"host:{e.host}:proc:{(e.process or '')[:60]}",
                        recommendation="Investigate the process tree; DCs should not run ad-hoc encoded commands.",
                        evidence={"host": e.host, "process": e.process, "command": e.command_line[:200]},
                    )
                )
    return findings


def _is_domain_controller(host: str | None) -> bool:
    return host is not None and host.upper().startswith("DC")
