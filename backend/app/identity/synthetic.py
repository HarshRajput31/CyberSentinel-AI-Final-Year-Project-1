"""Deterministic synthetic data generator for the Active Directory security lab.

Produces two variants of a synthetic domain (``CORP.LOCAL``) and matching event sets:

* ``baseline``  — a deliberately weak directory (privileged sprawl, stale/dormant
  admins, risky service accounts, weak password policy + GPO) with prerecorded
  attack-indicator events (brute force → lockout, off-hours & workstation admin
  logons, a user added to Domain Admins, audit-log clearing, encoded PowerShell on a DC).
* ``hardened`` — the same directory after defensive fixes, with a clean event set.

Everything is synthetic: the ``CORP.LOCAL`` test domain, internal RFC1918 and
documentation-range IPs, and fictional account names.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from app.identity.schema import (
    AdGroup,
    AdUser,
    Domain,
    GpoProfile,
    IdentityEvent,
    PasswordPolicy,
)

Variant = str  # "baseline" | "hardened"

AS_OF = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)
_BIZ_DAY = datetime(2026, 12, 15, tzinfo=UTC)  # a Tuesday
_DC = ["DC01", "DC02"]
_WS = ["WS01", "WS02", "WS03"]
_SRV = ["SRV01", "WEB01"]
_NORMAL = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]


def _days_ago(n: int) -> datetime:
    return AS_OF - timedelta(days=n)


def build_domain(variant: Variant = "baseline") -> Domain:
    hardened = variant == "hardened"
    users: list[AdUser] = []

    # Normal users (same in both variants).
    for i, name in enumerate(_NORMAL):
        users.append(
            AdUser(
                sam=name,
                display_name=name.title(),
                enabled=True,
                groups=["Domain Users"],
                pwd_last_set=_days_ago(30 + i),
                last_logon=_days_ago(i % 5),
            )
        )

    if hardened:
        admins = ["admin1", "admin2", "admin3"]  # minimal Domain Admins
        for a in admins:
            users.append(AdUser(sam=a, display_name=a, groups=["Domain Admins"],
                                pwd_last_set=_days_ago(45), last_logon=_days_ago(1)))
        # Service account via gMSA-style hygiene (not risky).
        users.append(AdUser(sam="svc_sql", is_service_account=True, spn="MSSQLSvc/sql01.corp.local",
                            groups=["Domain Users"], pwd_last_set=_days_ago(20), pwd_never_expires=False,
                            last_logon=_days_ago(1)))
        # Former dormant account now disabled.
        users.append(AdUser(sam="olduser", enabled=False, groups=["Domain Users"],
                            pwd_last_set=_days_ago(400), last_logon=_days_ago(300)))
        groups = [
            AdGroup(name="Domain Admins", members=admins),
            AdGroup(name="Administrators", members=admins),
            AdGroup(name="Backup Operators", members=[]),
            AdGroup(name="Domain Users", members=[u.sam for u in users]),
        ]
        policy = PasswordPolicy(min_length=14, complexity=True, max_age_days=180, history=24,
                                lockout_threshold=5, reversible_encryption=False)
        gpo = GpoProfile(store_lm_hash=False, ntlmv1_allowed=False, smb_signing_required=True,
                         restrict_anonymous=True, audit_logon=True, unconstrained_delegation=[])
    else:
        # Privileged sprawl: 12 Domain Admins.
        admins = [f"admin{i}" for i in range(1, 13)]
        for i, a in enumerate(admins):
            users.append(AdUser(sam=a, display_name=a, groups=["Domain Admins"],
                                pwd_last_set=_days_ago(40 + i), last_logon=_days_ago(i % 7)))
        # A stale privileged admin (very old password).
        users.append(AdUser(sam="admin_legacy", groups=["Domain Admins"],
                            pwd_last_set=_days_ago(600), last_logon=_days_ago(10)))
        # A dormant but still-enabled privileged account.
        users.append(AdUser(sam="admin_dormant", groups=["Domain Admins"],
                            pwd_last_set=_days_ago(300), last_logon=_days_ago(220)))
        # Risky service account: SPN + password never expires + old password.
        users.append(AdUser(sam="svc_sql", is_service_account=True, spn="MSSQLSvc/sql01.corp.local",
                            groups=["Domain Admins"], pwd_never_expires=True, pwd_last_set=_days_ago(900),
                            last_logon=_days_ago(2)))
        users.append(AdUser(sam="svc_backup", is_service_account=True, groups=["Backup Operators"],
                            pwd_never_expires=True, pwd_last_set=_days_ago(500), last_logon=_days_ago(3)))
        # A dormant normal account still enabled.
        users.append(AdUser(sam="contractor1", enabled=True, groups=["Domain Users"],
                            pwd_last_set=_days_ago(400), last_logon=_days_ago(250)))
        da_members = admins + ["admin_legacy", "admin_dormant", "svc_sql"]
        groups = [
            AdGroup(name="Domain Admins", members=da_members, member_groups=["Helpdesk"]),  # nested group
            AdGroup(name="Administrators", members=admins),
            AdGroup(name="Backup Operators", members=["svc_backup"]),
            AdGroup(name="Helpdesk", members=["carol", "dave"]),
            AdGroup(name="Domain Users", members=[u.sam for u in users]),
        ]
        policy = PasswordPolicy(min_length=7, complexity=False, max_age_days=0, history=0,
                                lockout_threshold=0, reversible_encryption=True)
        gpo = GpoProfile(store_lm_hash=True, ntlmv1_allowed=True, smb_signing_required=False,
                         restrict_anonymous=False, audit_logon=False, unconstrained_delegation=["WEB01"])

    return Domain(name="CORP.LOCAL", as_of=AS_OF, users=users, groups=groups,
                  password_policy=policy, gpo=gpo)


def _biz_time(rng: random.Random) -> datetime:
    day = _BIZ_DAY + timedelta(days=rng.randint(0, 4))  # Tue–Sat window (weekdays only below)
    while day.weekday() >= 5:
        day += timedelta(days=1)
    return day.replace(hour=rng.randint(8, 16), minute=rng.randint(0, 59), second=rng.randint(0, 59))


def generate_events(variant: Variant, *, scale: float = 1.0, seed: int = 1337) -> list[IdentityEvent]:
    rng = random.Random(seed)
    hardened = variant == "hardened"
    events: list[IdentityEvent] = []

    # Benign business-hours logons (both variants).
    n_benign = max(1, int(200 * scale))
    for _ in range(n_benign):
        user = rng.choice(_NORMAL)
        events.append(IdentityEvent(
            event_time=_biz_time(rng), source="windows", event_id="4624", action="logon",
            outcome="success", host=rng.choice(_WS), user=user, logon_type=2,
            auth_package="Kerberos", ticket_encryption="AES256", src_ip=f"10.0.0.{rng.randint(20, 60)}",
        ))
    # Benign admin logons to DCs (business hours, Kerberos).
    for _ in range(max(1, int(20 * scale))):
        events.append(IdentityEvent(
            event_time=_biz_time(rng), source="windows", event_id="4624", action="logon",
            outcome="success", host=rng.choice(_DC), user=rng.choice(["admin1", "admin2", "admin3"]),
            logon_type=3, auth_package="Kerberos", ticket_encryption="AES256", src_ip="10.0.0.10",
        ))

    if hardened:
        events.sort(key=lambda e: e.event_time)
        return events

    # --- baseline attack-indicator events (prerecorded, labelled) ---
    off = _BIZ_DAY.replace(hour=2, minute=15)

    # Brute force on 'bob' from external IP -> lockout.
    for i in range(12):
        events.append(IdentityEvent(
            event_time=off + timedelta(minutes=i), source="windows", event_id="4625", action="logon_failed",
            outcome="failure", host="DC01", user="bob", logon_type=3, auth_package="NTLM",
            src_ip="203.0.113.50", is_attack=True, attack_label="brute_force",
        ))
    events.append(IdentityEvent(
        event_time=off + timedelta(minutes=13), source="windows", event_id="4740",
        action="account_locked_out", outcome="failure", host="DC01", user="bob",
        is_attack=True, attack_label="brute_force",
    ))
    # Off-hours + workstation interactive admin logon.
    events.append(IdentityEvent(
        event_time=off.replace(hour=3), source="windows", event_id="4624", action="logon", outcome="success",
        host="WS01", user="admin1", logon_type=2, auth_package="NTLM", src_ip="10.0.0.33",
        is_attack=True, attack_label="unusual_login",
    ))
    # Privileged logon from external address.
    events.append(IdentityEvent(
        event_time=off.replace(hour=4), source="windows", event_id="4624", action="logon", outcome="success",
        host="DC01", user="admin2", logon_type=10, auth_package="NTLM", src_ip="198.51.100.20",
        is_attack=True, attack_label="unusual_login",
    ))
    # NTLM + RC4 usage by a privileged service account.
    for _ in range(max(1, int(25 * scale))):
        events.append(IdentityEvent(
            event_time=_biz_time(rng), source="windows", event_id="4624", action="logon", outcome="success",
            host=rng.choice(_SRV), user="svc_sql", logon_type=3, auth_package="NTLM", ticket_encryption="RC4",
            src_ip="10.0.0.40",
        ))
    # Privilege changes: create a user, add to Domain Admins.
    events.append(IdentityEvent(
        event_time=off.replace(hour=5), source="windows", event_id="4720", action="user_account_created",
        outcome="success", host="DC01", user="eviluser", is_attack=True, attack_label="persistence",
    ))
    events.append(IdentityEvent(
        event_time=off.replace(hour=5, minute=2), source="windows", event_id="4728",
        action="member_added_to_group", outcome="success", host="DC01", user="eviluser",
        target_group="Domain Admins", is_attack=True, attack_label="persistence",
    ))
    # Audit log cleared.
    events.append(IdentityEvent(
        event_time=off.replace(hour=5, minute=10), source="windows", event_id="1102",
        action="audit_log_cleared", outcome="success", host="DC01", user="eviluser",
        is_attack=True, attack_label="defense_evasion",
    ))
    # Encoded PowerShell on a DC (Sysmon).
    events.append(IdentityEvent(
        event_time=off.replace(hour=5, minute=12), source="sysmon", event_id="1", action="process_create",
        outcome="success", host="DC01", user="eviluser",
        process=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -enc aQBlAHgA", is_attack=True, attack_label="execution",
    ))

    events.sort(key=lambda e: e.event_time)
    return events


def generate_scan_data(
    variant: Variant = "baseline", *, scale: float = 1.0, seed: int = 1337
) -> tuple[Domain, list[IdentityEvent]]:
    return build_domain(variant), generate_events(variant, scale=scale, seed=seed)
