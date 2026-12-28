"""Privileged-account visibility and group-membership auditing (defensive)."""

from __future__ import annotations

from app.identity.schema import PRIVILEGED_GROUPS, AdUser, Domain, Finding, FindingType, Severity

MAX_PRIVILEGED_ACCOUNTS = 10     # sprawl threshold for the whole domain
MAX_DOMAIN_ADMINS = 5            # direct Domain Admins beyond this is reviewed
STALE_PWD_DAYS = 365
DORMANT_DAYS = 90


def _age_days(domain: Domain, when) -> int | None:
    if when is None:
        return None
    return (domain.as_of - when).days


def privileged_users(domain: Domain) -> list[AdUser]:
    return [u for u in domain.users if u.is_privileged()]


def audit(domain: Domain) -> list[Finding]:
    findings: list[Finding] = []
    privileged = privileged_users(domain)

    # Privileged sprawl (domain-wide and Domain Admins specifically).
    if len(privileged) > MAX_PRIVILEGED_ACCOUNTS:
        findings.append(
            Finding(
                finding_type=FindingType.privileged_sprawl,
                severity=Severity.high,
                title=f"Excessive privileged accounts ({len(privileged)})",
                description=f"{len(privileged)} accounts hold privileged group membership "
                f"(threshold {MAX_PRIVILEGED_ACCOUNTS}).",
                target="domain:privileged_count",
                recommendation="Apply least privilege; remove standing admin rights; use tiered admin / PAW.",
                evidence={"count": len(privileged), "accounts": [u.sam for u in privileged][:20]},
            )
        )
    for group in domain.groups:
        if group.name == "Domain Admins" and len(group.members) > MAX_DOMAIN_ADMINS:
            findings.append(
                Finding(
                    finding_type=FindingType.privileged_sprawl,
                    severity=Severity.high,
                    title=f"Domain Admins has {len(group.members)} direct members",
                    description="Too many direct members in Domain Admins increases attack surface.",
                    target="group:Domain Admins",
                    recommendation="Keep Domain Admins minimal (ideally <5); delegate via role groups.",
                    evidence={"members": group.members},
                )
            )

    # Nested privileged groups.
    for group in domain.groups:
        if group.is_privileged() and group.member_groups:
            findings.append(
                Finding(
                    finding_type=FindingType.nested_privileged_group,
                    severity=Severity.medium,
                    title=f"Nested group(s) inside privileged group '{group.name}'",
                    description="Nested groups obscure who holds effective privilege.",
                    target=f"group:{group.name}:nested",
                    recommendation="Flatten nested privileged-group membership; audit effective members.",
                    evidence={"group": group.name, "nested": group.member_groups},
                )
            )

    # Per-account hygiene.
    for u in domain.users:
        priv = u.is_privileged()
        pwd_age = _age_days(domain, u.pwd_last_set)
        logon_age = _age_days(domain, u.last_logon)

        if priv and pwd_age is not None and pwd_age > STALE_PWD_DAYS:
            findings.append(
                Finding(
                    finding_type=FindingType.stale_privileged_account,
                    severity=Severity.high,
                    title=f"Privileged account '{u.sam}' password is {pwd_age} days old",
                    description="Stale credentials on a privileged account raise compromise risk.",
                    target=f"user:{u.sam}:pwd_age",
                    recommendation="Rotate the credential; enforce max password age on privileged accounts.",
                    evidence={"account": u.sam, "pwd_age_days": pwd_age,
                              "groups": sorted(set(u.groups) & PRIVILEGED_GROUPS)},
                )
            )
        if u.enabled and (logon_age is None or logon_age > DORMANT_DAYS):
            findings.append(
                Finding(
                    finding_type=FindingType.dormant_account,
                    severity=Severity.high if priv else Severity.medium,
                    title=f"Dormant {'privileged ' if priv else ''}account '{u.sam}'",
                    description="An enabled account has not logged on recently (or ever).",
                    target=f"user:{u.sam}:dormant",
                    recommendation="Disable or review dormant accounts; remove unused privileged access.",
                    evidence={"account": u.sam, "last_logon_days": logon_age, "privileged": priv},
                )
            )
        svc_pwd_risk = u.pwd_never_expires or (pwd_age is not None and pwd_age > STALE_PWD_DAYS)
        if (u.is_service_account or u.spn) and svc_pwd_risk:
            findings.append(
                Finding(
                    finding_type=FindingType.service_account_risk,
                    severity=Severity.high if u.is_privileged() else Severity.medium,
                    title=f"Risky service account '{u.sam}'",
                    description="Service account with an old/never-expiring password and an SPN is exposed to "
                    "offline credential attacks (e.g. Kerberoasting).",
                    target=f"user:{u.sam}:svc",
                    recommendation="Use a Group Managed Service Account (gMSA) or a long, rotated password; "
                    "limit SPN exposure and privilege.",
                    evidence={"account": u.sam, "spn": u.spn,
                              "pwd_never_expires": u.pwd_never_expires, "pwd_age_days": pwd_age},
                )
            )
    return findings


def inventory_summary(domain: Domain) -> dict:
    privileged = privileged_users(domain)
    return {
        "users": len(domain.users),
        "groups": len(domain.groups),
        "enabled_users": sum(1 for u in domain.users if u.enabled),
        "privileged_users": len(privileged),
        "service_accounts": sum(1 for u in domain.users if u.is_service_account or u.spn),
        "privileged_accounts": [u.sam for u in privileged],
    }
