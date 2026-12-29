"""Deterministic generator for the CyberSentinel Enterprise digital twin.

Builds a reproducible, fully synthetic organisation: 100 employees across eight
departments, a workstation per employee, business servers, fictional admin accounts,
synthetic web apps, a local email-infrastructure representation, synthetic cloud
resources, business-critical asset classifications and security policies.

Deterministic for a given seed, so datasets are reproducible (ADR-0030).
"""

from __future__ import annotations

import random
from datetime import UTC, datetime

from app.twin.schema import (
    DOMAIN,
    INTERNAL_PREFIX,
    AdminAccount,
    Asset,
    AssetClass,
    AssetType,
    Cast,
    Department,
    Employee,
    Enterprise,
    SecurityPolicy,
)

AS_OF = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)
EMPLOYEE_COUNT = 100

_FIRST = [
    "dana", "evan", "maria", "liam", "noah", "olivia", "ava", "ethan", "sophia", "mason",
    "isabella", "logan", "mia", "lucas", "amelia", "jackson", "harper", "aiden", "ella", "james",
    "grace", "henry", "chloe", "leo", "zoe", "owen", "nora", "eli", "lily", "max",
    "ruby", "sam", "iris", "theo", "june", "cole", "faye", "nina", "omar", "priya",
]
_LAST = [
    "lee", "kim", "patel", "nguyen", "garcia", "okoro", "singh", "rossi", "haddad", "novak",
    "tan", "mwangi", "ivanov", "silva", "costa", "khan", "weber", "dubois", "larsen", "flores",
    "abe", "ferrari", "yusuf", "park", "reyes", "moreau", "schmidt", "walsh", "banerjee", "fischer",
]

# department -> (titles, segment index, headcount weight)
_DEPTS: list[tuple[Department, list[str], int]] = [
    (Department.executive, ["CEO", "CFO", "CISO", "COO"], 10),
    (Department.finance, ["Accountant", "Financial Analyst", "AP Clerk", "Controller"], 11),
    (Department.hr, ["HR Specialist", "Recruiter", "HR Manager"], 12),
    (Department.engineering, ["Software Engineer", "SRE", "QA Engineer", "Eng Manager"], 13),
    (Department.sales, ["Account Executive", "SDR", "Sales Manager"], 14),
    (Department.it_security, ["SOC Analyst", "Sysadmin", "Security Engineer", "Help Desk"], 15),
    (Department.operations, ["Operations Analyst", "Facilities", "Ops Manager"], 16),
    (Department.legal, ["Counsel", "Paralegal", "Compliance Officer"], 17),
]


def _segment(dept_index: int) -> str:
    return f"{INTERNAL_PREFIX}.{dept_index}.0/24"


def _ip(dept_index: int, host_index: int) -> str:
    return f"{INTERNAL_PREFIX}.{dept_index}.{host_index}"


def build_enterprise(*, seed: int = 20261220, employee_count: int = EMPLOYEE_COUNT) -> Enterprise:
    rng = random.Random(seed)

    # distribute employees across departments by weight
    weights = [w for _, _, w in _DEPTS]
    total_w = sum(weights)
    counts = [max(1, round(employee_count * w / total_w)) for w in weights]
    # fix rounding drift to hit exactly employee_count
    while sum(counts) < employee_count:
        counts[counts.index(min(counts))] += 1
    while sum(counts) > employee_count:
        counts[counts.index(max(counts))] -= 1

    employees: list[Employee] = []
    assets: list[Asset] = []
    used_usernames: set[str] = set()
    emp_n = 0
    ws_n = 0

    for dept_index, ((dept, titles, _weight), headcount) in enumerate(zip(_DEPTS, counts, strict=True), start=1):
        managers: list[str] = []
        for _ in range(headcount):
            emp_n += 1
            first = rng.choice(_FIRST)
            last = rng.choice(_LAST)
            username = f"{first}.{last}"
            suffix = 1
            base_username = username
            while username in used_usernames:
                suffix += 1
                username = f"{base_username}{suffix}"
            used_usernames.add(username)
            emp_id = f"CSE-EMP-{emp_n:04d}"
            title = rng.choice(titles)
            is_priv = dept == Department.it_security and title in ("Sysadmin", "Security Engineer")
            ws_n += 1
            host = f"WS-{ws_n:04d}"
            emp = Employee(
                emp_id=emp_id, first_name=first, last_name=last, username=username,
                department=dept, title=title, workstation=host, is_privileged=is_priv,
                manager_id=(rng.choice(managers) if managers else None),
            )
            if "Manager" in title or title in ("CEO", "CFO", "CISO", "COO"):
                managers.append(emp_id)
            employees.append(emp)
            cls = AssetClass.high if is_priv else AssetClass.medium
            assets.append(Asset(
                asset_id=f"CSE-AST-W{ws_n:04d}", name=host, asset_type=AssetType.workstation,
                classification=cls, segment=_segment(dept_index), ip=_ip(dept_index, 100 + (ws_n % 150)),
                os_or_service="Windows 11", owner_emp_id=emp_id,
                description=f"Workstation for {emp.upn}",
            ))

    assets.extend(_servers())
    assets.extend(_web_apps())
    assets.extend(_cloud_resources())
    assets.extend(_email_infra())

    return Enterprise(
        name="CyberSentinel Enterprise", domain=DOMAIN, synthetic=True, generated_at=AS_OF,
        departments=[d.value for d, _, _ in _DEPTS],
        employees=employees, assets=assets, admins=_admins(), policies=_policies(),
    )


def _servers() -> list[Asset]:
    seg = f"{INTERNAL_PREFIX}.250.0/24"
    rows = [
        ("SRV-01", "DC01", AssetClass.crown_jewel, "Active Directory Domain Controller", "10.10.250.10"),
        ("SRV-02", "SQL01", AssetClass.crown_jewel, "Finance SQL Server", "10.10.250.11"),
        ("SRV-03", "FILE01", AssetClass.high, "File server (shares)", "10.10.250.12"),
        ("SRV-04", "MAIL01", AssetClass.high, "Email gateway (local)", "10.10.250.13"),
        ("SRV-05", "WEB01", AssetClass.high, "Internet-facing web host", "10.10.250.14"),
        ("SRV-06", "WEB02", AssetClass.medium, "Internal web host", "10.10.250.15"),
        ("SRV-07", "BACKUP01", AssetClass.high, "Backup server", "10.10.250.16"),
        ("SRV-08", "VPN01", AssetClass.high, "Remote-access VPN", "10.10.250.17"),
        ("SRV-09", "DNS01", AssetClass.medium, "Internal DNS", "10.10.250.18"),
        ("SRV-10", "APP01", AssetClass.medium, "Internal app server", "10.10.250.19"),
        ("SRV-11", "LOG01", AssetClass.high, "SIEM / log store", "10.10.250.20"),
        ("SRV-12", "JUMP01", AssetClass.high, "Admin jump host", "10.10.250.21"),
    ]
    return [
        Asset(asset_id=f"CSE-AST-S{i:02d}", name=name, asset_type=AssetType.server,
              classification=cls, segment=seg, ip=ip, os_or_service=desc, description=desc)
        for i, (sid, name, cls, desc, ip) in enumerate(rows, start=1)
    ]


def _web_apps() -> list[Asset]:
    rows = [
        ("intranet", AssetClass.medium, "Employee intranet portal"),
        ("hr", AssetClass.high, "HR self-service (PII)"),
        ("store", AssetClass.high, "Customer storefront"),
        ("api", AssetClass.high, "Partner API gateway"),
    ]
    return [
        Asset(asset_id=f"CSE-AST-APP{i:02d}", name=f"{sub}.{DOMAIN}", asset_type=AssetType.web_app,
              classification=cls, segment="dmz", os_or_service="HTTPS", description=desc)
        for i, (sub, cls, desc) in enumerate(rows, start=1)
    ]


def _cloud_resources() -> list[Asset]:
    rows = [
        ("cse-prod-backups", AssetClass.crown_jewel, "Object storage bucket (backups)"),
        ("cse-finance-reports", AssetClass.crown_jewel, "Object storage bucket (finance)"),
        ("cse-web-assets", AssetClass.medium, "Object storage bucket (public assets)"),
        ("role/CseAdmin", AssetClass.crown_jewel, "Cloud admin IAM role"),
        ("vm/cse-build-01", AssetClass.medium, "CI build VM instance"),
    ]
    return [
        Asset(asset_id=f"CSE-AST-CLD{i:02d}", name=name, asset_type=AssetType.cloud_resource,
              classification=cls, segment="cloud", os_or_service="synthetic-cloud", description=desc)
        for i, (name, cls, desc) in enumerate(rows, start=1)
    ]


def _email_infra() -> list[Asset]:
    return [Asset(
        asset_id="CSE-AST-MAIL", name=f"mail.{DOMAIN}", asset_type=AssetType.email_infra,
        classification=AssetClass.high, segment="dmz", os_or_service="SMTP/IMAP (local)",
        description=f"Local email infrastructure for {DOMAIN} (SPF/DKIM/DMARC enforced). No external delivery.",
    )]


def _admins() -> list[AdminAccount]:
    return [
        AdminAccount(sam="da_admin", scope="domain_admin", description="Domain administrator (break-glass)"),
        AdminAccount(sam="svc_sql", scope="service", description="SQL service account (SPN on SQL01)"),
        AdminAccount(sam="svc_backup", scope="service", description="Backup service account"),
        AdminAccount(sam="helpdesk", scope="helpdesk", description="Delegated help-desk account"),
    ]


def _policies() -> list[SecurityPolicy]:
    rows = [
        ("CSE-POL-01", "Password & MFA", "access", "MFA required for all remote and privileged access; 14+ char passwords."),
        ("CSE-POL-02", "Least privilege", "access", "Admin rights granted just-in-time; no standing domain admin on workstations."),
        ("CSE-POL-03", "Data classification", "data", "Crown-jewel data (finance, backups, AD) encrypted and access-logged."),
        ("CSE-POL-04", "Email & anti-phishing", "email", "DMARC enforced; external mail banners; report-phish workflow."),
        ("CSE-POL-05", "Acceptable use", "access", "Corporate assets for business use; no unauthorised software."),
        ("CSE-POL-06", "Logging & retention", "logging", "All security events forwarded to SIEM; 90-day hot retention."),
        ("CSE-POL-07", "Incident response", "ir", "Confirmed incidents triaged within 30 minutes; IR runbooks maintained."),
        ("CSE-POL-08", "Remote access", "access", "VPN with MFA; device posture checks before access to crown-jewel systems."),
    ]
    return [SecurityPolicy(policy_id=p, name=n, category=c, statement=s) for p, n, c, s in rows]


def cast_from(enterprise: Enterprise, *, limit: int = 40) -> Cast:
    """Build a shared Cast the five labs can consume to bind telemetry to twin identities."""
    emps = enterprise.employees[:limit]
    servers = [a.name for a in enterprise.assets if a.asset_type == AssetType.server]
    web = [a.name for a in enterprise.assets if a.asset_type == AssetType.web_app]
    ws = [e.workstation for e in emps]
    int_ips = [a.ip for a in enterprise.assets
               if a.asset_type == AssetType.workstation and a.ip][:limit]
    return Cast(
        usernames=[e.username for e in emps],
        emails=[e.email for e in emps],
        hosts=ws,
        servers=servers,
        internal_ips=int_ips,
        web_hosts=web,
    )
