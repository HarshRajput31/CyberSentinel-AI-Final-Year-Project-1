"""Domain models for the Active Directory security lab.

A `Domain` is a declared synthetic AD inventory (users, groups, password policy, GPO).
`IdentityEvent` is one synthetic/prerecorded Windows or Sysmon security event.
`Finding` is the defensive output unit produced by the analyzers.

Everything here is synthetic. Nothing describes or targets a real directory.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

# Built-in / well-known privileged groups (defensive reference list).
PRIVILEGED_GROUPS = {
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "Group Policy Creator Owners",
}


class FindingType(str, enum.Enum):
    privileged_sprawl = "privileged_sprawl"
    stale_privileged_account = "stale_privileged_account"
    dormant_account = "dormant_account"
    nested_privileged_group = "nested_privileged_group"
    service_account_risk = "service_account_risk"
    weak_password_policy = "weak_password_policy"
    reversible_encryption = "reversible_encryption"
    gpo_insecure = "gpo_insecure"
    ntlm_usage = "ntlm_usage"
    weak_kerberos_encryption = "weak_kerberos_encryption"
    account_lockout = "account_lockout"
    unusual_login = "unusual_login"
    privilege_change = "privilege_change"
    audit_log_cleared = "audit_log_cleared"
    suspicious_process = "suspicious_process"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


# MITRE ATT&CK mapping (tactic, technique) for reporting context.
ATTACK: dict[FindingType, tuple[str, str]] = {
    FindingType.privileged_sprawl: ("privilege_escalation", "T1078"),
    FindingType.stale_privileged_account: ("persistence", "T1078"),
    FindingType.dormant_account: ("persistence", "T1078"),
    FindingType.nested_privileged_group: ("privilege_escalation", "T1098"),
    FindingType.service_account_risk: ("credential_access", "T1558.003"),
    FindingType.weak_password_policy: ("credential_access", "T1110"),
    FindingType.reversible_encryption: ("credential_access", "T1555"),
    FindingType.gpo_insecure: ("defense_evasion", "T1484"),
    FindingType.ntlm_usage: ("credential_access", "T1557.001"),
    FindingType.weak_kerberos_encryption: ("credential_access", "T1558"),
    FindingType.account_lockout: ("credential_access", "T1110"),
    FindingType.unusual_login: ("initial_access", "T1078"),
    FindingType.privilege_change: ("persistence", "T1098"),
    FindingType.audit_log_cleared: ("defense_evasion", "T1070.001"),
    FindingType.suspicious_process: ("execution", "T1059.001"),
}


class AdUser(BaseModel):
    sam: str                              # sAMAccountName
    display_name: str = ""
    enabled: bool = True
    groups: list[str] = Field(default_factory=list)
    admin_count: bool = False             # AD adminCount=1 (protected / was privileged)
    pwd_last_set: datetime | None = None
    pwd_never_expires: bool = False
    last_logon: datetime | None = None
    is_service_account: bool = False
    spn: str | None = None                # service principal name (service accounts)
    description: str = ""

    def is_privileged(self) -> bool:
        return bool(set(self.groups) & PRIVILEGED_GROUPS)


class AdGroup(BaseModel):
    name: str
    members: list[str] = Field(default_factory=list)   # sAMAccountNames
    member_groups: list[str] = Field(default_factory=list)  # nested groups
    description: str = ""

    def is_privileged(self) -> bool:
        return self.name in PRIVILEGED_GROUPS


class PasswordPolicy(BaseModel):
    min_length: int = 7
    complexity: bool = False
    max_age_days: int = 0                 # 0 = never expires
    history: int = 0
    lockout_threshold: int = 0            # 0 = no lockout
    reversible_encryption: bool = False


class GpoProfile(BaseModel):
    store_lm_hash: bool = True            # NoLMHash disabled => LM hashes stored (bad)
    ntlmv1_allowed: bool = True
    smb_signing_required: bool = False
    restrict_anonymous: bool = False
    audit_logon: bool = False
    unconstrained_delegation: list[str] = Field(default_factory=list)  # hosts/accounts


class Domain(BaseModel):
    name: str = "CORP.LOCAL"
    as_of: datetime                       # reference time for staleness calculations
    users: list[AdUser] = Field(default_factory=list)
    groups: list[AdGroup] = Field(default_factory=list)
    password_policy: PasswordPolicy = Field(default_factory=PasswordPolicy)
    gpo: GpoProfile = Field(default_factory=GpoProfile)


class IdentityEvent(BaseModel):
    """One synthetic Windows (Security) or Sysmon event."""

    event_time: datetime
    source: str = "windows"               # windows | sysmon
    event_id: str = "4624"
    host: str = "DC01"
    user: str | None = None
    action: str = "logon"
    outcome: str = "success"              # success | failure
    logon_type: int | None = None         # 2 interactive, 3 network, 10 remote-interactive
    auth_package: str | None = None       # NTLM | Kerberos
    ticket_encryption: str | None = None  # RC4 | AES256
    src_ip: str | None = None
    process: str | None = None
    command_line: str | None = None
    target_group: str | None = None       # for privilege-change events
    is_attack: bool = False               # ground-truth label (synthetic only)
    attack_label: str | None = None


class Finding(BaseModel):
    finding_type: FindingType
    severity: Severity
    title: str
    description: str = ""
    target: str = ""                      # account / group / policy / gpo setting / host
    recommendation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    @property
    def attack_tactic(self) -> str:
        return ATTACK.get(self.finding_type, ("", ""))[0]

    @property
    def attack_technique(self) -> str:
        return ATTACK.get(self.finding_type, ("", ""))[1]

    def key(self) -> str:
        return f"{self.finding_type.value}:{self.target}"
