"""Domain models for the Enterprise Digital Twin (SVC-TWIN, Phase 08).

A fully *synthetic*, fictional organisation — **CyberSentinel Enterprise** — on the
reserved domain ``cybersentinel.test`` with RFC-5737 documentation IP ranges. Nothing
here is real: no real person, company, host, credential or address is described. Every
generated event is tagged ``synthetic: true``.

The twin is the platform's **canonical cast**: consistent identifiers for employees,
assets, identities, labs and timestamps, shared across all five laboratories so that
telemetry correlates into coherent incidents.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, computed_field

DOMAIN = "cybersentinel.test"          # RFC 6761 reserved TLD — never resolves
NETBIOS = "CYBERSENTINEL"
MAIL_HOST = "MAIL01"
# Internal segments are 10.10.<dept_index>.0/24; attacker/external uses RFC-5737 ranges.
INTERNAL_PREFIX = "10.10"
ATTACKER_IP = "203.0.113.66"           # RFC-5737 TEST-NET-3 (documentation only)


class Department(str, enum.Enum):
    executive = "Executive"
    finance = "Finance"
    hr = "Human Resources"
    engineering = "Engineering"
    sales = "Sales"
    it_security = "IT & Security"
    operations = "Operations"
    legal = "Legal"


class AssetType(str, enum.Enum):
    workstation = "workstation"
    server = "server"
    web_app = "web_app"
    cloud_resource = "cloud_resource"
    email_infra = "email_infra"


class AssetClass(str, enum.Enum):
    """Business-critical asset classification."""

    crown_jewel = "crown_jewel"
    high = "high"
    medium = "medium"
    low = "low"

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2, "crown_jewel": 3}[self.value]


class Employee(BaseModel):
    emp_id: str                         # CSE-EMP-0001
    first_name: str
    last_name: str
    username: str                       # first.last (sAMAccountName)
    department: Department
    title: str
    workstation: str = ""               # host name (WS-0001)
    manager_id: str | None = None
    is_privileged: bool = False

    @computed_field  # type: ignore[prop-decorator]
    @property
    def upn(self) -> str:
        return f"{self.username}@{DOMAIN}"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def email(self) -> str:
        return f"{self.first_name.lower()}.{self.last_name.lower()}@{DOMAIN}"


class Asset(BaseModel):
    asset_id: str                       # CSE-AST-0001
    name: str                           # WS-0001 / SRV-01 / hr.cybersentinel.test
    asset_type: AssetType
    classification: AssetClass
    segment: str = ""                   # network segment / VPC
    ip: str | None = None
    os_or_service: str = ""
    owner_emp_id: str | None = None
    description: str = ""


class AdminAccount(BaseModel):
    sam: str                            # da_admin, svc_sql, ...
    scope: str                          # domain_admin | service | helpdesk | backup
    owner_emp_id: str | None = None
    description: str = ""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def upn(self) -> str:
        return f"{self.sam}@{DOMAIN}"


class SecurityPolicy(BaseModel):
    policy_id: str                      # CSE-POL-01
    name: str
    category: str                       # access | data | email | logging | ...
    statement: str


class ScenarioEvent(BaseModel):
    """One prerecorded, normalized-source event in a scenario, with an ordering offset."""

    step: int
    source_type: str                    # SIEM SourceType value (email/windows/sysmon/...)
    offset_seconds: int = 0             # relative to the scenario start
    raw: dict[str, Any] = Field(default_factory=dict)
    note: str = ""


class Scenario(BaseModel):
    scenario_id: str                    # CSE-SCN-01
    name: str
    description: str
    attack_techniques: list[str] = Field(default_factory=list)
    entities: dict[str, Any] = Field(default_factory=dict)   # emp/asset/ip refs
    events: list[ScenarioEvent] = Field(default_factory=list)
    lab_scans: list[str] = Field(default_factory=list)       # labs to run in mode=full


class Enterprise(BaseModel):
    name: str = "CyberSentinel Enterprise"
    domain: str = DOMAIN
    synthetic: bool = True
    generated_at: datetime | None = None
    departments: list[str] = Field(default_factory=list)
    employees: list[Employee] = Field(default_factory=list)
    assets: list[Asset] = Field(default_factory=list)
    admins: list[AdminAccount] = Field(default_factory=list)
    policies: list[SecurityPolicy] = Field(default_factory=list)

    def by_emp(self, emp_id: str) -> Employee | None:
        return next((e for e in self.employees if e.emp_id == emp_id), None)

    def by_username(self, username: str) -> Employee | None:
        return next((e for e in self.employees if e.username == username), None)


class Cast(BaseModel):
    """A minimal shared-cast view the five labs can consume (twin-aware generators).

    Lets a lab's synthetic generator bind its telemetry to canonical twin identities
    instead of its own ad-hoc defaults, so events correlate across labs.
    """

    domain: str = DOMAIN
    netbios: str = NETBIOS
    usernames: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    servers: list[str] = Field(default_factory=list)
    internal_ips: list[str] = Field(default_factory=list)
    web_hosts: list[str] = Field(default_factory=list)
