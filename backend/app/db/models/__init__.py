"""ORM models. Import all here so Alembic autogenerate sees them."""

from app.db.models.agent import AgentFindingRow, AgentRun
from app.db.models.alert import Alert, FalsePositiveRule
from app.db.models.audit import AuditLog
from app.db.models.detection import DetectionRule
from app.db.models.event import Event
from app.db.models.identity import (
    AdGroupRow,
    AdUserRow,
    IdentityFinding,
    IdentityRemediationItem,
    IdentityScanRun,
)
from app.db.models.incident import CaseNote, Incident
from app.db.models.malware import (
    MalArtifact,
    MalBehaviorEvent,
    MalFinding,
    MalRemediationItem,
    MalScanRun,
)
from app.db.models.phishing import (
    PhishFinding,
    PhishMessageRow,
    PhishModelVersion,
    PhishRemediationItem,
    PhishScanRun,
)
from app.db.models.platform import PlatformConfig
from app.db.models.report import ReportRun
from app.db.models.twin import (
    TwinAdminAccount,
    TwinAsset,
    TwinEmployee,
    TwinPolicy,
    TwinScenarioRun,
)
from app.db.models.user import Permission, Role, User, UserPermission
from app.db.models.websec import (
    HttpTransactionRow,
    WebApiEndpoint,
    WebFinding,
    WebMaskingResult,
    WebRemediationItem,
    WebScanRun,
)

__all__ = [
    "User",
    "Role",
    "Permission",
    "UserPermission",
    "AuditLog",
    "Event",
    "DetectionRule",
    "Alert",
    "FalsePositiveRule",
    "Incident",
    "CaseNote",
    "WebScanRun",
    "HttpTransactionRow",
    "WebApiEndpoint",
    "WebFinding",
    "WebMaskingResult",
    "WebRemediationItem",
    "IdentityScanRun",
    "AdUserRow",
    "AdGroupRow",
    "IdentityFinding",
    "IdentityRemediationItem",
    "PhishScanRun",
    "PhishMessageRow",
    "PhishModelVersion",
    "PhishFinding",
    "PhishRemediationItem",
    "MalScanRun",
    "MalArtifact",
    "MalBehaviorEvent",
    "MalFinding",
    "MalRemediationItem",
    "TwinEmployee",
    "TwinAsset",
    "TwinAdminAccount",
    "TwinPolicy",
    "TwinScenarioRun",
    "AgentFindingRow",
    "AgentRun",
    "ReportRun",
    "PlatformConfig",
]
