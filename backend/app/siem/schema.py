"""Normalized event schema (ECS-inspired) produced by all parsers.

Every source parser maps its raw record to a NormalizedEvent so the rest of the SIEM
(storage, search, detection, correlation) is source-agnostic.
"""

from __future__ import annotations

import enum
import hashlib
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class SourceType(str, enum.Enum):
    windows = "windows"           # Windows Security/System event logs
    sysmon = "sysmon"             # Sysmon operational logs
    linux_auth = "linux_auth"     # /var/log/auth.log
    nginx = "nginx"               # nginx access logs
    waf = "waf"                   # WAF verdict events
    dns = "dns"                   # DNS query logs
    firewall = "firewall"         # firewall accept/deny logs
    cloud = "cloud"               # synthetic cloud audit (CloudTrail-like)
    email = "email"               # synthetic email gateway events
    appsec = "appsec"             # application security events
    file = "file"                 # static file-analysis verdicts (L5 malware lab)
    host_metrics = "host_metrics"  # LIVE host CPU/mem/disk telemetry (collector)
    host_process = "host_process"  # LIVE running-process snapshots (collector)
    host_net = "host_net"          # LIVE listening ports / connections (collector)


class DataClassification(str, enum.Enum):
    """Provenance: is this record genuine live telemetry or synthetic/demo data?"""

    live = "live"
    synthetic = "synthetic"


class EventCategory(str, enum.Enum):
    authentication = "authentication"
    process = "process"
    network = "network"
    web = "web"
    dns = "dns"
    file = "file"
    email = "email"
    cloud = "cloud"
    firewall = "firewall"
    iam = "iam"
    system = "system"             # host resource / process / service telemetry


class Outcome(str, enum.Enum):
    success = "success"
    failure = "failure"
    unknown = "unknown"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class NormalizedEvent(BaseModel):
    """Canonical event. `raw` preserves the original record."""

    event_time: datetime
    source_type: SourceType
    category: EventCategory
    action: str = "unknown"
    outcome: Outcome = Outcome.unknown
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    url: str | None = None
    domain: str | None = None
    process: str | None = None
    message: str = ""
    labels: dict[str, Any] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)
    # Provenance (Phase live-data): synthetic by default; the live-ingest path stamps LIVE.
    data_classification: DataClassification = DataClassification.synthetic
    collector: str = ""

    def normalized_time(self) -> datetime:
        """Return event_time as timezone-aware UTC (naive assumed UTC)."""
        dt = self.event_time
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)

    def dedup_hash(self) -> str:
        """Stable hash of identity fields for deduplication.

        Two records with the same time, source, action and principal fields are treated
        as the same event (idempotent ingestion).
        """
        parts = [
            self.normalized_time().isoformat(),
            self.source_type.value,
            self.category.value,
            self.action,
            self.outcome.value,
            self.host or "",
            self.user or "",
            self.source_ip or "",
            self.dest_ip or "",
            self.url or "",
            self.process or "",
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
