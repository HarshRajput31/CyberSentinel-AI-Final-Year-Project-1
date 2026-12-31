"""Source parsers: raw record -> NormalizedEvent.

Supports structured (dict/JSON) and unstructured (regex over text lines) parsing for
all Phase-03 sources. Each parser is defensive: a record it cannot parse raises
ParseError, which the ingestion layer counts and skips.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from app.siem.schema import EventCategory, NormalizedEvent, Outcome, SourceType


class ParseError(ValueError):
    """Raised when a raw record cannot be parsed into a NormalizedEvent."""


def _ts(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp (naive => UTC)."""
    if isinstance(value, datetime):
        return value
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ParseError(f"bad timestamp: {value!r}") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# --- structured (dict) parsers ---------------------------------------------------

_WIN_LOGON = {
    "4624": ("logon", Outcome.success, EventCategory.authentication),
    "4625": ("logon_failed", Outcome.failure, EventCategory.authentication),
    "4672": ("special_privileges_assigned", Outcome.success, EventCategory.authentication),
    "4720": ("user_account_created", Outcome.success, EventCategory.iam),
    "4728": ("member_added_to_group", Outcome.success, EventCategory.iam),
    "4740": ("account_locked_out", Outcome.failure, EventCategory.authentication),
    "1102": ("audit_log_cleared", Outcome.success, EventCategory.iam),
}


def parse_windows(raw: dict[str, Any]) -> NormalizedEvent:
    eid = str(raw.get("EventID", ""))
    action, outcome, category = _WIN_LOGON.get(eid, ("windows_event", Outcome.unknown, EventCategory.authentication))
    user = raw.get("TargetUserName") or raw.get("SubjectUserName")
    return NormalizedEvent(
        event_time=_ts(raw.get("TimeCreated") or raw.get("@timestamp")),
        source_type=SourceType.windows,
        category=category,
        action=action,
        outcome=outcome,
        host=raw.get("Computer"),
        user=user,
        source_ip=raw.get("IpAddress") if raw.get("IpAddress") not in ("-", "::1") else None,
        process=raw.get("ProcessName"),
        message=raw.get("Message") or f"Windows EventID {eid} for {user or 'n/a'}",
        labels={"event_id": eid, "channel": raw.get("Channel", "Security")},
        raw=raw,
    )


_SYSMON = {
    "1": ("process_create", EventCategory.process),
    "3": ("network_connect", EventCategory.network),
    "11": ("file_create", EventCategory.file),
    "22": ("dns_query", EventCategory.dns),
}


def parse_sysmon(raw: dict[str, Any]) -> NormalizedEvent:
    eid = str(raw.get("EventID", ""))
    action, category = _SYSMON.get(eid, ("sysmon_event", EventCategory.process))
    return NormalizedEvent(
        event_time=_ts(raw.get("UtcTime") or raw.get("@timestamp")),
        source_type=SourceType.sysmon,
        category=category,
        action=action,
        outcome=Outcome.success,
        host=raw.get("Computer"),
        user=raw.get("User"),
        source_ip=raw.get("SourceIp"),
        dest_ip=raw.get("DestinationIp"),
        dest_port=_int(raw.get("DestinationPort")),
        domain=raw.get("QueryName"),
        process=raw.get("Image"),
        message=raw.get("CommandLine") or f"Sysmon {action} on {raw.get('Computer', 'host')}",
        labels={"event_id": eid, "parent_image": raw.get("ParentImage")},
        raw=raw,
    )


def parse_waf(raw: dict[str, Any]) -> NormalizedEvent:
    action = raw.get("action", "allow")
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.waf,
        category=EventCategory.web,
        action=f"waf_{action}",
        outcome=Outcome.failure if action in ("block", "deny") else Outcome.success,
        host=raw.get("host"),
        source_ip=raw.get("src_ip"),
        url=raw.get("uri"),
        message=f"WAF {action}: {raw.get('attack_type', 'request')} on {raw.get('uri', '/')}",
        labels={
            "attack_type": raw.get("attack_type"),
            "waf_rule": raw.get("rule_id"),
            "http_method": raw.get("method"),
        },
        raw=raw,
    )


def parse_dns(raw: dict[str, Any]) -> NormalizedEvent:
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.dns,
        category=EventCategory.dns,
        action="dns_query",
        outcome=Outcome.success if raw.get("rcode", "NOERROR") == "NOERROR" else Outcome.failure,
        host=raw.get("host"),
        source_ip=raw.get("client_ip"),
        domain=raw.get("query"),
        message=f"DNS {raw.get('qtype', 'A')} {raw.get('query', '')} -> {raw.get('rcode', 'NOERROR')}",
        labels={"qtype": raw.get("qtype"), "answer": raw.get("answer")},
        raw=raw,
    )


def parse_firewall(raw: dict[str, Any]) -> NormalizedEvent:
    action = raw.get("action", "accept")
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.firewall,
        category=EventCategory.firewall,
        action=f"fw_{action}",
        outcome=Outcome.failure if action in ("deny", "drop") else Outcome.success,
        host=raw.get("host"),
        source_ip=raw.get("src_ip"),
        dest_ip=raw.get("dst_ip"),
        dest_port=_int(raw.get("dst_port")),
        message=(
            f"Firewall {action} {raw.get('src_ip')} -> "
            f"{raw.get('dst_ip')}:{raw.get('dst_port')}/{raw.get('proto', 'tcp')}"
        ),
        labels={"proto": raw.get("proto"), "bytes": raw.get("bytes")},
        raw=raw,
    )


def parse_cloud(raw: dict[str, Any]) -> NormalizedEvent:
    err = raw.get("errorCode")
    return NormalizedEvent(
        event_time=_ts(raw.get("eventTime")),
        source_type=SourceType.cloud,
        category=EventCategory.iam if "Iam" in str(raw.get("eventSource", "")) else EventCategory.cloud,
        action=raw.get("eventName", "CloudEvent"),
        outcome=Outcome.failure if err else Outcome.success,
        user=(raw.get("userIdentity") or {}).get("userName") or (raw.get("userIdentity") or {}).get("arn"),
        source_ip=raw.get("sourceIPAddress"),
        message=f"{raw.get('eventName')} in {raw.get('awsRegion', 'region')}" + (f" ({err})" if err else ""),
        labels={"event_source": raw.get("eventSource"), "region": raw.get("awsRegion"), "error_code": err},
        raw=raw,
    )


def parse_email(raw: dict[str, Any]) -> NormalizedEvent:
    verdict = raw.get("verdict", "clean")
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.email,
        category=EventCategory.email,
        action=f"email_{verdict}",
        outcome=Outcome.failure if verdict in ("phishing", "malware", "spam") else Outcome.success,
        user=raw.get("recipient"),
        source_ip=raw.get("src_ip"),
        url=raw.get("url"),
        domain=raw.get("sender_domain"),
        message=f"Email '{raw.get('subject', '')}' from {raw.get('sender', '')} verdict={verdict}",
        labels={"spf": raw.get("spf"), "dkim": raw.get("dkim"), "dmarc": raw.get("dmarc"), "sender": raw.get("sender")},
        raw=raw,
    )


def parse_host_metrics(raw: dict[str, Any]) -> NormalizedEvent:
    """LIVE host resource sample from the read-only collector (SourceType.host_metrics)."""
    cpu = _float(raw.get("cpu_percent"))
    mem = _float(raw.get("mem_percent"))
    disk = _float(raw.get("disk_percent"))
    high = (cpu is not None and cpu >= 90) or (mem is not None and mem >= 90) or (disk is not None and disk >= 90)
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.host_metrics,
        category=EventCategory.system,
        action="resource_high" if high else "resource_sample",
        outcome=Outcome.failure if high else Outcome.success,
        host=raw.get("host"),
        message=(
            f"CPU {cpu}% MEM {mem}% DISK {disk}% load1 {raw.get('load_1m')}"
        ),
        labels={"cpu_percent": cpu, "mem_percent": mem, "disk_percent": disk,
                "mem_used_mb": raw.get("mem_used_mb"), "load_1m": raw.get("load_1m")},
        raw=raw,
    )


def parse_host_net(raw: dict[str, Any]) -> NormalizedEvent:
    """LIVE listening-port / connection snapshot (SourceType.host_net)."""
    status = raw.get("status", "LISTEN")
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.host_net,
        category=EventCategory.network,
        action="listen" if status == "LISTEN" else "connection",
        outcome=Outcome.success,
        host=raw.get("host"),
        source_ip=raw.get("laddr"),
        dest_ip=raw.get("raddr"),
        dest_port=_int(raw.get("lport")),
        process=raw.get("process"),
        message=f"{status} {raw.get('laddr')}:{raw.get('lport')} pid={raw.get('pid')} ({raw.get('process')})",
        labels={"pid": raw.get("pid"), "status": status},
        raw=raw,
    )


def parse_host_process(raw: dict[str, Any]) -> NormalizedEvent:
    """LIVE running-process snapshot (SourceType.host_process)."""
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.host_process,
        category=EventCategory.process,
        action="process_running",
        outcome=Outcome.success,
        host=raw.get("host"),
        user=raw.get("username"),
        process=raw.get("name"),
        message=f"{raw.get('name')} pid={raw.get('pid')} cpu={raw.get('cpu_percent')}% user={raw.get('username')}",
        labels={"pid": raw.get("pid"), "cpu_percent": raw.get("cpu_percent"),
                "cmdline": str(raw.get("cmdline", ""))[:300]},
        raw=raw,
    )


def _float(v: Any) -> float | None:
    try:
        return round(float(v), 1)
    except (TypeError, ValueError):
        return None


def parse_file(raw: dict[str, Any]) -> NormalizedEvent:
    """Static file-analysis verdict from the L5 malware lab (SourceType.file)."""
    verdict = raw.get("verdict", "benign")
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.file,
        category=EventCategory.file,
        action=f"file_{verdict}",
        outcome=Outcome.failure if verdict in ("suspicious", "malicious") else Outcome.success,
        host=raw.get("host"),
        source_ip=raw.get("src_ip"),
        process=raw.get("filename"),
        message=(
            f"Static analysis of '{raw.get('filename', '')}' "
            f"({raw.get('file_type', 'unknown')}) verdict={verdict} risk={raw.get('risk_score', 0)}"
        ),
        labels={
            "verdict": verdict,
            "sha256": raw.get("sha256"),
            "file_type": raw.get("file_type"),
            "entropy": raw.get("entropy"),
            "risk_score": raw.get("risk_score"),
            "yara_rule_count": raw.get("yara_rule_count", 0),
            "yara_rules": raw.get("yara_rules", ""),
        },
        raw=raw,
    )


def parse_appsec(raw: dict[str, Any]) -> NormalizedEvent:
    return NormalizedEvent(
        event_time=_ts(raw.get("timestamp")),
        source_type=SourceType.appsec,
        category=EventCategory.web,
        action=raw.get("event_type", "app_event"),
        outcome=Outcome(raw["outcome"]) if raw.get("outcome") in ("success", "failure") else Outcome.unknown,
        host=raw.get("app"),
        user=raw.get("user"),
        source_ip=raw.get("src_ip"),
        url=raw.get("path"),
        message=raw.get("message", raw.get("event_type", "application event")),
        labels={"app": raw.get("app"), "severity": raw.get("severity")},
        raw=raw,
    )


# --- unstructured (regex over text lines) ----------------------------------------

_LINUX_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>\w+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
# Modern Ubuntu (24.04) / journald auth.log uses an ISO-8601 timestamp prefix, e.g.
# "2026-12-31T12:25:01.593768+05:30 host CRON[123]: msg". Support it alongside the classic format.
_LINUX_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+(?P<host>\S+)\s+"
    r"(?P<proc>\S+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_LINUX_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_LINUX_OK = re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_LINUX_SUDO = re.compile(r"sudo:.*?(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def parse_linux_auth(line: str, *, year: int | None = None) -> NormalizedEvent:
    line = line.strip()
    iso = _LINUX_ISO_RE.match(line)
    if iso:
        try:
            ts = datetime.fromisoformat(iso["ts"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise ParseError("bad iso timestamp") from exc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        m = iso
    else:
        m = _LINUX_RE.match(line)
        if not m:
            raise ParseError("unrecognized linux auth line")
        year = year or datetime.now(UTC).year
        hh, mm, ss = (int(x) for x in m["time"].split(":"))
        ts = datetime(year, _MONTHS.get(m["mon"], 1), int(m["day"]), hh, mm, ss, tzinfo=UTC)
    msg = m["msg"]
    action, outcome, user, ip = "auth_event", Outcome.unknown, None, None
    if (fm := _LINUX_FAIL.search(msg)):
        action, outcome, user, ip = "ssh_login_failed", Outcome.failure, fm["user"], fm["ip"]
    elif (om := _LINUX_OK.search(msg)):
        action, outcome, user, ip = "ssh_login", Outcome.success, om["user"], om["ip"]
    elif (sm := _LINUX_SUDO.search(line)):
        action, outcome, user = "sudo_command", Outcome.success, sm["user"]
    return NormalizedEvent(
        event_time=ts,
        source_type=SourceType.linux_auth,
        category=EventCategory.authentication,
        action=action,
        outcome=outcome,
        host=m["host"],
        user=user,
        source_ip=ip,
        process=m["proc"],
        message=msg,
        labels={"pid": m["pid"]},
        raw={"line": line},
    )


_NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def parse_nginx(line: str) -> NormalizedEvent:
    m = _NGINX_RE.match(line.strip())
    if not m:
        raise ParseError("unrecognized nginx line")
    ts = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    status = int(m["status"])
    return NormalizedEvent(
        event_time=ts,
        source_type=SourceType.nginx,
        category=EventCategory.web,
        action=f"http_{m['method'].lower()}",
        outcome=Outcome.failure if status >= 400 else Outcome.success,
        source_ip=m["ip"],
        url=m["path"],
        message=f'{m["method"]} {m["path"]} {status}',
        labels={"status": status, "user_agent": m["ua"], "http_method": m["method"], "referer": m["ref"]},
        raw={"line": line},
    )


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# Registry: structured parsers take a dict, text parsers take a str.
STRUCTURED: dict[SourceType, Callable[[dict[str, Any]], NormalizedEvent]] = {
    SourceType.windows: parse_windows,
    SourceType.sysmon: parse_sysmon,
    SourceType.waf: parse_waf,
    SourceType.dns: parse_dns,
    SourceType.firewall: parse_firewall,
    SourceType.cloud: parse_cloud,
    SourceType.email: parse_email,
    SourceType.appsec: parse_appsec,
    SourceType.file: parse_file,
    SourceType.host_metrics: parse_host_metrics,
    SourceType.host_net: parse_host_net,
    SourceType.host_process: parse_host_process,
}
TEXT: dict[SourceType, Callable[[str], NormalizedEvent]] = {
    SourceType.linux_auth: parse_linux_auth,
    SourceType.nginx: parse_nginx,
}


def parse_record(source_type: SourceType, raw: Any) -> NormalizedEvent:
    if source_type in TEXT:
        if not isinstance(raw, str):
            raise ParseError(f"{source_type.value} expects a text line")
        return TEXT[source_type](raw)
    if source_type in STRUCTURED:
        if not isinstance(raw, dict):
            raise ParseError(f"{source_type.value} expects a structured record")
        return STRUCTURED[source_type](raw)
    raise ParseError(f"no parser for source {source_type}")
