"""Forward web-lab transactions into the central SIEM (SVC-SIEM).

Each scan converts its synthetic HTTP transactions into the SIEM's existing nginx
(text) and WAF (structured) source formats and runs the normal ingest → detect →
correlate pipeline. Web traffic then appears in the Event Explorer and triggers the
existing nginx_* / waf_* detection rules — the lab integrates with the SIEM rather
than maintaining a parallel event store.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.siem.pipeline import process_bundle
from app.siem.schema import SourceType
from app.websec.schema import HttpTransaction

_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _nginx_line(t: HttpTransaction) -> str:
    ts = t.event_time
    stamp = f"{ts.day:02d}/{_MONTHS[ts.month - 1]}/{ts.year}:{ts.hour:02d}:{ts.minute:02d}:{ts.second:02d} +0000"
    ua = t.req_headers.get("User-Agent", "-")
    ref = t.req_headers.get("Referer", "-")
    ip = t.src_ip or "0.0.0.0"
    return f'{ip} - - [{stamp}] "{t.method} {t.path} HTTP/1.1" {t.status} {t.resp_bytes} "{ref}" "{ua}"'


def _waf_raw(t: HttpTransaction) -> dict[str, Any]:
    action = "block" if t.waf_decision in ("block", "deny") else "allow"
    return {
        "timestamp": t.event_time.isoformat(),
        "action": action,
        "host": "shop.local.test",
        "src_ip": t.src_ip,
        "uri": t.path,
        "attack_type": t.attack_type or ("scan" if action == "block" else "request"),
        "rule_id": t.waf_rule,
        "method": t.method,
    }


def forward_to_siem(db: Session, txns: list[HttpTransaction]) -> dict[str, Any]:
    """Build nginx + WAF source bundles and run the SIEM pipeline."""
    nginx_lines = [_nginx_line(t) for t in txns]
    waf_raws = [_waf_raw(t) for t in txns if t.waf_decision]
    bundle: dict[SourceType, list[Any]] = {SourceType.nginx: nginx_lines, SourceType.waf: waf_raws}
    return process_bundle(db, bundle)
