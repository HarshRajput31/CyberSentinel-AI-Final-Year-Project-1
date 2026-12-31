#!/usr/bin/env python3
"""CyberSentinel AI — read-only host telemetry collector.

Collects GENUINE local telemetry (authentication log lines, host resource metrics,
listening ports/connections, top processes) and pushes it to the CyberSentinel API's
live-ingest endpoint, where it is stored as data_classification='live' and run through
the normal SIEM detection/correlation pipeline.

Design principles:
  * READ-ONLY. It never modifies the host or runs privileged commands.
  * No new dependencies beyond psutil (already in the backend venv) + stdlib urllib.
  * Bounded: caps records per batch; configurable interval; --once for a single pass.
  * Authorized sources only. Runs on the host you own; authenticates as an admin user.

Run on the HOST (not inside the API container, which cannot read /var/log or host psutil):

    export CS_API=http://127.0.0.1:8001 CS_USER=admin CS_PASS='***'
    .venv/bin/python collectors/live_collector.py --once           # one pass
    .venv/bin/python collectors/live_collector.py --interval 30    # loop every 30s

Nothing here is committed with secrets; credentials come from the environment.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

API = os.environ.get("CS_API", "http://127.0.0.1:8001").rstrip("/")
USER = os.environ.get("CS_USER", "admin")
PASSWORD = os.environ.get("CS_PASS", "")
AUTH_LOG = os.environ.get("CS_AUTH_LOG", "/var/log/auth.log")
STATE = Path(os.environ.get("CS_STATE", str(Path.home() / ".cybersentinel_collector.json")))
HOST = socket.gethostname()
MAX_RECORDS = 500
_token: str | None = None


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _api(path: str, payload: dict, token: str | None = None) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(f"{API}{path}", data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - trusted localhost API
        return json.loads(resp.read().decode())


def login() -> str:
    global _token
    if _token:
        return _token
    if not PASSWORD:
        raise SystemExit("CS_PASS (admin password) is required.")
    body = _api("/api/v1/auth/login", {"username": USER, "password": PASSWORD})
    _token = body["access_token"]
    return _token


def ingest(source_type: str, records: list, collector: str) -> dict:
    if not records:
        return {"inserted": 0}
    return _api("/api/v1/live/ingest",
                {"source_type": source_type, "collector": collector, "records": records[:MAX_RECORDS]},
                token=login())


# ----------------------------- collectors (read-only) -----------------------------
def _load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def _save_state(state: dict) -> None:
    try:
        STATE.write_text(json.dumps(state))
    except OSError:
        pass


def collect_auth() -> list:
    """New lines appended to the authentication log since last run (text records)."""
    p = Path(AUTH_LOG)
    if not p.exists() or not os.access(p, os.R_OK):
        return []
    state = _load_state()
    offset = int(state.get("auth_offset", 0))
    size = p.stat().st_size
    if offset > size:  # log rotated
        offset = 0
    lines: list[str] = []
    with p.open("r", errors="ignore") as fh:
        fh.seek(offset)
        # readlines() (not line-by-line iteration) so tell() stays usable afterwards.
        raw = fh.readlines()
        state["auth_offset"] = fh.tell()
    for ln in raw:
        if ln.strip():
            lines.append(ln.rstrip("\n"))
        if len(lines) >= MAX_RECORDS:
            break
    _save_state(state)
    return lines


def collect_metrics() -> list:
    if psutil is None:
        return []
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    try:
        load1 = os.getloadavg()[0]
    except (OSError, AttributeError):
        load1 = None
    return [{
        "timestamp": _now(), "host": HOST,
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "mem_percent": vm.percent, "mem_used_mb": round(vm.used / 1048576, 1),
        "disk_percent": disk.percent, "load_1m": round(load1, 2) if load1 is not None else None,
    }]


def collect_net() -> list:
    if psutil is None:
        return []
    out = []
    for c in psutil.net_connections(kind="inet"):
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        name = ""
        if c.pid:
            try:
                name = psutil.Process(c.pid).name()
            except (psutil.Error, OSError):
                name = ""
        out.append({"timestamp": _now(), "host": HOST, "status": "LISTEN",
                    "laddr": c.laddr.ip, "lport": c.laddr.port, "pid": c.pid, "process": name})
        if len(out) >= MAX_RECORDS:
            break
    return out


def collect_process(top: int = 15) -> list:
    if psutil is None:
        return []
    procs = []
    for pr in psutil.process_iter(["pid", "name", "username", "cpu_percent"]):
        procs.append(pr.info)
    procs.sort(key=lambda p: p.get("cpu_percent") or 0, reverse=True)
    return [{"timestamp": _now(), "host": HOST, "pid": p.get("pid"), "name": p.get("name"),
             "username": p.get("username"), "cpu_percent": p.get("cpu_percent")} for p in procs[:top]]


SOURCES = {
    "linux_auth": collect_auth,
    "host_metrics": collect_metrics,
    "host_net": collect_net,
    "host_process": collect_process,
}


def run_once(sources: list[str]) -> None:
    for src in sources:
        try:
            records = SOURCES[src]()
            res = ingest(src, records, collector="host-collector")
            print(f"[{_now()}] {src}: collected={len(records)} inserted={res.get('inserted')} "
                  f"alerts={res.get('alerts_created', 0)}")
        except urllib.error.HTTPError as exc:
            print(f"[{_now()}] {src}: HTTP {exc.code} {exc.read().decode()[:200]}")
        except Exception as exc:  # noqa: BLE001 - keep collecting other sources
            print(f"[{_now()}] {src}: ERROR {exc}")


def main() -> None:
    ap = argparse.ArgumentParser(description="CyberSentinel read-only host telemetry collector")
    ap.add_argument("--once", action="store_true", help="single collection pass then exit")
    ap.add_argument("--interval", type=int, default=30, help="seconds between passes (loop mode)")
    ap.add_argument("--sources", default="linux_auth,host_metrics,host_net,host_process",
                    help="comma-separated: " + ",".join(SOURCES))
    args = ap.parse_args()
    sources = [s for s in args.sources.split(",") if s in SOURCES]
    if args.once:
        run_once(sources)
        return
    print(f"[{_now()}] collector loop every {args.interval}s → {API} (sources: {','.join(sources)})")
    while True:
        run_once(sources)
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()
