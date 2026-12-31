# COLLECTOR_GUIDE.md — Live telemetry collectors

How to run the read-only host collector that feeds **genuine** local telemetry into
CyberSentinel AI. Live data is stored with `data_classification='live'` and runs through the
normal SIEM detection/correlation pipeline. Synthetic/demo data stays `synthetic`; the two are
never conflated and the platform never serves demo data as live.

> **Authorization:** only monitor systems you own/are authorized to. This is read-only — it
> never modifies the host, never needs root, and never executes privileged commands.

## 1. Why it runs on the host (not in a container)

The API container cannot read host `/var/log` or host-wide psutil, and (per `SECURITY_POLICY`)
must **not** be given the Docker socket. So the collector runs on the **host** and pushes
batches to the API's authenticated live-ingest endpoint.

## 2. What it collects (read-only)

| Source | SourceType | How |
|--------|-----------|-----|
| Authentication log | `linux_auth` | new lines of `/var/log/auth.log` (classic + ISO-8601 formats) |
| Host resource metrics | `host_metrics` | psutil CPU/mem/disk + load |
| Listening ports / sockets | `host_net` | psutil `net_connections` (LISTEN) |
| Top processes | `host_process` | psutil process list (top by CPU) |

Each record carries provenance: event + ingestion time, host, collector, `data_classification=live`.

## 3. Run it

```bash
cd /home/harsh-rajput/CyberSentinel-AI
# API base (the compose API is published on 8001), and an admin login for the collector
export CS_API=http://127.0.0.1:8001
export CS_USER=admin
export CS_PASS='<your admin password>'     # never committed; env only
# optional: CS_AUTH_LOG=/var/log/auth.log  CS_STATE=~/.cybersentinel_collector.json

# one pass (good for testing)
backend/.venv/bin/python collectors/live_collector.py --once

# continuous, every 30s
backend/.venv/bin/python collectors/live_collector.py --interval 30 --sources linux_auth,host_metrics,host_net
```

Reading `/var/log/auth.log` requires membership of the `adm` group (default on Ubuntu for your
user). The collector keeps a small state file to only send **new** auth lines each pass.

## 4. Switch the platform to LIVE / HYBRID

By default the monitoring mode is **demo** (synthetic only). An **admin** switches it on the
**Event Explorer → Monitoring mode** panel (or `PUT /api/v1/live/mode {"mode":"hybrid"}`):

- **live** — dashboards show only genuine collector telemetry.
- **demo** — only synthetic/seeded data (education/testing).
- **hybrid** — both, always labelled LIVE vs SYNTHETIC.

Check connectivity: **Event Explorer** shows each source as connected (with a live count) or
**NOT CONNECTED** — never a fabricated status. `GET /api/v1/live/status` returns the same.

## 5. Resource & safety notes

- Bounded: ≤ 500 records/source/pass (collector) and ≤ 2000/request (API); configurable interval
  provides natural backpressure. Lightweight (stdlib urllib + psutil; no new dependencies).
- The admin password is read from the environment and is never logged or committed.
- Collected logs/telemetry are treated as untrusted input; sensitive values should be masked
  before inclusion in shared reports.

## 6. Troubleshooting

- `linux_auth: errors>0` — ensure the log path is correct and lines are standard syslog/ISO.
- `HTTP 401` — check `CS_USER`/`CS_PASS` and that the API is reachable at `CS_API`.
- `host_net`/`host_process` empty — psutil may need the collector to run as your user (it does by
  default); process names for other users' PIDs may be blank without elevated rights (expected).
