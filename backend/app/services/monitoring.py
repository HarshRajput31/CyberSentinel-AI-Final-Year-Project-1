"""Host resource monitoring: CPU, RAM, disk (NFR-001/007).

Uses psutil. Disk usage is measured for the filesystem containing the app working
directory. Values feed the platform status endpoint and the budget check.
"""

from __future__ import annotations

import os

import psutil

from app.schemas.system import BudgetStatus, ResourceUsage
from app.services import config_loader

_MB = 1024 * 1024
_GB = 1024 * 1024 * 1024


def _load_avg_1m() -> float | None:
    try:
        return os.getloadavg()[0]
    except (OSError, AttributeError):
        return None


def sample_resources() -> ResourceUsage:
    # A short blocking sample gives an accurate instantaneous reading. `interval=None`
    # returns the busy-% since the *previous* call, which — with sporadic HTTP requests and
    # no stable baseline — misreported (e.g. 100%). A 0.15s sample is accurate and cheap.
    cpu_percent = min(100.0, max(0.0, psutil.cpu_percent(interval=0.15)))
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage(os.getcwd())
    return ResourceUsage(
        cpu_percent=round(cpu_percent, 1),
        cpu_count=psutil.cpu_count(logical=True) or 0,
        load_avg_1m=_load_avg_1m(),
        mem_total_mb=round(vm.total / _MB, 1),
        mem_used_mb=round(vm.used / _MB, 1),
        mem_available_mb=round(vm.available / _MB, 1),
        mem_percent=vm.percent,
        disk_total_gb=round(disk.total / _GB, 1),
        disk_used_gb=round(disk.used / _GB, 1),
        disk_free_gb=round(disk.free / _GB, 1),
        disk_percent=disk.percent,
    )


def budget_status(usage: ResourceUsage) -> BudgetStatus:
    budget_mb = config_loader.active_mem_budget_mb()
    profile = config_loader.active_profile_name()
    used_mb = usage.mem_used_mb
    within = used_mb <= budget_mb
    notes: list[str] = []
    if not within:
        notes.append(f"Memory used ({used_mb:.0f} MB) exceeds {profile} budget ({budget_mb:.0f} MB).")
    if usage.disk_percent >= 85:
        notes.append(f"Disk at {usage.disk_percent:.0f}% — prune images/indices (KI-010).")
    return BudgetStatus(
        active_profile=profile,
        mem_budget_mb=budget_mb,
        mem_used_mb=used_mb,
        within_budget=within,
        notes=notes,
    )
