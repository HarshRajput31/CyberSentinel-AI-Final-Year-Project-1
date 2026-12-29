"""Local-only security-awareness simulation.

Generates a *simulated* internal phishing-awareness exercise report over fictional
employees. This is a planning/metrics artifact only: NO email is ever composed, sent,
or delivered to any mailbox, and no credentials are collected. Outcomes ("clicked",
"reported") are drawn deterministically from a seed purely to illustrate how such an
exercise would be scored.
"""

from __future__ import annotations

import random
from typing import Any

_EMPLOYEES = [
    "alice", "bob", "carol", "dave", "erin", "frank",
    "grace", "heidi", "ivan", "judy", "mallory", "trent",
]
_TEMPLATES = [
    ("Password expiry notice", "medium"),
    ("Shared document invitation", "low"),
    ("Urgent invoice approval", "high"),
    ("IT helpdesk ticket update", "low"),
]


def simulate_campaign(*, template: str | None = None, seed: int = 1337, scale: float = 1.0) -> dict[str, Any]:
    rng = random.Random(seed)
    subject, difficulty = next((t for t in _TEMPLATES if t[0] == template), _TEMPLATES[0])
    n = max(1, int(len(_EMPLOYEES) * scale))
    targets = _EMPLOYEES[:n]

    # Simulated per-difficulty click propensity (illustrative only).
    click_rate = {"low": 0.08, "medium": 0.18, "high": 0.32}[difficulty]
    results = []
    clicked = reported = 0
    for emp in targets:
        did_click = rng.random() < click_rate
        did_report = (not did_click) and rng.random() < 0.4
        clicked += did_click
        reported += did_report
        results.append({
            "employee": f"{emp}@corp.local",
            "clicked": did_click,
            "reported": did_report,
            "outcome": "clicked" if did_click else ("reported" if did_report else "ignored"),
        })

    return {
        "simulation": True,
        "disclaimer": "Local-only simulation. No email was sent; outcomes are synthetic.",
        "template": subject,
        "difficulty": difficulty,
        "targets": len(targets),
        "clicked": clicked,
        "reported": reported,
        "click_rate": round(clicked / len(targets), 3) if targets else 0.0,
        "report_rate": round(reported / len(targets), 3) if targets else 0.0,
        "results": results,
    }
