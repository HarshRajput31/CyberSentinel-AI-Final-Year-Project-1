"""Agent roster. Maps agent ids to their instances and exposes platform metadata."""

from __future__ import annotations

from app.agents.base import BaseAgent
from app.agents.specialists import IdentityAgent, MalwareAgent, PhishingAgent, SocAgent, WebAgent

# A2–A6 specialists. A1 (Commander) is the orchestrator and is not itself a specialist.
SPECIALISTS: dict[str, BaseAgent] = {
    "A2": IdentityAgent(),
    "A3": WebAgent(),
    "A4": SocAgent(),
    "A5": PhishingAgent(),
    "A6": MalwareAgent(),
}

COMMANDER_INFO = {
    "agent_id": "A1", "name": "CyberSentinel Commander",
    "domain": "orchestration / cross-lab correlation", "version": "1.0", "status": "live",
}


def get(agent_id: str) -> BaseAgent | None:
    return SPECIALISTS.get(agent_id.upper())


def roster() -> list[dict]:
    rows = [COMMANDER_INFO]
    rows += [SPECIALISTS[a].info() for a in ("A2", "A3", "A4", "A5", "A6")]
    return rows
