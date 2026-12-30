"""Base agent framework (A2–A6 specialists share this).

Each agent pairs its lab's deterministic analysis service (the decision) with the
SVC-LLM reasoning layer (the rationale), emits findings on the shared ``AgentFinding``
contract, validates evidence, scores confidence, persists + audits, and runs under a
cooperative time budget and a per-run findings cap (resource limits). Agents only call
their lab's approved analytical services — never arbitrary or offensive actions.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.agents.schema import AgentFinding
from app.core.config import settings
from app.core.logging import get_logger
from app.db.models.agent import AgentFindingRow
from app.llm import gateway

logger = get_logger("app.agents")

_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
_SEV_CONF = {"critical": 0.9, "high": 0.8, "medium": 0.6, "low": 0.45, "info": 0.35}


def verdict_from_severity(severity: str) -> str:
    """Consistent risk classification used by every agent (same mapping as A4)."""
    if severity in ("critical", "high"):
        return "malicious"
    if severity == "medium":
        return "suspicious"
    return "benign"


class BaseAgent:
    agent_id: str = "AX"
    name: str = "Agent"
    domain: str = ""
    version: str = "1.0"

    # ---- helpers for subclasses ----
    def _finding(
        self, *, item_type: str, item_ref: str, severity: str, title: str,
        features: dict[str, Any], evidence: list[dict[str, Any]], recommended_action: str,
        confidence: float | None = None, verdict: str | None = None,
    ) -> AgentFinding:
        sev = severity if severity in _SEV_ORDER else "low"
        verdict = verdict or verdict_from_severity(sev)
        conf = confidence if confidence is not None else _SEV_CONF[sev]
        evidence = self._validate_evidence(evidence)
        facts = {
            "agent": self.agent_id, "domain": self.domain, "title": title,
            "verdict": verdict, "suggested_severity": sev, "recommended_action": recommended_action,
            **{k: features[k] for k in list(features)[:6]},
        }
        rationale = gateway.explain(facts)
        return AgentFinding(
            agent_id=self.agent_id, item_type=item_type, item_ref=str(item_ref)[:64],
            verdict=verdict, confidence=round(min(0.98, max(0.3, conf)), 2),
            suggested_severity=sev, features=features, rationale=rationale.text,
            recommended_action=recommended_action, evidence=evidence,
            model_meta=rationale.model_meta(),
        )

    @staticmethod
    def _validate_evidence(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Every evidence item must reference a concrete artifact (type + id/ref)."""
        out: list[dict[str, Any]] = []
        for e in evidence:
            if isinstance(e, dict) and e.get("type") and any(k in e for k in ("id", "ref", "value", "key")):
                out.append(e)
        return out

    def _persist(self, db: Session, finding: AgentFinding, *, alert_id: uuid.UUID | None = None,
                 incident_id: uuid.UUID | None = None) -> AgentFindingRow:
        row = AgentFindingRow(
            agent_id=finding.agent_id, item_type=finding.item_type, item_ref=finding.item_ref,
            alert_id=alert_id, incident_id=incident_id, verdict=finding.verdict,
            confidence=finding.confidence, suggested_severity=finding.suggested_severity,
            features=finding.features, rationale=finding.rationale,
            recommended_action=finding.recommended_action, evidence=finding.evidence,
            model_meta=finding.model_meta,
        )
        db.add(row)
        return row

    # ---- contract ----
    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        raise NotImplementedError

    def run(self, db: Session, context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute analyze() under a cooperative time budget; isolate failures."""
        started = time.perf_counter()
        budget = settings.agent_timeout_seconds
        try:
            findings = self.analyze(db, context or {})
            elapsed = time.perf_counter() - started
            timed_out = elapsed > budget
            logger.info("agent_run", extra={"agent": self.agent_id, "findings": len(findings),
                                            "elapsed_s": round(elapsed, 2), "timed_out": timed_out})
            return {"agent_id": self.agent_id, "ok": True, "findings": findings,
                    "elapsed_s": round(elapsed, 2), "timed_out": timed_out, "error": None}
        except Exception as exc:  # noqa: BLE001 - isolate one agent's failure from the sweep
            elapsed = time.perf_counter() - started
            logger.warning("agent_failed", extra={"agent": self.agent_id, "error": str(exc)[:200]})
            return {"agent_id": self.agent_id, "ok": False, "findings": [],
                    "elapsed_s": round(elapsed, 2), "timed_out": False, "error": str(exc)[:200]}

    def info(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "name": self.name, "domain": self.domain,
                "version": self.version, "status": "live"}
