"""Specialist analyst agents A2, A3, A4, A5, A6.

Each drives its laboratory's existing, approved analysis service (the deterministic
decision) and emits evidence-backed findings on the AgentFinding contract. Findings are
persisted (and audited by the calling route). No agent performs offensive actions.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base import BaseAgent, verdict_from_severity
from app.agents.schema import AgentFinding
from app.core.config import settings

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _cap() -> int:
    return settings.agent_max_findings_per_agent


class IdentityAgent(BaseAgent):
    agent_id, name, domain = "A2", "Identity Security Analyst", "L1 · AD / identity"

    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        from app.db.models.identity import IdentityFinding
        from app.identity.scan import run_scan
        ctx = context or {}
        scan_id = ctx.get("scan_run_id") or run_scan(
            db, variant=ctx.get("variant", "baseline"), forward_siem=False)["scan_run_id"]
        rows = db.execute(select(IdentityFinding).where(IdentityFinding.scan_run_id == scan_id)).scalars().all()
        rows = sorted(rows, key=lambda r: -_SEV_RANK.get(r.severity, 0))[: _cap()]
        out: list[AgentFinding] = []
        for r in rows:
            f = self._finding(
                item_type="identity_finding", item_ref=r.finding_key, severity=r.severity, title=r.title,
                features={"finding_type": r.finding_type, "target": r.target,
                          "attack_technique": getattr(r, "attack_technique", "")},
                evidence=[{"type": "identity_finding", "ref": r.finding_key, "scan_run_id": str(scan_id)}],
                recommended_action=r.recommendation or "Review identity configuration and remediate.",
            )
            self._persist(db, f)
            out.append(f)
        db.flush()
        return out


class WebAgent(BaseAgent):
    agent_id, name, domain = "A3", "Application Security Analyst", "L2 · web / WAF"

    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        from app.db.models.websec import WebFinding
        from app.websec.scan import run_scan
        ctx = context or {}
        scan_id = ctx.get("scan_run_id") or run_scan(
            db, variant=ctx.get("variant", "baseline"), forward_siem=False)["scan_run_id"]
        rows = db.execute(select(WebFinding).where(WebFinding.scan_run_id == scan_id)).scalars().all()
        rows = sorted(rows, key=lambda r: -_SEV_RANK.get(r.severity, 0))[: _cap()]
        out: list[AgentFinding] = []
        for r in rows:
            f = self._finding(
                item_type="web_finding", item_ref=r.finding_key, severity=r.severity, title=r.title,
                features={"finding_type": r.finding_type, "target": r.target,
                          "attack_technique": getattr(r, "attack_technique", "")},
                evidence=[{"type": "web_finding", "ref": r.finding_key, "scan_run_id": str(scan_id)}],
                recommended_action=r.recommendation or "Harden the web application / WAF configuration.",
            )
            self._persist(db, f)
            out.append(f)
        db.flush()
        return out


class PhishingAgent(BaseAgent):
    agent_id, name, domain = "A5", "Phishing Detection Analyst", "L4 · email / URL"

    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        from app.db.models.phishing import PhishMessageRow
        from app.phishing.scan import run_scan
        ctx = context or {}
        scan_id = ctx.get("scan_run_id") or run_scan(
            db, variant=ctx.get("variant", "tuned"), forward_siem=False)["scan_run_id"]
        rows = db.execute(
            select(PhishMessageRow).where(
                PhishMessageRow.scan_run_id == scan_id, PhishMessageRow.label_pred == "phishing")
        ).scalars().all()
        rows = sorted(rows, key=lambda r: -r.score)[: _cap()]
        out: list[AgentFinding] = []
        for r in rows:
            severity = "high" if r.score >= 0.8 else "medium"
            top: list[Any] = r.top_features if isinstance(r.top_features, list) else []
            f = self._finding(
                item_type="phish_message", item_ref=r.msg_id, severity=severity,
                title=f"Predicted phishing: {r.subject[:60]}",
                features={"score": round(r.score, 3), "sender_domain": r.sender_domain,
                          "dmarc": r.dmarc, "top_features": [t.get("feature") for t in top[:3] if isinstance(t, dict)]},
                evidence=[{"type": "phish_message", "ref": r.msg_id, "value": r.sender,
                           "scan_run_id": str(scan_id)}],
                recommended_action="Quarantine the message; warn the recipient; block the sender domain.",
                confidence=round(min(0.98, max(0.3, r.score)), 2),
                verdict="malicious" if r.score >= 0.8 else "suspicious",
            )
            self._persist(db, f)
            out.append(f)
        db.flush()
        return out


class MalwareAgent(BaseAgent):
    agent_id, name, domain = "A6", "Malware Analysis Agent", "L5 · static artifacts"

    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        from app.db.models.malware import MalArtifact
        from app.malware.scan import run_scan
        ctx = context or {}
        scan_id = ctx.get("scan_run_id") or run_scan(
            db, variant=ctx.get("variant", "full"), forward_siem=False)["scan_run_id"]
        rows = db.execute(
            select(MalArtifact).where(
                MalArtifact.scan_run_id == scan_id, MalArtifact.verdict.in_(("suspicious", "malicious")))
        ).scalars().all()
        rows = sorted(rows, key=lambda r: -r.risk_score)[: _cap()]
        out: list[AgentFinding] = []
        for r in rows:
            severity = "high" if r.verdict == "malicious" else "medium"
            inds = [i.get("indicator_type") for i in (r.indicators or []) if isinstance(i, dict)]
            f = self._finding(
                item_type="malware_artifact", item_ref=r.sha256[:64], severity=severity,
                title=f"{r.verdict.title()} artifact: {r.filename[:48]}",
                features={"file_type": r.file_type, "risk_score": r.risk_score,
                          "entropy": r.entropy, "indicators": inds[:6]},
                evidence=[{"type": "artifact", "value": r.sha256, "ref": r.filename,
                           "scan_run_id": str(scan_id)}],
                recommended_action="Quarantine the artifact; block its hash; review related endpoints.",
                verdict=r.verdict,
            )
            self._persist(db, f)
            out.append(f)
        db.flush()
        return out


class SocAgent(BaseAgent):
    agent_id, name, domain = "A4", "SOC Intelligence Analyst", "L3 · SIEM triage"

    def analyze(self, db: Session, context: dict[str, Any] | None = None) -> list[AgentFinding]:
        # A4 delegates to the existing (preserved) SOC triage core, which persists + audits.
        from app.agents import soc_analyst
        from app.db.models.alert import Alert
        cap = _cap()
        alerts = list(db.execute(
            select(Alert).where(Alert.status == "new").order_by(Alert.created_at.desc()).limit(cap)
        ).scalars().all())
        return [soc_analyst.triage_alert(db, a) for a in alerts]


def verdict_rank(v: str) -> int:
    return {"malicious": 2, "suspicious": 1, "benign": 0}.get(v, 0)


# re-export for callers that want the severity→verdict mapping
__all__ = ["IdentityAgent", "WebAgent", "PhishingAgent", "MalwareAgent", "SocAgent",
           "verdict_from_severity", "verdict_rank"]
