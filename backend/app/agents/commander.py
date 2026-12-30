"""A1 — CyberSentinel Commander (orchestrator).

Dispatches the specialist agents (A2–A6), aggregates their AgentFindings, correlates
related findings across laboratories (by shared entity or ATT&CK technique), ranks them,
and composes an incident-level summary. Each dispatch is isolated (one agent's failure or
timeout does not abort the sweep) and bounded by the per-agent resource/time limits.

A1 does no domain analysis itself — it only orchestrates (FR-020).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, cast

from sqlalchemy.orm import Session

from app.agents.registry import SPECIALISTS
from app.agents.schema import AgentFinding
from app.core.logging import get_logger
from app.db.models.agent import AgentRun
from app.llm import gateway

logger = get_logger("app.agents.commander")

_VERDICT_RANK = {"malicious": 2, "suspicious": 1, "benign": 0}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _entities(f: AgentFinding) -> set[str]:
    out: set[str] = set()
    for key in ("target", "sender_domain"):
        v = f.features.get(key)
        if isinstance(v, str) and v:
            out.add(v.lower())
    tech = f.features.get("attack_technique")
    if isinstance(tech, str) and tech:
        out.add(f"attack:{tech}")
    for e in f.evidence:
        for k in ("value", "ref"):
            v = e.get(k)
            if isinstance(v, str) and v:
                out.add(v.lower())
    return out


def _correlate(findings: list[tuple[str, AgentFinding]]) -> list[dict[str, Any]]:
    """Group findings that share an entity/technique across >= 2 distinct agents."""
    buckets: dict[str, list[tuple[str, AgentFinding]]] = defaultdict(list)
    for agent_id, f in findings:
        for ent in _entities(f):
            buckets[ent].append((agent_id, f))
    clusters = []
    seen: set[str] = set()
    for ent, items in buckets.items():
        agents = {a for a, _ in items}
        if len(agents) < 2:
            continue
        sig = "|".join(sorted(f.item_ref for _, f in items))
        if sig in seen:
            continue
        seen.add(sig)
        clusters.append({
            "entity": ent, "agents": sorted(agents), "finding_count": len(items),
            "items": [{"agent": a, "verdict": f.verdict, "item_ref": f.item_ref,
                       "title": f.features.get("title") or f.item_type} for a, f in items][:10],
        })
    clusters.sort(key=lambda c: cast(int, c["finding_count"]), reverse=True)
    return clusters


def orchestrate(
    db: Session, *, agent_ids: list[str] | None = None, context: dict[str, Any] | None = None,
    mode: str = "sweep",
) -> dict[str, Any]:
    selected = [a.upper() for a in (agent_ids or list(SPECIALISTS))]
    selected = [a for a in selected if a in SPECIALISTS]
    context = context or {}

    all_findings: list[tuple[str, AgentFinding]] = []
    per_agent: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for agent_id in selected:
        res = SPECIALISTS[agent_id].run(db, context)
        per_agent.append({"agent_id": agent_id, "ok": res["ok"], "findings": len(res["findings"]),
                          "elapsed_s": res["elapsed_s"], "timed_out": res["timed_out"], "error": res["error"]})
        if not res["ok"]:
            errors.append({"agent_id": agent_id, "error": res["error"]})
        for f in res["findings"]:
            all_findings.append((agent_id, f))

    by_agent = {a: sum(1 for ag, _ in all_findings if ag == a) for a in selected}
    by_verdict = dict(Counter(f.verdict for _, f in all_findings))
    by_severity = dict(Counter(f.suggested_severity for _, f in all_findings))
    clusters = _correlate(all_findings)

    ranked = sorted(all_findings, key=lambda t: (-_VERDICT_RANK.get(t[1].verdict, 0),
                                                 -t[1].confidence, -_SEV_RANK.get(t[1].suggested_severity, 0)))
    top = [{"agent": a, "verdict": f.verdict, "confidence": f.confidence,
            "severity": f.suggested_severity, "item_type": f.item_type, "item_ref": f.item_ref,
            "recommended_action": f.recommended_action} for a, f in ranked[:10]]

    base_summary = (
        f"A1 Commander dispatched {len(selected)} specialist agents and aggregated "
        f"{len(all_findings)} findings ({by_verdict.get('malicious', 0)} malicious, "
        f"{by_verdict.get('suspicious', 0)} suspicious) with {len(clusters)} cross-lab "
        f"correlation(s) and {len(errors)} agent error(s). Prioritise malicious findings and "
        "cross-lab clusters for incident response."
    )
    # Use the SVC-LLM narrative only when the gateway is active; otherwise the composed
    # deterministic summary above (the offline template is triage-shaped, not aggregation-shaped).
    facts = {
        "role": "commander summary", "agents_dispatched": len(selected),
        "findings": len(all_findings), "malicious": by_verdict.get("malicious", 0),
        "suspicious": by_verdict.get("suspicious", 0), "cross_lab_correlations": len(clusters),
        "errors": len(errors), "recommended_action": "Prioritise malicious + cross-lab clusters.",
    }
    summary_text = gateway.explain(facts).text if gateway.gateway_status()["active"] else base_summary

    run = AgentRun(
        mode=mode, agents=selected, finding_count=len(all_findings), by_agent=by_agent,
        by_verdict=by_verdict, correlation_count=len(clusters), errors=errors, summary=summary_text,
        details={"per_agent": per_agent, "by_severity": by_severity, "top_findings": top,
                 "correlations": clusters},
    )
    db.add(run)
    db.flush()

    logger.info("commander_sweep", extra={"agents": len(selected), "findings": len(all_findings),
                                          "correlations": len(clusters), "errors": len(errors)})
    return {
        "agent_run_id": str(run.id), "mode": mode, "agents_dispatched": selected,
        "finding_count": len(all_findings), "by_agent": by_agent, "by_verdict": by_verdict,
        "by_severity": by_severity, "correlation_count": len(clusters), "correlations": clusters,
        "top_findings": top, "per_agent": per_agent, "errors": errors, "summary": summary_text,
    }
