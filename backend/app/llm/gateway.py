"""SVC-LLM gateway: deterministic offline fallback + optional Anthropic backend.

Per FR-022 the deterministic analyzer owns the *decision*; the LLM only writes the
human-readable *rationale*. Per FR-029 every prompt is redacted and only metadata is
logged. The Anthropic API is contacted ONLY when ``settings.llm_enabled`` is true and a
server-side key is present; otherwise a deterministic, clearly-labelled summary is
produced with no network egress and no cost.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from app.core.config import settings
from app.core.logging import get_logger
from app.llm.redaction import redact

logger = get_logger("app.llm.gateway")

_SYSTEM = (
    "You are a SOC triage assistant for a defensive, synthetic security lab. "
    "Given structured alert facts, explain concisely why the alert matters and recommend "
    "a next action. Be factual, do not invent details, and never include secrets or personal data."
)


@dataclass
class LLMResult:
    text: str
    backend: str                 # "anthropic" | "offline"
    model: str
    enabled: bool
    redactions: int = 0
    est_tokens: int = 0
    latency_ms: float = 0.0
    error: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def model_meta(self) -> dict[str, Any]:
        return {
            "backend": self.backend, "model": self.model, "enabled": self.enabled,
            "redactions": self.redactions, "est_tokens": self.est_tokens,
            "latency_ms": round(self.latency_ms, 1), "error": self.error,
        }


def gateway_status() -> dict[str, Any]:
    key_present = bool(settings.anthropic_api_key)
    active = bool(settings.llm_enabled and key_present)
    return {
        "backend": "anthropic" if active else "offline",
        "enabled": settings.llm_enabled,
        "key_present": key_present,
        "active": active,
        "model": settings.llm_model,
        "redaction": True,
        "max_prompt_chars": settings.llm_max_prompt_chars,
        "note": (
            "Live Anthropic rationales active." if active
            else "Deterministic offline rationales (set ANTHROPIC_API_KEY and llm_enabled to use the API)."
        ),
    }


def _facts_to_prompt(facts: dict[str, Any]) -> str:
    lines = [f"- {k}: {v}" for k, v in facts.items()]
    return "Alert facts:\n" + "\n".join(lines) + "\n\nExplain the risk and recommend a next action."


def _offline_rationale(facts: dict[str, Any]) -> str:
    sev = facts.get("suggested_severity", "unknown")
    verdict = facts.get("verdict", "suspicious")
    rule = facts.get("rule", "a detection rule")
    entity = facts.get("primary_entity", "the involved entity")
    hits = facts.get("related_alert_count", 0)
    tech = facts.get("attack_technique") or "n/a"
    action = facts.get("recommended_action", "review the alert")
    parts = [
        f"Deterministic triage: this alert ({rule}) is assessed {verdict} at {sev} severity.",
        f"Primary entity is {entity}; {hits} related alert(s) were correlated (ATT&CK {tech}).",
    ]
    if facts.get("ioc_risk"):
        parts.append(f"Observed indicator risk from stored events is {facts['ioc_risk']}.")
    if facts.get("duplicate_of"):
        parts.append(f"This appears to duplicate an earlier finding ({facts['duplicate_of']}).")
    parts.append(f"Recommended next action: {action}.")
    return " ".join(parts)


def explain(facts: dict[str, Any]) -> LLMResult:
    """Produce a triage rationale for the given structured facts."""
    model = settings.llm_model
    status = gateway_status()
    if not status["active"]:
        text = _offline_rationale(facts)
        return LLMResult(text=text, backend="offline", model=model, enabled=settings.llm_enabled,
                         est_tokens=len(text) // 4)

    prompt = _facts_to_prompt(facts)[: settings.llm_max_prompt_chars]
    redacted, n = redact(prompt)
    started = time.perf_counter()
    try:
        text = _call_anthropic(_SYSTEM, redacted, model)
        latency = (time.perf_counter() - started) * 1000.0
        logger.info("llm_call", extra={"backend": "anthropic", "model": model,
                                       "redactions": n, "latency_ms": round(latency, 1)})
        return LLMResult(text=text, backend="anthropic", model=model, enabled=True,
                         redactions=n, est_tokens=len(redacted) // 4, latency_ms=latency)
    except Exception as exc:  # noqa: BLE001 - never let an LLM failure break triage
        latency = (time.perf_counter() - started) * 1000.0
        logger.warning("llm_call_failed", extra={"error": str(exc)[:200]})
        text = _offline_rationale(facts)
        return LLMResult(text=text, backend="offline", model=model, enabled=True, redactions=n,
                         latency_ms=latency, error="llm_unavailable; used offline fallback")


def _call_anthropic(system: str, prompt: str, model: str) -> str:
    import anthropic  # lazy: offline path never imports the SDK

    client = anthropic.Anthropic(api_key=settings.anthropic_api_key, timeout=settings.llm_timeout_seconds)
    resp = client.messages.create(
        model=model,
        max_tokens=settings.llm_max_output_tokens,
        system=system,
        messages=[{"role": "user", "content": prompt}],
    )
    chunks = [getattr(blk, "text", "") for blk in resp.content if getattr(blk, "type", "") == "text"]
    return "\n".join(c for c in chunks if c).strip() or "(no content)"
