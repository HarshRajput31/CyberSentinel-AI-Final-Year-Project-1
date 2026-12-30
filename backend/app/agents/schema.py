"""Agent finding contract (FR-021). Shared by all A1–A6 agents."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AgentFinding(BaseModel):
    agent_id: str                              # "A4"
    item_type: str = "alert"                   # what was analyzed
    item_ref: str                              # id of the analyzed item
    verdict: str                               # malicious | suspicious | benign
    confidence: float                          # 0.0–1.0 from the deterministic analyzer
    suggested_severity: str                    # critical | high | medium | low | info
    features: dict[str, Any] = Field(default_factory=dict)   # rule hits / signals that drove it
    rationale: str = ""                        # SVC-LLM explanation (human-readable)
    recommended_action: str = ""
    evidence: list[dict[str, Any]] = Field(default_factory=list)   # refs into SVC-SIEM
    model_meta: dict[str, Any] = Field(default_factory=dict)       # llm backend/model/tokens/latency
