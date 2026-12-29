"""Phishing detection lab API schemas (SVC-PHISH, Phase 06)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    dataset_name: str
    started_at: datetime
    finished_at: datetime | None
    message_count: int
    train_count: int
    test_count: int
    finding_count: int
    findings_by_severity: dict[str, int]
    best_model: str
    posture_score: int
    posture_grade: str
    metrics: dict[str, Any]


class ScanRunListOut(BaseModel):
    items: list[ScanRunOut]
    total: int


class MessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    msg_id: str
    label_true: str
    label_pred: str
    score: float
    subject: str
    sender: str
    sender_domain: str
    spf: str
    dkim: str
    dmarc: str
    url_count: int
    has_dangerous_attachment: bool
    in_test: bool
    top_features: list[dict[str, Any]] | dict[str, Any]


class ModelVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_run_id: uuid.UUID | None
    version_label: str
    algorithm: str
    params: dict[str, Any]
    dataset_hash: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    roc_auc: float | None
    false_positive_rate: float
    false_negative_rate: float
    train_seconds: float
    infer_ms_per_msg: float
    metrics: dict[str, Any]
    created_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_type: str
    severity: str
    title: str
    description: str
    target: str
    recommendation: str
    attack_tactic: str
    attack_technique: str
    evidence: dict[str, Any]
    finding_key: str
    created_at: datetime


class RemediationItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_key: str
    finding_type: str
    severity: str
    title: str
    target: str
    status: str
    owner: str | None
    notes: str
    opened_at: datetime
    updated_at: datetime


class RemediationListOut(BaseModel):
    items: list[RemediationItemOut]
    total: int
    by_status: dict[str, int]


# --- request bodies ---
class ScanRequest(BaseModel):
    variant: str = Field(default="tuned", pattern="^(baseline|tuned)$")
    scale: float = 1.0
    seed: int = 1337
    forward_siem: bool = True


class RemediationUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_progress|resolved)$")
    owner: str | None = None
    notes: str | None = None


class AwarenessRequest(BaseModel):
    template: str | None = None
    seed: int = 1337
    scale: float = 1.0
