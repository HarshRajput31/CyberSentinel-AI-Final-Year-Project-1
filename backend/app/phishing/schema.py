"""Domain models for the phishing-detection lab (L4 / SVC-PHISH).

An `EmailMessage` is one labelled synthetic email (ground-truth `label` is for
training/evaluation only). `Finding` is the defensive output unit (dataset-quality
gaps, model-performance gaps, and flagged-message exemplars). `Prediction` is the
explainable classifier output for one message.

Everything here is synthetic. No real mailbox, sender or recipient is described.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, computed_field

# Content types / extensions treated as higher risk on attachments.
EXECUTABLE_EXTS = {"exe", "scr", "js", "vbs", "jar", "bat", "cmd", "ps1", "hta", "msi", "com", "pif"}
MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xlsb"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "iso", "img"}
# Suspicious top-level domains frequently abused in phishing (defensive reference).
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "cf", "tk", "ml", "work", "fit"}
# Common URL shorteners (link obfuscation indicator).
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly"}
# Fictional brands used by the synthetic generator; lookalike detection references these.
KNOWN_BRANDS = {"corpbank", "paypol", "office365", "microsft", "acmecloud", "internalhr"}


class Label(str, enum.Enum):
    phishing = "phishing"
    legit = "legit"


class AuthResult(str, enum.Enum):
    """SPF / DKIM / DMARC verification outcomes."""

    passed = "pass"
    fail = "fail"
    softfail = "softfail"
    none = "none"


class FindingType(str, enum.Enum):
    # dataset / model health
    dataset_imbalance = "dataset_imbalance"
    dataset_too_small = "dataset_too_small"
    duplicate_samples = "duplicate_samples"
    potential_data_leakage = "potential_data_leakage"
    low_recall = "low_recall"
    high_false_positive_rate = "high_false_positive_rate"
    low_roc_auc = "low_roc_auc"
    # message-level indicators (surfaced as exemplars)
    auth_failure = "auth_failure"
    suspicious_url = "suspicious_url"
    lookalike_domain = "lookalike_domain"
    dangerous_attachment = "dangerous_attachment"
    credential_harvest_language = "credential_harvest_language"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


# MITRE ATT&CK mapping (tactic, technique) for reporting context.
ATTACK: dict[FindingType, tuple[str, str]] = {
    FindingType.auth_failure: ("initial_access", "T1566.001"),
    FindingType.suspicious_url: ("initial_access", "T1566.002"),
    FindingType.lookalike_domain: ("initial_access", "T1566.002"),
    FindingType.dangerous_attachment: ("initial_access", "T1566.001"),
    FindingType.credential_harvest_language: ("credential_access", "T1598.002"),
}


class AttachmentMeta(BaseModel):
    """Attachment *metadata* only — no file content is ever read or executed."""

    filename: str
    content_type: str = "application/octet-stream"
    size_bytes: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def extension(self) -> str:
        return self.filename.rsplit(".", 1)[-1].lower() if "." in self.filename else ""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def double_extension(self) -> bool:
        parts = self.filename.lower().split(".")
        # e.g. invoice.pdf.exe
        return len(parts) >= 3 and parts[-1] in (EXECUTABLE_EXTS | MACRO_EXTS)

    @property
    def is_executable(self) -> bool:
        return self.extension in EXECUTABLE_EXTS

    @property
    def is_macro(self) -> bool:
        return self.extension in MACRO_EXTS

    @property
    def is_archive(self) -> bool:
        return self.extension in ARCHIVE_EXTS


class EmailMessage(BaseModel):
    """One labelled synthetic email."""

    msg_id: str = ""
    template_id: str = ""              # groups near-identical variants (leakage control)
    label: Label = Label.legit        # ground truth — training/eval only
    subject: str = ""
    body: str = ""
    sender: str = ""                   # full From address
    sender_display: str = ""           # display name
    sender_domain: str = ""
    reply_to: str | None = None
    return_path: str | None = None
    recipient: str = ""
    received_time: datetime | None = None
    src_ip: str | None = None
    spf: AuthResult = AuthResult.none
    dkim: AuthResult = AuthResult.none
    dmarc: AuthResult = AuthResult.none
    urls: list[str] = Field(default_factory=list)
    attachments: list[AttachmentMeta] = Field(default_factory=list)

    @property
    def is_phishing(self) -> bool:
        return self.label == Label.phishing


class Dataset(BaseModel):
    name: str = "synthetic-phish"
    variant: str = "baseline"
    messages: list[EmailMessage] = Field(default_factory=list)


class FeatureContribution(BaseModel):
    feature: str
    weight: float                      # signed contribution toward the phishing class


class Prediction(BaseModel):
    msg_id: str
    label_true: Label
    score: float                       # P(phishing), 0..1
    label_pred: Label
    in_test: bool = False              # part of the held-out evaluation split
    top_features: list[FeatureContribution] = Field(default_factory=list)


class Finding(BaseModel):
    finding_type: FindingType
    severity: Severity
    title: str
    description: str = ""
    target: str = ""
    recommendation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    @property
    def attack_tactic(self) -> str:
        return ATTACK.get(self.finding_type, ("", ""))[0]

    @property
    def attack_technique(self) -> str:
        return ATTACK.get(self.finding_type, ("", ""))[1]

    def key(self) -> str:
        return f"{self.finding_type.value}:{self.target}"
