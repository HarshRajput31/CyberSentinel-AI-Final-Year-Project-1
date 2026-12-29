"""Forward phishing classification events into the central SIEM (SVC-SIEM).

Messages the classifier predicts as phishing are converted into the SIEM's existing
``email`` source format and run through the normal ingest → detect → correlate
pipeline. This reuses the shipped Sigma rules ``email_phishing_detected`` (fires on
``action=email_phishing``) and ``email_dmarc_failure`` (fires on ``dmarc=fail``), so
no new detection content is required. Shared identifiers (recipient, sender domain)
let phishing activity correlate with the rest of the platform.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.phishing.schema import AuthResult, EmailMessage, Label, Prediction
from app.siem.pipeline import process_bundle
from app.siem.schema import SourceType


def _email_raw(m: EmailMessage, verdict: str) -> dict[str, Any]:
    return {
        "timestamp": m.received_time.isoformat() if m.received_time else None,
        "verdict": verdict,
        "sender": m.sender,
        "sender_domain": m.sender_domain,
        "recipient": m.recipient,
        "subject": m.subject,
        "url": m.urls[0] if m.urls else None,
        "src_ip": m.src_ip,
        "spf": m.spf.value,
        "dkim": m.dkim.value,
        "dmarc": "fail" if m.dmarc == AuthResult.fail else m.dmarc.value,
    }


def forward_to_siem(db: Session, messages: list[EmailMessage], predictions: list[Prediction]) -> dict[str, Any]:
    pred_by_id = {p.msg_id: p for p in predictions}
    raws: list[dict[str, Any]] = []
    for m in messages:
        p = pred_by_id.get(m.msg_id)
        if p is None:
            continue
        verdict = "phishing" if p.label_pred == Label.phishing else "clean"
        # forward predicted-phishing and any DMARC failure (spoofing indicator)
        if verdict == "phishing" or m.dmarc == AuthResult.fail:
            raws.append(_email_raw(m, verdict))
    bundle: dict[SourceType, list[Any]] = {SourceType.email: raws}
    return process_bundle(db, bundle)
