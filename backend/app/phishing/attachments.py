"""Attachment metadata inspection (names/types/sizes only — never file content)."""

from __future__ import annotations

from app.phishing.schema import EmailMessage


def attachment_features(msg: EmailMessage) -> dict[str, float]:
    atts = msg.attachments
    return {
        "att_count": float(len(atts)),
        "att_has_executable": 1.0 if any(a.is_executable for a in atts) else 0.0,
        "att_has_macro": 1.0 if any(a.is_macro for a in atts) else 0.0,
        "att_has_archive": 1.0 if any(a.is_archive for a in atts) else 0.0,
        "att_has_double_ext": 1.0 if any(a.double_extension for a in atts) else 0.0,
    }


def dangerous_attachments(msg: EmailMessage) -> list[str]:
    """Human-readable list of risky attachments for findings/evidence."""
    out: list[str] = []
    for a in msg.attachments:
        if a.is_executable or a.is_macro or a.double_extension:
            kind = "executable" if a.is_executable else "macro-enabled" if a.is_macro else "double-extension"
            out.append(f"{a.filename} ({kind})")
    return out
