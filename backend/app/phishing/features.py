"""Structured + linguistic feature assembly for the phishing classifier.

Combines header/URL/attachment indicators with lightweight content-linguistics
(urgency, credential-harvest and money cues). These numeric features are stacked
alongside the TF-IDF text matrix in `model.py`. Deterministic and explainable:
the feature name is carried through to the per-message explanation.
"""

from __future__ import annotations

import re

from app.phishing.attachments import attachment_features
from app.phishing.headers import header_features
from app.phishing.schema import EmailMessage
from app.phishing.urls import url_features

_URGENCY = re.compile(
    r"\b(urgent|immediately|action required|final notice|within 24 hours|suspend|suspended|"
    r"expire[sd]?|verify now|act now|last warning|account locked)\b",
    re.I,
)
_CREDENTIAL = re.compile(
    r"\b(verify your (account|password|identity)|confirm your (password|credentials|account)|"
    r"log ?in to|sign in to|update your (payment|billing|account)|re-?enter your password|"
    r"validate your account)\b",
    re.I,
)
_MONEY = re.compile(
    r"(\$|€|£)\s?\d|\b(invoice|wire transfer|payment|refund|gift card|bitcoin|crypto|bank details|"
    r"tax refund|prize|lottery)\b",
    re.I,
)
_GREETING_GENERIC = re.compile(r"\b(dear (customer|user|member|sir/madam)|valued customer)\b", re.I)


def clean_text(msg: EmailMessage) -> str:
    """Normalized text fed to the TF-IDF vectorizer (subject weighted twice)."""
    return f"{msg.subject} {msg.subject} {msg.body}".strip()


def content_features(msg: EmailMessage) -> dict[str, float]:
    text = f"{msg.subject}\n{msg.body}"
    words = re.findall(r"\w+", text)
    n_words = max(1, len(words))
    exclaims = text.count("!")
    return {
        "txt_len": float(len(text)),
        "txt_word_count": float(len(words)),
        "txt_urgency": float(len(_URGENCY.findall(text))),
        "txt_credential": float(len(_CREDENTIAL.findall(text))),
        "txt_money": float(len(_MONEY.findall(text))),
        "txt_generic_greeting": 1.0 if _GREETING_GENERIC.search(text) else 0.0,
        "txt_exclaim_ratio": exclaims / n_words,
        "txt_uppercase_ratio": sum(1 for c in text if c.isupper()) / max(1, len(text)),
    }


def structured_features(msg: EmailMessage) -> dict[str, float]:
    """Full ordered-by-key structured feature dict for one message."""
    feats: dict[str, float] = {}
    feats.update(header_features(msg))
    feats.update(url_features(msg))
    feats.update(attachment_features(msg))
    feats.update(content_features(msg))
    return feats


def feature_names(sample: EmailMessage) -> list[str]:
    """Stable, sorted structured-feature name list (matrix column order)."""
    return sorted(structured_features(sample).keys())
