"""Email header parsing and SPF/DKIM/DMARC interpretation + sender-reputation indicators.

Operates on the already-parsed `EmailMessage` (the lab works from structured synthetic
records, not raw RFC822 blobs) and derives defensive indicators used both as ML features
and as human-readable findings.
"""

from __future__ import annotations

from app.phishing.schema import AuthResult, EmailMessage


def auth_summary(msg: EmailMessage) -> dict[str, bool]:
    """Interpret the authentication results for one message."""
    return {
        "spf_fail": msg.spf in (AuthResult.fail, AuthResult.softfail),
        "spf_none": msg.spf == AuthResult.none,
        "dkim_fail": msg.dkim == AuthResult.fail,
        "dkim_none": msg.dkim == AuthResult.none,
        "dmarc_fail": msg.dmarc == AuthResult.fail,
        "dmarc_none": msg.dmarc == AuthResult.none,
        "any_auth_fail": (
            msg.spf in (AuthResult.fail, AuthResult.softfail)
            or msg.dkim == AuthResult.fail
            or msg.dmarc == AuthResult.fail
        ),
    }


def _domain_of(addr: str | None) -> str:
    if not addr or "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower()


def reputation_indicators(msg: EmailMessage) -> dict[str, bool]:
    """Sender-reputation / spoofing indicators derived from the envelope + headers."""
    from_domain = msg.sender_domain.lower() or _domain_of(msg.sender)
    reply_domain = _domain_of(msg.reply_to)
    return_domain = _domain_of(msg.return_path)
    display = (msg.sender_display or "").lower()

    # Display name claims one domain but From address is another (classic spoof).
    display_domain_mismatch = bool(
        from_domain
        and any(brand in display for brand in (from_domain.split(".")[0],))
        is False
        and "@" in display
        and _domain_of(display) != from_domain
    )
    return {
        "reply_to_mismatch": bool(reply_domain and from_domain and reply_domain != from_domain),
        "return_path_mismatch": bool(return_domain and from_domain and return_domain != from_domain),
        "display_name_mismatch": display_domain_mismatch,
        "freemail_sender": from_domain in {"gmail.com", "outlook.com", "yahoo.com", "mail.ru", "protonmail.com"},
    }


def header_features(msg: EmailMessage) -> dict[str, float]:
    """Numeric header/auth features for the model (0.0/1.0 flags)."""
    out: dict[str, float] = {}
    for k, v in auth_summary(msg).items():
        out[f"hdr_{k}"] = 1.0 if v else 0.0
    for k, v in reputation_indicators(msg).items():
        out[f"hdr_{k}"] = 1.0 if v else 0.0
    return out
