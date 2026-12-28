"""Password-policy assessment and Group Policy configuration review (defensive)."""

from __future__ import annotations

from app.identity.schema import Domain, Finding, FindingType, GpoProfile, PasswordPolicy, Severity

MIN_PASSWORD_LENGTH = 14
MIN_HISTORY = 24
MAX_AGE_CEILING = 365  # 0 (never) or above this is flagged
MAX_LOCKOUT_THRESHOLD = 10


def review_password_policy(policy: PasswordPolicy) -> list[Finding]:
    findings: list[Finding] = []

    def add(title: str, sev: Severity, target: str, desc: str, rec: str, ev: dict) -> None:
        findings.append(
            Finding(
                finding_type=FindingType.weak_password_policy,
                severity=sev,
                title=title,
                description=desc,
                target=target,
                recommendation=rec,
                evidence=ev,
            )
        )

    if policy.min_length < MIN_PASSWORD_LENGTH:
        add(
            f"Minimum password length is {policy.min_length}",
            Severity.high,
            "policy:min_length",
            f"Minimum length {policy.min_length} is below the recommended {MIN_PASSWORD_LENGTH}.",
            f"Require at least {MIN_PASSWORD_LENGTH} characters (passphrases preferred).",
            {"min_length": policy.min_length},
        )
    if not policy.complexity:
        add("Password complexity disabled", Severity.medium, "policy:complexity",
            "Complexity requirements are off.", "Enable complexity or enforce long passphrases + banned-password list.",
            {"complexity": False})
    if policy.max_age_days == 0 or policy.max_age_days > MAX_AGE_CEILING:
        age_note = " (never expires)" if policy.max_age_days == 0 else f" ({policy.max_age_days}d)"
        add(
            "Password max-age weak" + age_note,
            Severity.medium,
            "policy:max_age",
            "Passwords do not expire within a reasonable window.",
            "Set a sane max age (e.g. ≤365d) with monitoring; avoid both 0 and very long ages.",
            {"max_age_days": policy.max_age_days},
        )
    if policy.history < MIN_HISTORY:
        add(f"Password history is {policy.history}", Severity.low, "policy:history",
            f"History {policy.history} is below {MIN_HISTORY}.", f"Remember at least {MIN_HISTORY} passwords.",
            {"history": policy.history})
    if policy.lockout_threshold == 0 or policy.lockout_threshold > MAX_LOCKOUT_THRESHOLD:
        lock_note = " (disabled)" if policy.lockout_threshold == 0 else f" ({policy.lockout_threshold})"
        add(
            "Account lockout threshold weak" + lock_note,
            Severity.medium,
            "policy:lockout",
            "Lockout threshold does not resist online password guessing.",
            f"Set a lockout threshold (e.g. ≤{MAX_LOCKOUT_THRESHOLD}) with a reset window.",
            {"lockout_threshold": policy.lockout_threshold},
        )
    if policy.reversible_encryption:
        findings.append(
            Finding(
                finding_type=FindingType.reversible_encryption,
                severity=Severity.critical,
                title="Reversible password encryption enabled",
                description="Storing passwords with reversible encryption is equivalent to clear text.",
                target="policy:reversible_encryption",
                recommendation="Disable reversible encryption domain-wide immediately.",
                evidence={"reversible_encryption": True},
            )
        )
    return findings


def review_gpo(gpo: GpoProfile) -> list[Finding]:
    findings: list[Finding] = []

    def add(title: str, sev: Severity, target: str, desc: str, rec: str, ev: dict) -> None:
        findings.append(
            Finding(
                finding_type=FindingType.gpo_insecure,
                severity=sev,
                title=title,
                description=desc,
                target=target,
                recommendation=rec,
                evidence=ev,
            )
        )

    if gpo.store_lm_hash:
        add("LM hash storage enabled", Severity.high, "gpo:store_lm_hash",
            "LM hashes are trivially crackable.", "Enable 'Do not store LAN Manager hash value' (NoLMHash).",
            {"store_lm_hash": True})
    if gpo.ntlmv1_allowed:
        add("NTLMv1 allowed", Severity.high, "gpo:ntlmv1",
            "NTLMv1 is weak and relay/crack-prone.", "Set LmCompatibilityLevel to refuse LM & NTLMv1 (level 5).",
            {"ntlmv1_allowed": True})
    if not gpo.smb_signing_required:
        add("SMB signing not required", Severity.medium, "gpo:smb_signing",
            "Without SMB signing, relay attacks are easier.", "Require SMB signing on clients and servers.",
            {"smb_signing_required": False})
    if not gpo.restrict_anonymous:
        add("Anonymous enumeration not restricted", Severity.medium, "gpo:restrict_anonymous",
            "Anonymous sessions can enumerate accounts/shares.", "Set RestrictAnonymous / RestrictAnonymousSAM.",
            {"restrict_anonymous": False})
    if not gpo.audit_logon:
        add("Logon auditing disabled", Severity.medium, "gpo:audit_logon",
            "Without logon auditing, authentication activity is not recorded.",
            "Enable advanced audit policy for logon/account-management events.", {"audit_logon": False})
    if gpo.unconstrained_delegation:
        add(
            f"Unconstrained delegation on {len(gpo.unconstrained_delegation)} object(s)",
            Severity.high,
            "gpo:unconstrained_delegation",
            "Unconstrained delegation lets a compromised host impersonate any user that authenticates to it.",
            "Remove unconstrained delegation; use constrained / resource-based delegation.",
            {"objects": gpo.unconstrained_delegation},
        )
    return findings


def review(domain: Domain) -> list[Finding]:
    return review_password_policy(domain.password_policy) + review_gpo(domain.gpo)


def policy_grade(domain: Domain) -> tuple[int, int]:
    """Return (password_policy_score, gpo_score) each 0-100."""
    pwd = 100 - 20 * len(review_password_policy(domain.password_policy))
    gpo = 100 - 18 * len(review_gpo(domain.gpo))
    return max(0, pwd), max(0, gpo)
