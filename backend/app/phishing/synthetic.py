"""Deterministic synthetic email corpus generator for L4.

Produces two variants:
  * ``tuned``    — a balanced, clean corpus (≈50/50 phishing/legit).
  * ``baseline`` — a class-imbalanced corpus (legit-heavy) with a few injected exact
    duplicates, representing an under-curated dataset. Combined with an under-tuned
    model config (see ``scan.py``) this yields weaker measured metrics and dataset
    findings, so the before/after comparison against ``tuned`` shows a real improvement.

Design notes:
  * Each *scenario* is a template group (stable ``template_id``). The train/test split
    is by group, so no scenario straddles the split — the anti-leakage control.
  * Instances within a scenario vary by recipient, names and numbers (so they are not
    exact duplicates) while sharing vocabulary and the scenario's structural signature
    (SPF/DKIM/DMARC results, URL style, attachments). Many scenarios share phrasing
    (urgency/credential cues), so held-out scenarios still share generalizable features.

Everything is fictional: invented brands (``corpbank``, ``paypol``, ``office365``…),
RFC-5737 documentation IP ranges, and the ``example.com`` / ``corp.local`` domains.
No message is ever sent.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from app.phishing.schema import (
    AttachmentMeta,
    AuthResult,
    Dataset,
    EmailMessage,
    Label,
)

AS_OF = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)

_RECIPIENTS = [f"{n}@corp.local" for n in
               ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy")]
_FIRST = ["Alex", "Sam", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Pat", "Robin"]

# Shared phishing phrasing pools (recur across scenarios -> generalizable features).
_URGENCY = [
    "This requires your immediate attention.",
    "Act now to avoid suspension.",
    "This is your final notice.",
    "Please respond within 24 hours.",
    "Failure to act will lock your account.",
]
_CRED = [
    "Verify your account to continue.",
    "Confirm your password to restore access.",
    "Sign in to validate your identity.",
    "Re-enter your credentials to proceed.",
]


def _t(rng: random.Random) -> datetime:
    return AS_OF - timedelta(days=rng.randint(0, 20), hours=rng.randint(0, 23), minutes=rng.randint(0, 59))


# --- phishing scenarios: fixed structural signature + varied text per instance ---
# Each entry: (template_id, sender, sender_domain, display, lookalike_url, attachment?, (spf,dkim,dmarc))
_PHISH_SCENARIOS = [
    ("ph_corpbank_suspend", "security@corpbamk-secure.zip", "corpbamk-secure.zip", "CorpBank Security",
     "http://corpbamk.zip/verify", None, (AuthResult.fail, AuthResult.none, AuthResult.fail)),
    ("ph_paypol_locked", "service@paypol-alerts.top", "paypol-alerts.top", "PayPol Service",
     "http://paypol-login.top/account", None, (AuthResult.fail, AuthResult.fail, AuthResult.fail)),
    ("ph_o365_storage", "no-reply@micros0ft-support.click", "micros0ft-support.click", "Microsoft 365",
     "https://xn--micrsoft-0za.click/login", None, (AuthResult.none, AuthResult.none, AuthResult.none)),
    ("ph_invoice_macro", "billing@acmecloud-invoices.top", "acmecloud-invoices.top", "Accounts Payable",
     None, "xlsm", (AuthResult.softfail, AuthResult.fail, AuthResult.fail)),
    ("ph_giftcard_prize", "rewards@promo-deals.xyz", "promo-deals.xyz", "Rewards Team",
     "http://bit.ly/claim-prize", None, (AuthResult.fail, AuthResult.none, AuthResult.fail)),
    ("ph_hr_payroll", "hr@internalhr-portal.work", "internalhr-portal.work", "Internal HR",
     "http://198.51.100.23/hr/login.php", None, (AuthResult.fail, AuthResult.fail, AuthResult.fail)),
    ("ph_shipping_fee", "delivery@parcel-redelivery.country", "parcel-redelivery.country", "Parcel Delivery",
     "http://parcel-redelivery.country/pay", None, (AuthResult.softfail, AuthResult.none, AuthResult.fail)),
    ("ph_docusign_fake", "e-sign@docusign-review.click", "docusign-review.click", "Document Signing",
     "http://docusign-review.click/doc", None, (AuthResult.fail, AuthResult.none, AuthResult.fail)),
    ("ph_it_verify", "helpdesk@corp-local-it.work", "corp-local-it.work", "IT Help Desk",
     "http://corp-local-it.work/reset", None, (AuthResult.fail, AuthResult.fail, AuthResult.fail)),
    ("ph_bank_refund", "refunds@corpbank-refund.xyz", "corpbank-refund.xyz", "CorpBank Refunds",
     "http://corpbank-refund.xyz/claim", None, (AuthResult.fail, AuthResult.none, AuthResult.fail)),
    ("ph_exec_wire", "ceo@corp-local.country", "corp-local.country", "Pat Chen (CEO)",
     None, None, (AuthResult.softfail, AuthResult.none, AuthResult.fail)),
    ("ph_vpn_expire", "access@vpn-corp-renew.top", "vpn-corp-renew.top", "VPN Access",
     "http://vpn-corp-renew.top/renew", None, (AuthResult.fail, AuthResult.fail, AuthResult.fail)),
    # "Stealth" scenarios: compromised-account / BEC style — passing auth and no URL,
    # so only language cues betray them. These are the hard cases that an imbalanced,
    # un-tuned baseline tends to miss (lower recall) but a balanced, tuned model catches.
    ("ph_bec_stealth", "finance@corp.local", "corp.local", "Finance Team",
     None, None, (AuthResult.passed, AuthResult.passed, AuthResult.passed)),
    ("ph_bec_stealth2", "accounts@corp.local", "corp.local", "Accounts Team",
     None, None, (AuthResult.passed, AuthResult.passed, AuthResult.passed)),
    ("ph_gift_stealth", "admin@corp.local", "corp.local", "Office Admin",
     None, None, (AuthResult.passed, AuthResult.passed, AuthResult.passed)),
    ("ph_gift_stealth2", "exec@corp.local", "corp.local", "Executive Office",
     None, None, (AuthResult.passed, AuthResult.passed, AuthResult.passed)),
]

_PHISH_SUBJECTS = {
    "ph_corpbank_suspend": "Urgent: your CorpBank account will be suspended",
    "ph_paypol_locked": "Your PayPol account has been locked",
    "ph_o365_storage": "Action required: validate your Office365 mailbox",
    "ph_invoice_macro": "Invoice {order} overdue - immediate payment required",
    "ph_giftcard_prize": "{name}, you have won a ${amount} gift card!",
    "ph_hr_payroll": "Payroll update: confirm your direct deposit",
    "ph_shipping_fee": "Your parcel is held - pay the redelivery fee",
    "ph_docusign_fake": "You have a document to review and sign",
    "ph_it_verify": "IT security: verify your mailbox now",
    "ph_bank_refund": "You are owed a ${amount} refund - claim now",
    "ph_exec_wire": "Quick task",
    "ph_vpn_expire": "Your VPN access expires today",
    "ph_bec_stealth": "Urgent payment request",
    "ph_bec_stealth2": "Urgent wire transfer needed",
    "ph_gift_stealth": "Need a quick favor",
    "ph_gift_stealth2": "Quick favor needed",
}

_PHISH_BODIES = {
    "ph_corpbank_suspend": "Dear customer, we detected unusual activity on your account. {cred} {urg}",
    "ph_paypol_locked": "We limited your account after a suspicious login. {cred} {urg}",
    "ph_o365_storage": "Your mailbox storage is full and will be locked. {cred} {urg}",
    "ph_invoice_macro": "Please find attached invoice {order} for ${amount}. Enable macros to view the "
                        "secure document and wire transfer today. {urg}",
    "ph_giftcard_prize": "Congratulations {name}! You were selected to receive a prize. Claim your gift "
                        "card now before it expires. {urg}",
    "ph_hr_payroll": "HR has updated the payroll portal. {cred} Failure to do so will delay your payment. {urg}",
    "ph_shipping_fee": "Your parcel {order} is held at our depot. A small redelivery fee is due. {urg}",
    "ph_docusign_fake": "A document is waiting for your signature. Review and sign to proceed. {cred}",
    "ph_it_verify": "Our systems flagged your mailbox. {cred} {urg}",
    "ph_bank_refund": "Our records show you are owed ${amount}. Confirm your bank details to receive it. {urg}",
    "ph_exec_wire": "Are you at your desk? I need you to process an urgent wire transfer to a new vendor. "
                    "Send me the bank details confirmation. Keep this confidential. {urg}",
    "ph_vpn_expire": "Your remote access credentials expire today. {cred} {urg}",
    "ph_bec_stealth": "Hi, I need you to process an urgent wire transfer to a new supplier today. "
                    "Reply with confirmation once the payment and bank details are sorted. {urg}",
    "ph_bec_stealth2": "Please arrange an urgent wire transfer to a new vendor and confirm the payment. "
                    "Send me the bank details confirmation when done. Keep it confidential. {urg}",
    "ph_gift_stealth": "Are you available? I need you to buy a few gift cards for a client and send me "
                    "the codes. I'll reimburse you later. Keep this between us for now. {urg}",
    "ph_gift_stealth2": "Quick favor - can you purchase some gift cards and send me the codes today? "
                    "I'm in a meeting and cannot call. I'll reimburse you later. {urg}",
}

# --- legit scenarios: clean signature, passing auth ---
_LEGIT_SCENARIOS = [
    ("lg_newsletter", "news@acmecloud.example", "acmecloud.example", "Acme Cloud",
     "https://acmecloud.example/blog", None),
    ("lg_order_ship", "orders@acmecloud.example", "acmecloud.example", "Acme Orders",
     "https://acmecloud.example/orders/track", None),
    ("lg_meeting_notes", "{user}@corp.local", "corp.local", "{name}", None, None),
    ("lg_calendar", "{user}@corp.local", "corp.local", "{name}", None, None),
    ("lg_it_maintenance", "it@corp.local", "corp.local", "IT Service Desk", None, None),
    ("lg_budget_share", "{user}@corp.local", "corp.local", "{name}", None, "xlsx"),
    ("lg_welcome", "people@acmecloud.example", "acmecloud.example", "People Team",
     "https://acmecloud.example/welcome", None),
    ("lg_receipt", "billing@acmecloud.example", "acmecloud.example", "Acme Billing",
     "https://acmecloud.example/receipt", "pdf"),
    ("lg_survey", "research@acmecloud.example", "acmecloud.example", "Acme Research",
     "https://acmecloud.example/survey", None),
    ("lg_project_update", "{user}@corp.local", "corp.local", "{name}", None, None),
    ("lg_security_tip", "security@corp.local", "corp.local", "Security Team",
     "https://corp.local/awareness", None),
    ("lg_holiday_notice", "people@corp.local", "corp.local", "People Team", None, None),
]

_LEGIT_SUBJECTS = {
    "lg_newsletter": "This week at Acme: product updates and tips",
    "lg_order_ship": "Your order {order} has shipped",
    "lg_meeting_notes": "Meeting notes: Q1 planning sync",
    "lg_calendar": "Reminder: 1:1 tomorrow at 10:00",
    "lg_it_maintenance": "Scheduled maintenance this weekend",
    "lg_budget_share": "Shared with you: Q1 budget draft",
    "lg_welcome": "Welcome to the team, {name}!",
    "lg_receipt": "Receipt for your subscription (order {order})",
    "lg_survey": "We'd love your feedback on our service",
    "lg_project_update": "Project update: milestone {order} complete",
    "lg_security_tip": "Security tip of the week",
    "lg_holiday_notice": "Office closure dates for the holidays",
}

_LEGIT_BODIES = {
    "lg_newsletter": "Here is your weekly roundup of product updates, customer stories and a few tips to "
                    "get the most out of your workspace. Read more on our blog.",
    "lg_order_ship": "Good news! Order {order} is on its way and should arrive in 3-5 business days. "
                    "You can track your package from your account dashboard.",
    "lg_meeting_notes": "Thanks everyone for joining the planning sync. Notes are in the shared drive. "
                        "Action items are assigned; let me know if anything looks off.",
    "lg_calendar": "Just a reminder about our 1:1 tomorrow at 10:00. Feel free to add anything you'd like "
                "to discuss to the shared agenda beforehand.",
    "lg_it_maintenance": "The IT team will perform scheduled maintenance on Saturday 22:00-23:00. Some "
                        "internal tools may be briefly unavailable. No action is required on your part.",
    "lg_budget_share": "I shared the Q1 budget draft with you for review. The spreadsheet is attached. "
                    "Let me know your thoughts by Friday.",
    "lg_welcome": "We're delighted to have you join us, {name}. Your onboarding checklist and first-week "
                "schedule are on the intranet. Reach out any time.",
    "lg_receipt": "Thank you for your subscription. Your receipt for order {order} is attached for your "
                "records. No action is needed.",
    "lg_survey": "We're always improving. If you have two minutes, we'd appreciate your feedback through "
                "the short survey linked below. Thank you!",
    "lg_project_update": "Milestone {order} is complete and on schedule. The next phase kicks off Monday; "
                        "details are in the shared plan.",
    "lg_security_tip": "This week's tip: hover over links before clicking and report anything unexpected "
                    "to the security team. Thanks for helping keep us safe.",
    "lg_holiday_notice": "The office will be closed over the holidays. Payroll and support schedules are "
                        "on the intranet. Enjoy the break!",
}

_ATTACH = {
    "xlsm": ("invoice.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12", 48210),
    "xlsx": ("q1_budget_draft.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 18422),
    "pdf": ("receipt.pdf", "application/pdf", 20110),
}


def _fill(text: str, *, name: str, user: str, order: int, amount: int, rng: random.Random) -> str:
    return text.format(
        name=name, user=user, order=order, amount=amount,
        urg=rng.choice(_URGENCY), cred=rng.choice(_CRED),
    )


def _build(scenario: tuple, subjects: dict, bodies: dict, label: Label, rng: random.Random) -> EmailMessage:
    tpl = scenario[0]
    sender, domain, display = scenario[1], scenario[2], scenario[3]
    url = scenario[4]
    att_kind = scenario[5] if label == Label.phishing else (scenario[5] if len(scenario) > 5 else None)
    auth = scenario[6] if label == Label.phishing else (AuthResult.passed, AuthResult.passed, AuthResult.passed)

    name = rng.choice(_FIRST)
    user = name.lower()
    order = rng.randint(100000, 999999)
    amount = rng.randint(50, 5000)

    subject = _fill(subjects[tpl], name=name, user=user, order=order, amount=amount, rng=rng)
    body = _fill(bodies[tpl], name=name, user=user, order=order, amount=amount, rng=rng)
    # A per-instance reference keeps instances unique (no exact duplicates) while the
    # shared scenario vocabulary still drives the features. Singleton ref tokens are
    # dropped by the vectorizer's min_df, so they do not leak identity into the model.
    body = f"{body}\n\nRef: {order}-{rng.randrange(16**6):06x}"
    attachments = []
    if att_kind in _ATTACH:
        fn, ct, sz = _ATTACH[att_kind]
        attachments = [AttachmentMeta(filename=fn, content_type=ct, size_bytes=sz)]

    return EmailMessage(
        template_id=tpl, label=label, received_time=_t(rng),
        subject=subject, body=body,
        sender=sender.format(user=user), sender_domain=domain,
        sender_display=display.format(name=name),
        urls=[url] if url else [],
        attachments=attachments,
        spf=auth[0], dkim=auth[1], dmarc=auth[2],
        recipient=rng.choice(_RECIPIENTS),
        src_ip=f"203.0.113.{rng.randint(1, 254)}" if label == Label.phishing else None,
    )


def generate_corpus(variant: str = "tuned", *, scale: float = 1.0, seed: int = 1337, cast: object = None) -> Dataset:
    """Generate a labelled synthetic corpus.

    When ``cast`` (a twin ``Cast``) is provided, recipients are drawn from the canonical
    digital-twin employee emails so phishing telemetry references the shared enterprise
    (twin-aware, ADR-0032). Default (None) preserves the original standalone behaviour.
    """
    global _RECIPIENTS
    cast_emails = getattr(cast, "emails", None) if cast is not None else None
    if cast_emails:
        saved = _RECIPIENTS
        try:
            _RECIPIENTS = list(cast_emails)
            return generate_corpus(variant, scale=scale, seed=seed)
        finally:
            _RECIPIENTS = saved
    rng = random.Random(seed)
    balanced = variant != "baseline"

    phish_per = max(2, int((10 if balanced else 2) * scale))
    legit_per = max(2, int((10 if balanced else 17) * scale))  # baseline -> legit-heavy imbalance

    messages: list[EmailMessage] = []
    mid = 0

    def emit(scenarios: list[tuple], subjects: dict, bodies: dict, label: Label, per: int) -> None:
        nonlocal mid
        for sc in scenarios:
            for _ in range(per):
                m = _build(sc, subjects, bodies, label, rng)
                mid += 1
                m.msg_id = f"{variant}-{mid:05d}"
                messages.append(m)

    emit(_PHISH_SCENARIOS, _PHISH_SUBJECTS, _PHISH_BODIES, Label.phishing, phish_per)
    emit(_LEGIT_SCENARIOS, _LEGIT_SUBJECTS, _LEGIT_BODIES, Label.legit, legit_per)

    # baseline: inject a few exact duplicates to exercise dedup + the quality finding.
    if not balanced and messages:
        for i in range(max(1, int(4 * scale))):
            mid += 1
            messages.append(messages[i].model_copy(update={"msg_id": f"{variant}-dup-{mid:05d}"}))

    rng.shuffle(messages)
    return Dataset(name=f"synthetic-phish-{variant}", variant=variant, messages=messages)
