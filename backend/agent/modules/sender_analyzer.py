"""Module A: Sender Analyzer."""

from __future__ import annotations

import re
import time
from typing import List, Tuple

from ..brand_library import BRAND_LIBRARY, FREE_WEBMAIL_DOMAINS, SUSPICIOUS_TLDS
from ..models import EmailInput, EvidenceItem, ModuleOutcome


def extract_email_parts(address: str) -> Tuple[str, str]:
    addr = (address or "").strip().lower()
    match = re.search(r"([a-z0-9._%+\-]+)@([a-z0-9.\-]+\.[a-z]{2,})", addr)
    if not match:
        return "", ""
    return match.group(1), match.group(2)


def get_registrable_domain(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes (.co.uk, .co.in, .ac.uk, .gov.in, .com.au)
    if parts[-1] in {"uk", "in", "au", "jp", "nz", "za", "br"} and parts[-2] in {"co", "ac", "gov", "org", "com", "net"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_sender(email_data: EmailInput) -> ModuleOutcome:
    started = time.perf_counter()
    evidence: List[EvidenceItem] = []

    local_part, sender_domain = extract_email_parts(email_data.sender)
    sender_root = get_registrable_domain(sender_domain)
    display_name = (email_data.sender_display_name or "").strip()
    display_lower = display_name.lower()

    if not sender_domain:
        evidence.append(
            EvidenceItem(
                id="sender-malformed",
                dedup_key="sender:malformed_address",
                module="sender_analyzer",
                category="sender_domain",
                title="Malformed or missing sender email address",
                severity="medium",
                points=6,
                status="detected",
                beginner_explanation="The sender address does not follow a standard email format, which can indicate spoofing or malformed headers.",
                technical_detail=f"Raw From value '{email_data.sender}' could not be parsed into local@domain.",
                indicator=email_data.sender,
            )
        )
        return ModuleOutcome(
            module_name="sender_analyzer",
            status="partial",
            duration_ms=(time.perf_counter() - started) * 1000,
            evidence=evidence,
            metadata={"sender_domain": "", "sender_root": "", "display_name": display_name},
        )

    # 1. Reply-To mismatch check
    reply_local, reply_domain = extract_email_parts(email_data.reply_to)
    reply_root = get_registrable_domain(reply_domain) if reply_domain else ""
    reply_to_mismatch = False
    if reply_root and reply_root != sender_root:
        reply_to_mismatch = True
        is_free_reply = reply_root in FREE_WEBMAIL_DOMAINS
        pts = 9 if is_free_reply else 6
        evidence.append(
            EvidenceItem(
                id="sender-reply-to-mismatch",
                dedup_key=f"sender:reply_to_mismatch:{reply_root}",
                module="sender_analyzer",
                category="sender_domain",
                title="Reply-To address routes responses to a different domain",
                severity="high" if is_free_reply else "medium",
                points=pts,
                status="detected",
                beginner_explanation=(
                    f"If you reply to this email, your response goes to '{email_data.reply_to}' instead of the displayed sender domain ({sender_root})."
                ),
                technical_detail=(
                    f"From domain '{sender_root}' differs from Reply-To domain '{reply_root}'"
                    + (" (free webmail redirection)." if is_free_reply else ".")
                ),
                indicator=f"{sender_domain} -> {reply_domain}",
            )
        )

    # 2. Display-name email address spoofing (display name contains another email address)
    embedded_emails = re.findall(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", display_lower)
    for emb in embedded_emails:
        _, emb_domain = extract_email_parts(emb)
        if emb_domain and get_registrable_domain(emb_domain) != sender_root:
            evidence.append(
                EvidenceItem(
                    id="sender-display-embedded-email",
                    dedup_key=f"sender:display_spoof_email:{emb_domain}",
                    module="sender_analyzer",
                    category="sender_domain",
                    title="Display name conceals a different actual sender address",
                    severity="high",
                    points=12,
                    status="detected",
                    beginner_explanation=(
                        f"The sender's display name shows '{emb}', but the email was actually sent from '{email_data.sender}'."
                    ),
                    technical_detail=f"Display-name spoofing: embedded address '{emb}' conflicts with envelope From '{email_data.sender}'.",
                    indicator=f"{emb} != {email_data.sender}",
                )
            )
            break

    # 3. Free webmail sender impersonating a known brand or institutional role
    if sender_root in FREE_WEBMAIL_DOMAINS:
        impersonated_brand = None
        for brand in BRAND_LIBRARY:
            if any(kw in display_lower for kw in brand["keywords"]) or brand["name"].lower() in display_lower:
                if not any(sender_root == od or sender_domain.endswith(od) for od in brand["official_domains"]):
                    impersonated_brand = brand["name"]
                    break
        if impersonated_brand:
            evidence.append(
                EvidenceItem(
                    id="sender-freemail-brand",
                    dedup_key=f"brand:impersonation:{impersonated_brand.lower()}",
                    module="sender_analyzer",
                    category="brand_impersonation",
                    title=f"Free webmail account claiming to represent {impersonated_brand}",
                    severity="high",
                    points=9,
                    status="detected",
                    beginner_explanation=(
                        f"The sender claims to be {impersonated_brand}, yet uses a free personal email provider ({sender_root})."
                    ),
                    technical_detail=f"Display name '{display_name}' references '{impersonated_brand}' while sender domain is free webmail '{sender_root}'.",
                    indicator=f"{display_name} <{email_data.sender}>",
                )
            )
        elif re.search(r"\b(billing|security|support|helpdesk|payroll|hr department|ceo|admin|compliance|verification)\b", display_lower):
            evidence.append(
                EvidenceItem(
                    id="sender-freemail-authority",
                    dedup_key="sender:freemail_corporate_role",
                    module="sender_analyzer",
                    category="sender_domain",
                    title="Official-sounding corporate role sent from a free webmail address",
                    severity="medium",
                    points=6,
                    status="detected",
                    beginner_explanation=(
                        f"An official support, security, or billing team typically sends from a company domain rather than '{sender_root}'."
                    ),
                    technical_detail=f"Display name '{display_name}' asserts corporate authority over free webmail '{sender_root}'.",
                    indicator=f"{display_name} <{email_data.sender}>",
                )
            )

    # 4. Suspicious TLD on sender domain
    tld = sender_domain.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        evidence.append(
            EvidenceItem(
                id="sender-suspicious-tld",
                dedup_key=f"domain:suspicious_tld:{sender_root}",
                module="sender_analyzer",
                category="sender_domain",
                title=f"Sender uses a high-abuse top-level domain (.{tld})",
                severity="medium",
                points=6,
                status="detected",
                beginner_explanation=(
                    f"The sender domain ends in '.{tld}', which is frequently associated with bulk phishing and disposable campaigns."
                ),
                technical_detail=f"Sender domain '{sender_domain}' uses TLD '.{tld}' present on high-risk TLD watchlist.",
                indicator=sender_domain,
            )
        )

    # 5. Suspicious sender local-part / excessive hyphens or digits
    digit_ratio = sum(ch.isdigit() for ch in local_part) / max(1, len(local_part))
    if (len(local_part) >= 12 and digit_ratio >= 0.45) or sender_domain.count("-") >= 3:
        evidence.append(
            EvidenceItem(
                id="sender-suspicious-pattern",
                dedup_key=f"sender:algorithmic_pattern:{sender_domain}",
                module="sender_analyzer",
                category="sender_domain",
                title="Automated or obfuscated sender address pattern",
                severity="low",
                points=4,
                status="detected",
                beginner_explanation="The sender address contains an unusual number of random digits or hyphens commonly seen in disposable accounts.",
                technical_detail=f"Local-part digit ratio={digit_ratio:.2f}, domain hyphen count={sender_domain.count('-')}.",
                indicator=email_data.sender,
            )
        )

    # 6. Return-Path mismatch check (if present in headers)
    return_path = email_data.headers.get("return-path", "")
    _, rp_domain = extract_email_parts(return_path)
    rp_root = get_registrable_domain(rp_domain) if rp_domain else ""
    return_path_mismatch = False
    if rp_root and rp_root != sender_root:
        # Ignore well-known ESP bounce domains only if SPF/DKIM pass (noted technically)
        known_esp = any(esp in rp_root for esp in ("sendgrid.net", "amazonses.com", "mailgun.org", "mcsv.net", "sparkpostmail.com"))
        if not known_esp:
            return_path_mismatch = True
            evidence.append(
                EvidenceItem(
                    id="sender-return-path-mismatch",
                    dedup_key=f"header:return_path_mismatch:{rp_root}",
                    module="sender_analyzer",
                    category="sender_domain",
                    title="Envelope Return-Path domain differs from visible From domain",
                    severity="medium",
                    points=5,
                    status="detected",
                    beginner_explanation=(
                        f"The technical bounce address ({rp_root}) does not match the visible sender domain ({sender_root})."
                    ),
                    technical_detail=f"Return-Path '{rp_domain}' misaligned with header From '{sender_domain}'.",
                    indicator=f"Return-Path: {rp_domain}",
                )
            )

    return ModuleOutcome(
        module_name="sender_analyzer",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "sender_email": email_data.sender,
            "sender_domain": sender_domain,
            "sender_root": sender_root,
            "display_name": display_name,
            "reply_to": email_data.reply_to,
            "reply_to_mismatch": reply_to_mismatch,
            "return_path_mismatch": return_path_mismatch,
            "is_free_webmail": sender_root in FREE_WEBMAIL_DOMAINS,
        },
    )
