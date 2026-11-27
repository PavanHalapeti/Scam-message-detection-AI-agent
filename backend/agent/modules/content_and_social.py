"""Modules E & F: Content Analyzer and Social Engineering Detector."""

from __future__ import annotations

import re
import time
from typing import Dict, List, Tuple

from ..models import EmailInput, EvidenceItem, ModuleOutcome


CONTENT_SCAM_PATTERNS: List[Tuple[str, str, str, str, int, str]] = [
    (
        "password_request",
        "Password Request",
        r"\b(confirm your password|enter your password|reset your password immediately|verify your password|password has expired|update your login credentials)\b",
        "Email requests password entry or credential re-verification",
        6,
        "Legitimate organizations do not ask you to verify or re-enter your password via an unsolicited email link.",
    ),
    (
        "otp_request",
        "OTP / 2FA Theft",
        r"\b(one[- ]time password|send.{0,15}otp|share.{0,15}verification code|reply with.{0,15}code|6[- ]digit code|2fa code|security pin)\b",
        "Email asks for an OTP, PIN, or two-factor authentication code",
        8,
        "Never share one-time passcodes (OTPs) or 2FA codes. Attackers use them to hijack accounts in real time.",
    ),
    (
        "banking_payment",
        "Banking & Payment Scam",
        r"\b(wire transfer|updated bank details|new routing number|iban change|remittance instruction|bank account suspended|card blocked|kyc update required|kyc expired)\b",
        "Email involves urgent banking, KYC, or wire-transfer instructions",
        6,
        "Unexpected requests to update KYC, unblock cards, or wire funds to new bank details are common financial scams.",
    ),
    (
        "fake_prize",
        "Fake Prize / Lottery",
        r"\b(congratulations.*won|claim your (?:cash )?prize|selected as a winner|lottery award|sweepstakes winner|gift voucher worth)\b",
        "Fake prize, giveaway, or lottery notification pattern",
        6,
        "Unsolicited prize or lottery notifications are designed to collect personal data or advance fees.",
    ),
    (
        "refund_scam",
        "Refund Scam",
        r"\b(claim your refund|pending tax refund|overpayment refund|auto-renewal charged \$?\d{2,4}|cancel subscription within 24 hours)\b",
        "Refund or fake auto-renewal billing lure detected",
        5,
        "Scammers send fake refund notices or alarming renewal charges to push victims into calling fake support numbers or clicking phishing links.",
    ),
    (
        "job_scam",
        "Job Offer Scam",
        r"\b(part[- ]time remote offer|earn \$?\d{3,4}\s*(?:per|a)\s*(?:day|week)|hiring immediately.*no interview|payroll check deposit|mystery shopper)\b",
        "Suspicious unsolicited job or easy-income offer pattern",
        5,
        "Unsolicited high-paying remote job offers without interviews are frequently used in advance-fee or check-fraud scams.",
    ),
    (
        "delivery_scam",
        "Delivery / Parcel Scam",
        r"\b(parcel held at customs|delivery attempt failed|pay customs fee|redelivery fee|package could not be delivered|incomplete shipping address)\b",
        "Parcel delivery failure or customs fee lure detected",
        5,
        "Fake delivery alerts pressure recipients into paying small 'redelivery' fees to steal credit card numbers.",
    ),
    (
        "account_verification",
        "Account Verification Scam",
        r"\b(account (?:will be |has been )?(?:suspended|locked|restricted|deactivated|terminated)|verify your account|unusual sign[- ]in activity|confirm your identity)\b",
        "Account suspension or mandatory verification lure detected",
        6,
        "Threatening account lockout to force immediate sign-in is the most common phishing tactic.",
    ),
    (
        "fake_invoice",
        "Fake Invoice / BEC",
        r"\b(overdue invoice|attached invoice|outstanding balance due today|remit payment immediately|invoice #?\d{4,}|payment past due)\b",
        "Urgent invoice or payment-due notice detected",
        4,
        "Attackers attach spoofed invoices to trick finance teams or individuals into paying fraudulent accounts or opening malware.",
    ),
    (
        "confidential_harvest",
        "Confidential Data Request",
        r"\b(social security number|ssn|aadhaar|pan number|passport scan|cvv|credit card number|mother'?s maiden name|tax id)\b",
        "Email requests sensitive personal or financial identification data",
        7,
        "Requests for government IDs, SSNs, or card CVV numbers over email are strong indicators of identity theft.",
    ),
]


SOCIAL_ENGINEERING_PATTERNS: List[Tuple[str, str, str, str, int, str]] = [
    (
        "artificial_urgency",
        "Artificial Urgency",
        r"\b(within 24 hours|within 12 hours|within 2 hours|act now|immediate action required|urgent response required|final notice|last warning|expires today|immediately to avoid)\b",
        "Artificial urgency pressures rapid action without verification",
        5,
        "Scammers create tight artificial deadlines so you react emotionally before checking whether the message is real.",
    ),
    (
        "fear_threat",
        "Fear & Intimidation",
        r"\b(legal action|arrest warrant|permanent(?:ly)? (?:deleted|closed|banned)|account termination|penalty fee|reported to authorities|service disconnected)\b",
        "Fear-based or threatening language detected",
        5,
        "Threats of legal penalties, permanent closure, or fines are used to induce panic.",
    ),
    (
        "authority_impersonation",
        "Authority Impersonation",
        r"\b(from the desk of the ceo|chief executive|compliance officer|it security team|fraud prevention department|federal tax|security operations|human resources director)\b",
        "Claims organizational or institutional authority",
        4,
        "Impersonating executives, IT security, or government officials increases victim compliance.",
    ),
    (
        "financial_pressure",
        "Financial Pressure",
        r"\b(unauthorized transaction of|charged \$?\d{2,5}|late penalty|frozen funds|transfer before close of business|urgent payment)\b",
        "Financial pressure or alarming monetary claim detected",
        4,
        "Claiming an unexpected large charge or frozen funds triggers urgent action.",
    ),
    (
        "secrecy_request",
        "Secrecy / Isolation",
        r"\b(keep this strictly confidential|do not discuss with anyone|handle discreetly|don't tell|between us only|confidential task)\b",
        "Secrecy request attempts to bypass colleague verification",
        5,
        "Asking you to keep a request secret is a hallmark of Business Email Compromise (BEC) scams so nobody spots the fraud.",
    ),
    (
        "emotional_manipulation",
        "Emotional Manipulation",
        r"\b(i am currently in a meeting.*can't talk|stuck abroad|stranded|need a quick favor|help me urgently|kindly do the needful immediately)\b",
        "Emotional or crisis-based manipulation phrasing detected",
        4,
        "Attackers fabricate personal crises or 'busy in a meeting' excuses so you don't call to verify.",
    ),
]


def _strip_html(html: str) -> str:
    if not html:
        return ""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def analyze_content(email_data: EmailInput) -> ModuleOutcome:
    """Module E: Content Analyzer."""
    started = time.perf_counter()
    body = email_data.body_text or _strip_html(email_data.body_html)
    combined = f"{email_data.subject}\n{body}"

    evidence: List[EvidenceItem] = []
    matched_categories: List[str] = []

    for key, label, pattern, title, pts, beginner_note in CONTENT_SCAM_PATTERNS:
        match = re.search(pattern, combined, flags=re.IGNORECASE)
        if match:
            matched_categories.append(label)
            snippet = match.group(0)[:70]
            evidence.append(
                EvidenceItem(
                    id=f"content-{key}",
                    dedup_key=f"content:{key}",
                    module="content_analyzer",
                    category="social_engineering",
                    title=title,
                    severity="high" if pts >= 6 else "medium",
                    points=pts,
                    status="detected",
                    beginner_explanation=beginner_note,
                    technical_detail=f"Content rule '{label}' matched phrase: \"{snippet}\".",
                    indicator=snippet,
                )
            )

    return ModuleOutcome(
        module_name="content_analyzer",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "matched_scam_categories": matched_categories,
            "body_length": len(body),
        },
    )


def analyze_social_engineering(email_data: EmailInput) -> ModuleOutcome:
    """Module F: Social Engineering Detector."""
    started = time.perf_counter()
    body = email_data.body_text or _strip_html(email_data.body_html)
    combined = f"{email_data.subject}\n{body}"

    evidence: List[EvidenceItem] = []
    tactics: List[str] = []

    for key, tactic_name, pattern, title, pts, beginner_note in SOCIAL_ENGINEERING_PATTERNS:
        match = re.search(pattern, combined, flags=re.IGNORECASE)
        if match:
            tactics.append(tactic_name)
            snippet = match.group(0)[:70]
            evidence.append(
                EvidenceItem(
                    id=f"se-{key}",
                    dedup_key=f"social_engineering:{key}",
                    module="social_engineering_detector",
                    category="social_engineering",
                    title=title,
                    severity="medium" if pts >= 5 else "low",
                    points=pts,
                    status="detected",
                    beginner_explanation=beginner_note,
                    technical_detail=f"Social engineering tactic '{tactic_name}' matched token: \"{snippet}\".",
                    indicator=snippet,
                )
            )

    # Multi-tactic compound pressure (e.g., urgency + fear + secrecy)
    if len(tactics) >= 3:
        evidence.append(
            EvidenceItem(
                id="se-compound-pressure",
                dedup_key="social_engineering:compound_tactics",
                module="social_engineering_detector",
                category="social_engineering",
                title="Multiple coordinated psychological manipulation tactics combined",
                severity="high",
                points=4,
                status="detected",
                beginner_explanation=f"This message stacks {len(tactics)} pressure tactics ({', '.join(tactics[:3])}) to rush your decision.",
                technical_detail=f"Compound social engineering cluster: {', '.join(tactics)}.",
                indicator=", ".join(tactics),
            )
        )

    return ModuleOutcome(
        module_name="social_engineering_detector",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "detected_tactics": tactics,
        },
    )
