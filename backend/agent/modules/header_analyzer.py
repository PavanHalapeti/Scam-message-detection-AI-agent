"""Module B: Email Header & Authentication Analyzer (SPF, DKIM, DMARC, Routing).

Critically distinguishes FAILED authentication checks from UNAVAILABLE / MISSING
authentication headers so missing telemetry is NEVER treated as proof of fraud.
"""

from __future__ import annotations

import re
import time
from typing import Dict, List

from ..models import AuthCheckResult, EmailInput, EvidenceItem, ModuleOutcome


def _extract_auth_status(auth_results: str, received_spf: str, mechanism: str, headers: Dict[str, str]) -> AuthCheckResult:
    mech_lower = mechanism.lower()
    combined = auth_results.lower()

    pattern = rf"\b{mech_lower}\s*=\s*(pass|fail|softfail|hardfail|temperror|permerror|neutral|none|bestguesspass)\b"
    match = re.search(pattern, combined)

    if not match and mech_lower == "spf" and received_spf:
        spf_match = re.search(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", received_spf.lower())
        if spf_match:
            match = spf_match

    if match:
        raw_status = match.group(1)
        if raw_status in {"pass", "bestguesspass"}:
            return AuthCheckResult(
                mechanism=mechanism,
                status="pass",
                detail=f"{mechanism} check passed in Authentication-Results header.",
                beginner_note=f"{mechanism} verified that the sending server is authorized.",
            )
        if raw_status in {"fail", "hardfail", "permerror"}:
            return AuthCheckResult(
                mechanism=mechanism,
                status="fail",
                detail=f"{mechanism} explicitly returned '{raw_status}'.",
                beginner_note=f"{mechanism} failed: the sending server was not authorized by the domain owner.",
            )
        if raw_status == "softfail":
            return AuthCheckResult(
                mechanism=mechanism,
                status="softfail",
                detail=f"{mechanism} returned 'softfail' (sender not explicitly authorized).",
                beginner_note=f"{mechanism} returned a soft failure, meaning the sender server is questionable.",
            )
        if raw_status == "neutral":
            return AuthCheckResult(
                mechanism=mechanism,
                status="neutral",
                detail=f"{mechanism} returned 'neutral' (domain makes no assertion).",
                beginner_note=f"{mechanism} neither approved nor rejected this sender.",
            )
        return AuthCheckResult(
            mechanism=mechanism,
            status="none",
            detail=f"{mechanism} returned '{raw_status}' (no policy or signature present).",
            beginner_note=f"No {mechanism} record was published or signed; this alone does not prove an attack.",
        )

    # Check if DKIM-Signature header exists even when Authentication-Results is missing
    if mech_lower == "dkim" and headers.get("dkim-signature"):
        return AuthCheckResult(
            mechanism="DKIM",
            status="unavailable",
            detail="DKIM-Signature header is present, but no receiving-server Authentication-Results verification was included.",
            beginner_note="A digital signature header is present, but verification results were unavailable in the message headers.",
        )

    return AuthCheckResult(
        mechanism=mechanism,
        status="unavailable",
        detail=f"No {mechanism} result found in message headers (header unavailable, not a failed check).",
        beginner_note=f"{mechanism} information was not available in the provided headers. Missing headers do not prove fraud.",
    )


def analyze_headers(email_data: EmailInput) -> ModuleOutcome:
    started = time.perf_counter()
    headers = {k.lower(): v for k, v in email_data.headers.items()}
    evidence: List[EvidenceItem] = []

    auth_results = headers.get("authentication-results", "") or headers.get("arc-authentication-results", "")
    received_spf = headers.get("received-spf", "")

    spf = _extract_auth_status(auth_results, received_spf, "SPF", headers)
    dkim = _extract_auth_status(auth_results, received_spf, "DKIM", headers)
    dmarc = _extract_auth_status(auth_results, received_spf, "DMARC", headers)

    checks = [spf, dkim, dmarc]
    unavailable_count = sum(1 for c in checks if c.status == "unavailable")

    # Score explicit failures ONLY — never penalize unavailable headers as proof of attack!
    if spf.status == "fail":
        evidence.append(
            EvidenceItem(
                id="auth-spf-fail",
                dedup_key="auth:spf_fail",
                module="header_analyzer",
                category="auth_headers",
                title="SPF authentication failed",
                severity="high",
                points=8,
                status="failed_check",
                beginner_explanation="The server that sent this email is not listed as an approved sender for the claimed domain.",
                technical_detail=f"SPF status=fail. Raw header snippet: {auth_results[:180] or received_spf[:180]}",
                indicator="SPF=fail",
            )
        )
    elif spf.status == "softfail":
        evidence.append(
            EvidenceItem(
                id="auth-spf-softfail",
                dedup_key="auth:spf_softfail",
                module="header_analyzer",
                category="auth_headers",
                title="SPF authentication soft-failed",
                severity="medium",
                points=4,
                status="failed_check",
                beginner_explanation="The sending server is not clearly authorized to send mail on behalf of this domain.",
                technical_detail=f"SPF status=softfail. Raw header snippet: {auth_results[:180] or received_spf[:180]}",
                indicator="SPF=softfail",
            )
        )

    if dkim.status == "fail":
        evidence.append(
            EvidenceItem(
                id="auth-dkim-fail",
                dedup_key="auth:dkim_fail",
                module="header_analyzer",
                category="auth_headers",
                title="DKIM cryptographic signature failed",
                severity="high",
                points=8,
                status="failed_check",
                beginner_explanation="The email's digital signature could not be verified, meaning the sender or message content may have been tampered with.",
                technical_detail=f"DKIM status=fail in Authentication-Results.",
                indicator="DKIM=fail",
            )
        )

    if dmarc.status == "fail":
        evidence.append(
            EvidenceItem(
                id="auth-dmarc-fail",
                dedup_key="auth:dmarc_fail",
                module="header_analyzer",
                category="auth_headers",
                title="DMARC alignment and domain policy failed",
                severity="high",
                points=9,
                status="failed_check",
                beginner_explanation="This email failed the domain owner's anti-spoofing policy (DMARC), strongly suggesting sender impersonation.",
                technical_detail="DMARC status=fail; neither SPF nor DKIM aligned with the header From domain.",
                indicator="DMARC=fail",
            )
        )

    # Record informational / unavailable checks transparently (0 points!)
    if unavailable_count == 3:
        evidence.append(
            EvidenceItem(
                id="auth-headers-unavailable",
                dedup_key="auth:headers_unavailable",
                module="header_analyzer",
                category="auth_headers",
                title="Email authentication headers unavailable (0 points added)",
                severity="info",
                points=0,
                status="unavailable",
                beginner_explanation="SPF, DKIM, and DMARC headers were not included in this message copy. Missing authentication info reduces scan coverage but is not treated as proof of fraud.",
                technical_detail="Authentication-Results and Received-SPF headers absent; authentication scoring skipped without penalty.",
                indicator="Auth headers unavailable",
            )
        )

    # Routing hop inspection & header anomalies
    received_header = headers.get("received", "")
    received_hops = [h.strip() for h in received_header.split("\n") if h.strip()] if received_header else []
    suspicious_mailer = headers.get("x-mailer", "") or headers.get("user-agent", "")
    if re.search(r"(phpmailer|leaf\s*php|sendblaster|massmail|anonymous)", suspicious_mailer, re.IGNORECASE):
        evidence.append(
            EvidenceItem(
                id="header-suspicious-mailer",
                dedup_key="header:suspicious_x_mailer",
                module="header_analyzer",
                category="auth_headers",
                title="Email generated by bulk/scripted mailing software",
                severity="low",
                points=3,
                status="detected",
                beginner_explanation="Technical headers indicate this email was sent using a script or mass-mailer commonly abused in phishing.",
                technical_detail=f"X-Mailer/User-Agent header matched suspicious pattern: '{suspicious_mailer[:80]}'.",
                indicator=suspicious_mailer[:60],
            )
        )

    # Check if Message-ID domain wildly mismatches corporate From domain without ESP markers
    message_id_hdr = headers.get("message-id", "")
    if message_id_hdr and "@" not in message_id_hdr:
        evidence.append(
            EvidenceItem(
                id="header-malformed-msgid",
                dedup_key="header:malformed_message_id",
                module="header_analyzer",
                category="auth_headers",
                title="Malformed Message-ID header",
                severity="low",
                points=2,
                status="detected",
                beginner_explanation="A technical tracking header (Message-ID) is improperly formatted, which sometimes occurs in forged emails.",
                technical_detail=f"Non-RFC-5322 Message-ID value: '{message_id_hdr[:80]}'.",
                indicator=message_id_hdr[:60],
            )
        )

    # Curate selected forensic headers (never dumping huge binary blobs)
    selected_header_keys = [
        "from", "to", "reply-to", "return-path", "subject", "date",
        "message-id", "authentication-results", "received-spf",
        "dkim-signature", "x-mailer", "x-originating-ip", "received",
    ]
    forensic_headers = {
        k: headers[k][:600] for k in selected_header_keys if k in headers and headers[k]
    }

    status = "unavailable" if unavailable_count == 3 and not forensic_headers else ("partial" if unavailable_count > 0 else "completed")

    return ModuleOutcome(
        module_name="header_analyzer",
        status=status,
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "auth_checks": [c.to_dict() for c in checks],
            "spf": spf.status,
            "dkim": dkim.status,
            "dmarc": dmarc.status,
            "hop_count": len(received_hops),
            "selected_headers": forensic_headers,
        },
    )
