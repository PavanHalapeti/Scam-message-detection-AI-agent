"""Modules H & I: Metadata-only Attachment Analyzer & Isolated QR Phishing Detector.

SECURITY GUARANTEE:
Attachments are NEVER executed, actively rendered, or auto-downloaded.
All checks inspect filename, extension, MIME metadata, and text/HTML cues only.
"""

from __future__ import annotations

import os
import re
import time
from typing import Dict, List

from ..models import AttachmentFinding, EmailInput, EvidenceItem, ModuleOutcome, QrFinding
from .url_analyzer import analyze_single_url, defang_url


CRITICAL_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".ps1", ".hta", ".msi", ".jar", ".lnk", ".iso", ".img", ".vhd",
}

HIGH_RISK_DOC_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".xlam", ".dotm", ".html", ".htm", ".svg", ".one",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".gz", ".tar", ".cab",
}

BENIGN_DOC_EXTENSIONS = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".csv", ".png", ".jpg", ".jpeg",
}

EXPECTED_MIME_PREFIXES: Dict[str, List[str]] = {
    ".pdf": ["application/pdf"],
    ".png": ["image/png"],
    ".jpg": ["image/jpeg"],
    ".jpeg": ["image/jpeg"],
    ".docx": ["application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"],
    ".xlsx": ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"],
    ".txt": ["text/plain"],
}

SUSPICIOUS_FILENAME_PATTERNS = re.compile(
    r"(invoice|remittance|payment_receipt|scanned_doc|voicemail|efax|e-fax|wire_confirm|urgent_doc|tax_form|shipping_label|payroll|salary_bonus)",
    re.IGNORECASE,
)


def analyze_attachments(email_data: EmailInput) -> ModuleOutcome:
    """Module H: Attachment Analyzer (strictly metadata-only)."""
    started = time.perf_counter()
    findings: List[AttachmentFinding] = []
    evidence: List[EvidenceItem] = []

    for att in email_data.attachments:
        fname = (att.filename or "unnamed").strip()
        lower_name = fname.lower()
        mime = (att.mime_type or "application/octet-stream").lower()

        # Detect extensions & double extensions (e.g. invoice.pdf.exe, statement.docx.html)
        parts = [p for p in lower_name.split(".") if p]
        final_ext = f".{parts[-1]}" if len(parts) >= 2 else ""
        prev_ext = f".{parts[-2]}" if len(parts) >= 3 else ""

        double_ext = False
        if len(parts) >= 3 and prev_ext in BENIGN_DOC_EXTENSIONS and (
            final_ext in CRITICAL_EXTENSIONS or final_ext in HIGH_RISK_DOC_EXTENSIONS or final_ext in ARCHIVE_EXTENSIONS
        ):
            double_ext = True

        mime_mismatch = False
        if final_ext in EXPECTED_MIME_PREFIXES:
            allowed = EXPECTED_MIME_PREFIXES[final_ext]
            if mime and mime != "application/octet-stream" and not any(mime.startswith(m) for m in allowed):
                mime_mismatch = True

        warnings: List[str] = []
        risk_pts = 0

        if double_ext:
            risk_pts += 10
            warnings.append(f"Double extension spoofing detected ({prev_ext}{final_ext}).")
            evidence.append(
                EvidenceItem(
                    id=f"att-double-ext-{lower_name[:24]}",
                    dedup_key=f"attachment:double_ext:{lower_name}",
                    module="attachment_analyzer",
                    category="attachments_qr",
                    title=f"Disguised double-extension attachment ({fname})",
                    severity="critical",
                    points=10,
                    status="detected",
                    beginner_explanation=(
                        f"The file '{fname}' disguises an executable or script ({final_ext}) behind a safe-looking document extension ({prev_ext}). Do not open it."
                    ),
                    technical_detail=f"Double extension '{prev_ext}{final_ext}' with MIME '{mime}'. Metadata inspected without download.",
                    indicator=fname,
                )
            )
        elif final_ext in CRITICAL_EXTENSIONS:
            risk_pts += 10
            warnings.append(f"High-risk executable or script file extension ({final_ext}).")
            evidence.append(
                EvidenceItem(
                    id=f"att-exec-{lower_name[:24]}",
                    dedup_key=f"attachment:critical_ext:{lower_name}",
                    module="attachment_analyzer",
                    category="attachments_qr",
                    title=f"Executable or script attachment detected ({fname})",
                    severity="critical",
                    points=10,
                    status="detected",
                    beginner_explanation=(
                        f"Attachment '{fname}' is a program or script file ({final_ext}) that can install malware if opened."
                    ),
                    technical_detail=f"Executable/script extension '{final_ext}' (MIME: {mime}, size: {att.size_bytes}B).",
                    indicator=fname,
                )
            )
        elif final_ext in HIGH_RISK_DOC_EXTENSIONS:
            risk_pts += 7
            warnings.append(f"Macro-enabled document or active HTML/SVG phishing attachment ({final_ext}).")
            evidence.append(
                EvidenceItem(
                    id=f"att-macro-html-{lower_name[:24]}",
                    dedup_key=f"attachment:macro_or_html:{lower_name}",
                    module="attachment_analyzer",
                    category="attachments_qr",
                    title=f"Active HTML or macro-enabled attachment ({fname})",
                    severity="high",
                    points=7,
                    status="detected",
                    beginner_explanation=(
                        f"File '{fname}' uses '{final_ext}', commonly abused for offline fake login forms or malicious macros."
                    ),
                    technical_detail=f"High-risk active/macro format '{final_ext}' (MIME: {mime}).",
                    indicator=fname,
                )
            )
        elif final_ext in ARCHIVE_EXTENSIONS:
            risk_pts += 4
            warnings.append(f"Compressed archive ({final_ext}) can conceal malicious payloads from mail gateways.")
            evidence.append(
                EvidenceItem(
                    id=f"att-archive-{lower_name[:24]}",
                    dedup_key=f"attachment:archive:{lower_name}",
                    module="attachment_analyzer",
                    category="attachments_qr",
                    title=f"Compressed archive attachment ({fname})",
                    severity="medium",
                    points=4,
                    status="detected",
                    beginner_explanation=(
                        f"Archive files like '{fname}' are frequently used to hide dangerous attachments from basic spam filters."
                    ),
                    technical_detail=f"Archive extension '{final_ext}' (MIME: {mime}).",
                    indicator=fname,
                )
            )

        if mime_mismatch:
            risk_pts += 5
            warnings.append(f"Declared MIME type '{mime}' conflicts with extension '{final_ext}'.")
            evidence.append(
                EvidenceItem(
                    id=f"att-mime-mismatch-{lower_name[:24]}",
                    dedup_key=f"attachment:mime_mismatch:{lower_name}",
                    module="attachment_analyzer",
                    category="attachments_qr",
                    title=f"Attachment MIME type mismatch ({fname})",
                    severity="high",
                    points=5,
                    status="detected",
                    beginner_explanation=(
                        f"The file '{fname}' claims to be one file type by its name, but its technical header indicates a different format."
                    ),
                    technical_detail=f"Extension '{final_ext}' conflicts with declared MIME '{mime}'.",
                    indicator=f"{fname} ({mime})",
                )
            )

        if SUSPICIOUS_FILENAME_PATTERNS.search(fname) and (final_ext not in {".png", ".jpg", ".jpeg"}):
            risk_pts += 2
            warnings.append("Filename matches common phishing lure naming convention.")
            if risk_pts <= 4:
                evidence.append(
                    EvidenceItem(
                        id=f"att-lure-name-{lower_name[:24]}",
                        dedup_key=f"attachment:lure_name:{lower_name}",
                        module="attachment_analyzer",
                        category="attachments_qr",
                        title=f"Phishing lure attachment naming pattern ({fname})",
                        severity="low",
                        points=3,
                        status="detected",
                        beginner_explanation=(
                            f"Attackers frequently name malicious attachments with urgent business words like '{fname}' to entice clicks."
                        ),
                        technical_detail=f"Filename '{fname}' matched suspicious lure pattern.",
                        indicator=fname,
                    )
                )

        level = "High" if risk_pts >= 9 else ("Suspicious" if risk_pts >= 5 else ("Caution" if risk_pts >= 2 else "Low"))
        findings.append(
            AttachmentFinding(
                filename=fname,
                mime_type=mime,
                size_bytes=att.size_bytes,
                extension=final_ext or "(none)",
                double_extension=double_ext,
                mime_mismatch=mime_mismatch,
                risk_level=level,
                warnings=warnings,
            )
        )

    return ModuleOutcome(
        module_name="attachment_analyzer",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "attachment_count": len(findings),
            "attachments": [f.to_dict() for f in findings],
            "safety_note": "Metadata-only inspection; attachments are never executed, rendered, or automatically downloaded.",
        },
    )


QR_TEXT_PATTERN = re.compile(
    r"\b(scan (?:the |this )?qr ?code|use your (?:phone|mobile) camera|qr authentication|mfa qr|2fa qr|scan below to verify)\b",
    re.IGNORECASE,
)

QR_IMAGE_HINT_PATTERN = re.compile(
    r"(qr[-_ ]?code|qrcode|mfa[-_]?qr|auth[-_]?qr|scan[-_]?code|2fa[-_]?code)",
    re.IGNORECASE,
)


def analyze_qr_phishing(email_data: EmailInput) -> ModuleOutcome:
    """Module I: QR Phishing ('Quishing') Detector."""
    started = time.perf_counter()
    evidence: List[EvidenceItem] = []
    qr_findings: List[QrFinding] = []

    combined_text = f"{email_data.subject}\n{email_data.body_text}\n{email_data.body_html}"
    has_qr_lure_text = bool(QR_TEXT_PATTERN.search(combined_text))
    has_qr_img_tag = bool(re.search(r"<img[^>]+(?:qr|qrcode|data:image/png;base64|cid:)[^>]*>", email_data.body_html or "", re.IGNORECASE))
    qr_attachments = [
        att.filename for att in email_data.attachments
        if QR_IMAGE_HINT_PATTERN.search(att.filename or "") or (att.mime_type.startswith("image/") and has_qr_lure_text)
    ]

    # 1. Inspect any safely decoded isolated QR payloads
    for payload in email_data.qr_payloads:
        if payload.lower().startswith(("http://", "https://")):
            url_finding, _ = analyze_single_url(payload, "[QR Code Destination]")
            qr_findings.append(
                QrFinding(
                    detected=True,
                    source_hint="Isolated QR Payload Decoder",
                    decoded_payload=payload[:120],
                    defanged_destination=defang_url(payload),
                    risk_level=url_finding.risk_level,
                    explanation=(
                        f"Decoded QR code points to {url_finding.destination_domain}. "
                        + ("; ".join(url_finding.findings) if url_finding.findings else "Inspect destination carefully before scanning on a phone.")
                    ),
                )
            )
            if url_finding.risk_level in {"High", "Suspicious"}:
                evidence.append(
                    EvidenceItem(
                        id="qr-malicious-destination",
                        dedup_key=f"qr:suspicious_dest:{url_finding.destination_domain}",
                        module="qr_phishing_detector",
                        category="attachments_qr",
                        title="QR code directs to a suspicious external destination",
                        severity="critical" if url_finding.risk_level == "High" else "high",
                        points=9 if url_finding.risk_level == "High" else 6,
                        status="detected",
                        beginner_explanation=(
                            f"This email embeds a QR code that opens '{url_finding.destination_domain}'. Attackers use QR codes ('quishing') to move victims onto mobile devices outside email link protection."
                        ),
                        technical_detail=f"Decoded QR destination '{defang_url(payload)}' flagged: {', '.join(url_finding.findings)}",
                        indicator=defang_url(payload),
                    )
                )

    # 2. Structural/behavioral QR phishing indicators (when image decoding unavailable or image is inline)
    if (has_qr_lure_text and (has_qr_img_tag or qr_attachments)) or (qr_attachments and any("qr" in a.lower() for a in qr_attachments)):
        if not qr_findings:
            qr_findings.append(
                QrFinding(
                    detected=True,
                    source_hint=", ".join(qr_attachments) if qr_attachments else "Inline HTML image + QR scan instruction",
                    decoded_payload=None,
                    defanged_destination=None,
                    risk_level="Suspicious",
                    explanation="Email urges scanning an embedded/attached QR code with a mobile phone — a high-risk credential-phishing technique ('quishing').",
                )
            )
        evidence.append(
            EvidenceItem(
                id="qr-quishing-lure",
                dedup_key="qr:quishing_lure",
                module="qr_phishing_detector",
                category="attachments_qr",
                title="QR code phishing ('quishing') pattern detected",
                severity="high",
                points=7,
                status="detected",
                beginner_explanation=(
                    "This email asks you to scan a QR code using your phone. Scammers use QR codes to bypass link scanners and steal logins on mobile browsers."
                ),
                technical_detail=(
                    f"QR scan lure text paired with {'attached image(s): ' + ', '.join(qr_attachments) if qr_attachments else 'inline HTML image'}. "
                    "Do not scan untrusted QR codes."
                ),
                indicator=", ".join(qr_attachments) if qr_attachments else "Inline QR Image",
            )
        )

    return ModuleOutcome(
        module_name="qr_phishing_detector",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "qr_detected": len(qr_findings) > 0,
            "qr_findings": [q.to_dict() for q in qr_findings],
        },
    )
