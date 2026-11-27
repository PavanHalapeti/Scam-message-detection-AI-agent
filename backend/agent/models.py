"""Data models for Scam Detector V3.0 Security Agent (in-memory only)."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


CATEGORY_WEIGHTS: Dict[str, int] = {
    "sender_domain": 20,
    "url_destination": 25,
    "auth_headers": 20,
    "social_engineering": 15,
    "brand_impersonation": 10,
    "attachments_qr": 10,
}

CATEGORY_LABELS: Dict[str, str] = {
    "sender_domain": "Sender & Domain Authenticity",
    "url_destination": "URL & Destination Analysis",
    "auth_headers": "Email Authentication & Headers",
    "social_engineering": "Social Engineering & Content",
    "brand_impersonation": "Brand Impersonation",
    "attachments_qr": "Attachments & QR Indicators",
}


@dataclass
class AttachmentMeta:
    filename: str
    mime_type: str = "application/octet-stream"
    size_bytes: int = 0


@dataclass
class EmailInput:
    message_id: str
    sender: str
    sender_display_name: str = ""
    recipient: str = ""
    reply_to: str = ""
    subject: str = ""
    received_at: str = ""
    body_text: str = ""
    body_html: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    attachments: List[AttachmentMeta] = field(default_factory=list)
    labels: List[str] = field(default_factory=list)
    source: str = "live_gmail"  # "live_gmail" | "manual_paste" | "synthetic_demo"
    qr_payloads: List[str] = field(default_factory=list)  # Optional isolated decoded QR payloads


@dataclass
class EvidenceItem:
    id: str
    dedup_key: str
    module: str
    category: str  # Must be one of CATEGORY_WEIGHTS keys
    title: str
    severity: str  # "info" | "low" | "medium" | "high" | "critical"
    points: int
    status: str  # "detected" | "failed_check" | "unavailable" | "passed"
    beginner_explanation: str
    technical_detail: str
    indicator: Optional[str] = None
    corroborated_by: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UrlFinding:
    raw_url: str
    defanged_url: str
    display_text: str
    destination_domain: str
    scheme: str
    path_preview: str
    is_shortener: bool = False
    is_ip_based: bool = False
    is_punycode: bool = False
    is_lookalike: bool = False
    lookalike_target: Optional[str] = None
    anchor_mismatch: bool = False
    obfuscated: bool = False
    redirect_chain_suspected: bool = False
    risk_level: str = "Low"  # "Low" | "Caution" | "Suspicious" | "High"
    findings: List[str] = field(default_factory=list)
    reputation_status: str = "No known threat record (Not proof of safety)"
    reputation_source: str = "Local Heuristic & Feed Cache"
    reputation_checked_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttachmentFinding:
    filename: str
    mime_type: str
    size_bytes: int
    extension: str
    double_extension: bool = False
    mime_mismatch: bool = False
    risk_level: str = "Low"
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class QrFinding:
    detected: bool
    source_hint: str
    decoded_payload: Optional[str] = None
    defanged_destination: Optional[str] = None
    risk_level: str = "Low"
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuthCheckResult:
    mechanism: str  # "SPF" | "DKIM" | "DMARC"
    status: str  # "pass" | "fail" | "softfail" | "neutral" | "none" | "unavailable"
    detail: str
    beginner_note: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModuleOutcome:
    module_name: str
    status: str  # "completed" | "partial" | "unavailable" | "failed"
    duration_ms: float
    evidence: List[EvidenceItem] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module_name": self.module_name,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "evidence_count": len(self.evidence),
            "error_message": self.error_message,
            "metadata": self.metadata,
        }


def classify_score(score: int) -> str:
    if score >= 70:
        return "High Risk"
    if score >= 40:
        return "Suspicious"
    if score >= 20:
        return "Caution"
    return "Low Risk"
