"""Central Intelligent Python Security Agent Orchestrator.

Coordinates all independent detection modules concurrently via ThreadPoolExecutor,
isolates module failures so one broken module never crashes the agent, correlates
evidence without double-counting, and outputs a complete RAM-only forensic report.
"""

from __future__ import annotations

import concurrent.futures
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List

from .email_parser import email_input_from_dict
from .models import EmailInput, ModuleOutcome
from .modules.attachment_and_qr import analyze_attachments, analyze_qr_phishing
from .modules.brand_impersonation import analyze_brand_impersonation
from .modules.content_and_social import analyze_content, analyze_social_engineering
from .modules.domain_intelligence import analyze_domain_intelligence
from .modules.header_analyzer import analyze_headers
from .modules.sender_analyzer import analyze_sender
from .modules.threat_intel import analyze_threat_intel
from .modules.url_analyzer import analyze_urls
from .scoring_engine import calculate_risk_assessment
from .v2_legacy_adapter import ScamDetectorV2Adapter


class SecurityAgent:
    """Central rule-based Python Security Agent (zero LLM, zero persistent storage)."""

    def __init__(self) -> None:
        self.v2_adapter = ScamDetectorV2Adapter()

    def _safe_run(self, name: str, fn: Callable[[EmailInput], ModuleOutcome], email_data: EmailInput) -> ModuleOutcome:
        started = time.perf_counter()
        try:
            return fn(email_data)
        except Exception as exc:
            return ModuleOutcome(
                module_name=name,
                status="failed",
                duration_ms=(time.perf_counter() - started) * 1000,
                evidence=[],
                metadata={},
                error_message=f"Module error isolated: {exc}",
            )

    def analyze_email(self, email_data: EmailInput, sensitivity: str = "balanced") -> Dict[str, Any]:
        started = time.perf_counter()
        analyzed_at = datetime.now(timezone.utc).isoformat()

        tasks: List[tuple[str, Callable[[EmailInput], ModuleOutcome]]] = [
            ("sender_analyzer", analyze_sender),
            ("header_analyzer", analyze_headers),
            ("url_analyzer", analyze_urls),
            ("domain_intelligence", analyze_domain_intelligence),
            ("content_analyzer", analyze_content),
            ("social_engineering_detector", analyze_social_engineering),
            ("brand_impersonation_detector", analyze_brand_impersonation),
            ("attachment_analyzer", analyze_attachments),
            ("qr_phishing_detector", analyze_qr_phishing),
            ("threat_intelligence_engine", analyze_threat_intel),
            ("v2_legacy_engine", self.v2_adapter.run),
        ]

        outcomes: List[ModuleOutcome] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
            future_map = {
                executor.submit(self._safe_run, name, fn, email_data): name
                for name, fn in tasks
            }
            for future in concurrent.futures.as_completed(future_map):
                outcomes.append(future.result())

        # Deterministic module ordering for stable output
        order_index = {name: i for i, (name, _) in enumerate(tasks)}
        outcomes.sort(key=lambda o: order_index.get(o.module_name, 999))

        assessment = calculate_risk_assessment(outcomes, sensitivity=sensitivity)
        module_details = {o.module_name: o.metadata for o in outcomes}

        # Enrich URL findings with Threat Intelligence match attribution
        ti_matches = {
            m["domain"]: m for m in (module_details.get("threat_intelligence_engine") or {}).get("matches", [])
        }
        urls = (module_details.get("url_analyzer") or {}).get("urls", [])
        for u in urls:
            dom = u.get("destination_domain", "")
            if dom in ti_matches:
                u["reputation_status"] = f"Known Malicious ({ti_matches[dom]['threat_category']})"
                u["reputation_source"] = ti_matches[dom]["source"]
                u["risk_level"] = "High"
                if "Matched threat-intelligence blocklist." not in u["findings"]:
                    u["findings"].append(f"Matched {ti_matches[dom]['source']} threat feed.")

        processing_ms = round((time.perf_counter() - started) * 1000, 2)
        report_id = f"RPT-{uuid.uuid4().hex[:10].upper()}"

        return {
            "report_id": report_id,
            "message_id": email_data.message_id,
            "source": email_data.source,
            "analyzed_at": analyzed_at,
            "processing_time_ms": processing_ms,
            "sensitivity": sensitivity,
            "engine_version": "Scam Detector V3.0 (Python Rule-Based Agent + V2.0 Adapter)",
            "email_overview": {
                "sender": email_data.sender,
                "sender_display_name": email_data.sender_display_name,
                "recipient": email_data.recipient,
                "reply_to": email_data.reply_to,
                "subject": email_data.subject,
                "received_at": email_data.received_at or analyzed_at,
                "labels": email_data.labels,
                "attachment_count": len(email_data.attachments),
                "attachments_summary": [a.filename for a in email_data.attachments],
                "snippet": (email_data.body_text or "")[:240].replace("\n", " ").strip(),
            },
            **assessment,
            "urls": urls,
            "attachments": (module_details.get("attachment_analyzer") or {}).get("attachments", []),
            "qr_findings": (module_details.get("qr_phishing_detector") or {}).get("qr_findings", []),
            "auth_checks": (module_details.get("header_analyzer") or {}).get("auth_checks", []),
            "selected_headers": (module_details.get("header_analyzer") or {}).get("selected_headers", {}),
            "threat_intel_matches": (module_details.get("threat_intelligence_engine") or {}).get("matches", []),
            "impersonated_brands": (module_details.get("brand_impersonation_detector") or {}).get("impersonated_brands", []),
            "domain_profile": (module_details.get("domain_intelligence") or {}).get("sender_profile"),
            "module_statuses": [o.to_dict() for o in outcomes],
            "module_details": module_details,
        }

    def analyze_dict(self, payload: Dict[str, Any], sensitivity: str = "balanced") -> Dict[str, Any]:
        email_input = email_input_from_dict(payload)
        return self.analyze_email(email_input, sensitivity=sensitivity)
