"""Scam Detector V2.0 Integration Adapter.

NOTE ON V2.0 REPOSITORY INTEGRATION:
The upstream repository https://github.com/PavanHalapeti/scam_detector_V2.0
was not publicly accessible during V3.0 build scaffolding. This adapter provides
a clean, non-destructive drop-in integration point so existing V2.0 detection
functions, keyword lists, regex rules, or scikit-learn/rule pipelines can be
imported and executed alongside the V3.0 multi-layer Security Agent without
replacing or removing V2.0 logic.

To plug in your local V2.0 engine:
1. Place your V2.0 module(s) inside `backend/legacy_v2/` (e.g. `detector.py`).
2. Import your V2.0 entrypoint inside `_load_external_v2_engine()` below.
3. Return normalized signals; the V3.0 Evidence Correlation Engine deduplicates
   V2.0 findings against V3.0 modules automatically via `dedup_key`.
"""

from __future__ import annotations

import importlib
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import EmailInput, EvidenceItem, ModuleOutcome


# Built-in V2.0-compatible classic heuristic rule catalog (used when local
# backend/legacy_v2 module is not mounted, and cleanly composable when it is).
V2_CLASSIC_RULES: List[Tuple[str, str, str, int, str]] = [
    (
        "v2_lottery_inheritance",
        r"\b(won a prize|lottery winner|claim your winnings|unclaimed inheritance|beneficiary fund|million dollars)\b",
        "Classic advance-fee / prize scam phrasing (V2.0 Rule)",
        10,
        "social_engineering",
    ),
    (
        "v2_credential_harvest",
        r"\b(verify your password|confirm your credentials|re-enter your password|validate your mailbox|mailbox quota exceeded)\b",
        "Credential harvesting lure detected (V2.0 Rule)",
        10,
        "social_engineering",
    ),
    (
        "v2_crypto_wire_lure",
        r"\b(bitcoin wallet|usdt transfer|send gift cards|apple gift card|steam card|wire transfer immediately)\b",
        "Irreversible payment / gift-card / crypto demand (V2.0 Rule)",
        12,
        "social_engineering",
    ),
    (
        "v2_remote_access_lure",
        r"\b(anydesk|teamviewer|ultraviewer|install remote support|call toll[- ]free immediately)\b",
        "Tech-support remote access scam indicator (V2.0 Rule)",
        10,
        "social_engineering",
    ),
    (
        "v2_suspicious_job_offer",
        r"\b(work from home.*\$?\d{3,4}.*day|easy remote job|no experience needed.*weekly pay|reshipping agent)\b",
        "Fraudulent high-pay remote job / mule recruitment pattern (V2.0 Rule)",
        9,
        "social_engineering",
    ),
]


class ScamDetectorV2Adapter:
    """Modular adapter bridging Scam Detector V2.0 into the V3.0 Security Agent."""

    def __init__(self) -> None:
        self._external_fn: Optional[Callable[[str, str], Dict[str, Any]]] = self._load_external_v2_engine()

    def _load_external_v2_engine(self) -> Optional[Callable[[str, str], Dict[str, Any]]]:
        """Attempt to dynamically load `backend.legacy_v2.detector.analyze_email` if present."""
        try:
            mod = importlib.import_module("backend.legacy_v2.detector")
            fn = getattr(mod, "analyze_email", None)
            if callable(fn):
                return fn
        except Exception:
            return None
        return None

    @property
    def mode(self) -> str:
        return "external_v2_mounted" if self._external_fn is not None else "builtin_v2_compat_rules"

    def run(self, email_data: EmailInput) -> ModuleOutcome:
        started = time.perf_counter()
        evidence: List[EvidenceItem] = []
        matched_rules: List[str] = []

        combined = f"{email_data.subject}\n{email_data.body_text}"

        # 1. Execute external mounted V2.0 engine if present
        external_result: Optional[Dict[str, Any]] = None
        if self._external_fn is not None:
            try:
                external_result = self._external_fn(email_data.subject, email_data.body_text)
                v2_score = int(external_result.get("score", 0))
                if v2_score >= 30:
                    evidence.append(
                        EvidenceItem(
                            id="v2-external-signal",
                            dedup_key="v2_engine:external_flag",
                            module="v2_legacy_engine",
                            category="social_engineering",
                            title="Scam Detector V2.0 engine flagged suspicious message",
                            severity="high" if v2_score >= 70 else "medium",
                            points=min(12, max(4, v2_score // 8)),
                            status="detected",
                            beginner_explanation="The existing Scam Detector V2.0 rule engine identified scam patterns in this email.",
                            technical_detail=f"External V2.0 score={v2_score}, flags={external_result.get('reasons', [])}",
                            indicator="V2.0 External Engine",
                        )
                    )
            except Exception as exc:
                return ModuleOutcome(
                    module_name="v2_legacy_engine",
                    status="failed",
                    duration_ms=(time.perf_counter() - started) * 1000,
                    error_message=f"External V2.0 adapter raised error: {exc}",
                    metadata={"adapter_mode": self.mode},
                )

        # 2. Execute V2.0-compatible classic heuristic rule set
        for rule_id, pattern, title, pts, category in V2_CLASSIC_RULES:
            match = re.search(pattern, combined, flags=re.IGNORECASE)
            if match:
                matched_rules.append(rule_id)
                phrase = match.group(0)[:60]
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{rule_id}",
                        dedup_key=f"content:{rule_id}",
                        module="v2_legacy_engine",
                        category=category,
                        title=title,
                        severity="high" if pts >= 10 else "medium",
                        points=pts,
                        status="detected",
                        beginner_explanation=(
                            f"This email uses language commonly seen in known scam templates (matched phrase: \"{phrase}\")."
                        ),
                        technical_detail=f"V2.0 compatibility rule '{rule_id}' matched pattern on token '{phrase}'.",
                        indicator=phrase,
                    )
                )

        return ModuleOutcome(
            module_name="v2_legacy_engine",
            status="completed",
            duration_ms=(time.perf_counter() - started) * 1000,
            evidence=evidence,
            metadata={
                "adapter_mode": self.mode,
                "matched_rules": matched_rules,
                "integration_note": (
                    "Mounted external V2.0 engine active."
                    if self._external_fn
                    else "Using V2.0 compatibility ruleset; mount backend/legacy_v2/detector.py to invoke custom V2.0 code directly."
                ),
            },
        )
