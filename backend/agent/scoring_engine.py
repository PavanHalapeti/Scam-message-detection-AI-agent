"""Evidence Correlation, Weighted Risk Scoring, and Explanation Engine.

Scoring Architecture (Total = 100 points):
- sender_domain:       20 points max
- url_destination:     25 points max
- auth_headers:        20 points max
- social_engineering:  15 points max
- brand_impersonation: 10 points max
- attachments_qr:      10 points max

Guarantees:
1. Duplicate evidence targeting the same underlying artifact (`dedup_key`) is merged,
   recording corroborating modules without double-counting points.
2. Failed checks are strictly separated from unavailable checks (0 penalty for missing data).
3. Risk Score, Evidence Strength, and Analysis Coverage are reported as 3 separate metrics.
4. Risk Score is explicitly disclosed as a heuristic estimate, not a calibrated probability.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .models import (
    CATEGORY_LABELS,
    CATEGORY_WEIGHTS,
    EvidenceItem,
    ModuleOutcome,
    classify_score,
)


SENSITIVITY_MULTIPLIERS: Dict[str, float] = {
    "low": 0.85,
    "balanced": 1.0,
    "high": 1.15,
}


def correlate_and_deduplicate(outcomes: List[ModuleOutcome]) -> Tuple[List[EvidenceItem], int]:
    """Merge duplicate evidence items sharing the same `dedup_key`.

    Returns (deduplicated_evidence, merged_duplicate_count).
    """
    by_key: Dict[str, EvidenceItem] = {}
    duplicates_merged = 0

    for outcome in outcomes:
        for item in outcome.evidence:
            existing = by_key.get(item.dedup_key)
            if existing is None:
                copy_item = EvidenceItem(
                    id=item.id,
                    dedup_key=item.dedup_key,
                    module=item.module,
                    category=item.category,
                    title=item.title,
                    severity=item.severity,
                    points=item.points,
                    status=item.status,
                    beginner_explanation=item.beginner_explanation,
                    technical_detail=item.technical_detail,
                    indicator=item.indicator,
                    corroborated_by=[item.module],
                )
                by_key[item.dedup_key] = copy_item
            else:
                duplicates_merged += 1
                if item.module not in existing.corroborated_by:
                    existing.corroborated_by.append(item.module)
                # Keep the higher severity / point assessment once (never sum duplicates)
                if item.points > existing.points:
                    existing.points = item.points
                    existing.severity = item.severity
                    existing.title = item.title
                    existing.beginner_explanation = item.beginner_explanation
                if item.technical_detail and item.technical_detail not in existing.technical_detail:
                    existing.technical_detail = f"{existing.technical_detail} | Corroborated: {item.technical_detail}"

    deduped = list(by_key.values())
    deduped.sort(key=lambda e: (-e.points, e.category, e.title))
    return deduped, duplicates_merged


def calculate_risk_assessment(
    outcomes: List[ModuleOutcome],
    sensitivity: str = "balanced",
) -> Dict[str, Any]:
    """Compute explainable weighted score, evidence strength, coverage, and recommendations."""
    multiplier = SENSITIVITY_MULTIPLIERS.get(sensitivity, 1.0)
    deduped_evidence, duplicates_merged = correlate_and_deduplicate(outcomes)

    category_raw: Dict[str, int] = {k: 0 for k in CATEGORY_WEIGHTS}
    category_items: Dict[str, List[Dict[str, Any]]] = {k: [] for k in CATEGORY_WEIGHTS}

    for item in deduped_evidence:
        if item.category not in CATEGORY_WEIGHTS:
            continue
        # Only score active detections and explicit failed checks — NEVER unavailable checks
        if item.status in {"detected", "failed_check"} and item.points > 0:
            adjusted_pts = int(round(item.points * multiplier))
            category_raw[item.category] += adjusted_pts
            category_items[item.category].append({
                "title": item.title,
                "points": adjusted_pts,
                "severity": item.severity,
                "module": item.module,
            })

    breakdown: List[Dict[str, Any]] = []
    total_score = 0
    active_categories = 0

    for cat_key, max_weight in CATEGORY_WEIGHTS.items():
        capped = min(max_weight, category_raw[cat_key])
        total_score += capped
        if capped > 0:
            active_categories += 1
        breakdown.append({
            "category_key": cat_key,
            "category_label": CATEGORY_LABELS[cat_key],
            "score": capped,
            "max_score": max_weight,
            "raw_uncapped_score": category_raw[cat_key],
            "contributing_evidence": category_items[cat_key],
        })

    # Multi-vector corroboration adjustment for severe zero-link/zero-attachment attacks (e.g. BEC / reply-hijack spoofing)
    high_or_crit_pre = sum(
        1 for e in deduped_evidence if e.status in {"detected", "failed_check"} and e.severity in {"high", "critical"}
    )
    corroboration_adjustment = 0
    corroboration_reason = ""
    if (
        category_raw["url_destination"] == 0
        and category_raw["attachments_qr"] == 0
        and active_categories >= 3
        and total_score >= 55
        and high_or_crit_pre >= 3
    ):
        corroboration_adjustment = min(15, 100 - total_score)
        total_score += corroboration_adjustment
        corroboration_reason = (
            f"+{corroboration_adjustment} pts multi-vector corroboration: severe signals across "
            f"{active_categories} non-link categories ({high_or_crit_pre} high/critical findings) despite absent URLs/attachments."
        )

    total_score = max(0, min(100, total_score))
    classification = classify_score(total_score)

    # Evidence Strength (distinct from Risk Score)
    high_or_crit = sum(1 for e in deduped_evidence if e.status in {"detected", "failed_check"} and e.severity in {"high", "critical"})
    corroborated_signals = sum(1 for e in deduped_evidence if len(e.corroborated_by) > 1)
    detected_count = sum(1 for e in deduped_evidence if e.status in {"detected", "failed_check"} and e.points > 0)

    if detected_count == 0:
        evidence_strength = "No Threat Indicators Found"
        evidence_strength_note = "No active threat signatures matched in inspected fields; this does not guarantee complete safety."
    elif (active_categories >= 3 and high_or_crit >= 2) or (high_or_crit >= 3) or (corroborated_signals >= 2 and active_categories >= 2):
        evidence_strength = "Strong (Multi-Layer Corroborated)"
        evidence_strength_note = f"Independent signals corroborated across {active_categories} detection categories ({high_or_crit} high/critical indicators)."
    elif active_categories >= 2 or high_or_crit >= 1:
        evidence_strength = "Moderate"
        evidence_strength_note = f"Multiple indicators detected across {active_categories} category layer(s)."
    else:
        evidence_strength = "Limited"
        evidence_strength_note = "Only low-severity or single-layer indicators were observed; verify context carefully."

    # Analysis Coverage (distinct from Risk Score & Evidence Strength)
    total_modules = len(outcomes)
    completed_modules = sum(1 for o in outcomes if o.status == "completed")
    partial_modules = sum(1 for o in outcomes if o.status == "partial")
    unavailable_modules = sum(1 for o in outcomes if o.status == "unavailable")
    failed_modules = sum(1 for o in outcomes if o.status == "failed")

    coverage_points = completed_modules * 1.0 + partial_modules * 0.65
    coverage_pct = int(round((coverage_points / max(1, total_modules)) * 100))
    incomplete_analysis = failed_modules > 0 or unavailable_modules > 0

    # Primary detection reason for compact scanner table
    top_evidence = [e for e in deduped_evidence if e.status in {"detected", "failed_check"} and e.points > 0]
    main_reason = top_evidence[0].title if top_evidence else "No suspicious indicators detected"

    # Explanation Engine & Practical Recommendations
    recommendations = _build_recommendations(classification, deduped_evidence, incomplete_analysis)
    beginner_summary = _build_beginner_summary(classification, total_score, top_evidence, incomplete_analysis)
    technical_summary = _build_technical_summary(
        classification, total_score, active_categories, duplicates_merged, completed_modules, total_modules, failed_modules
    )

    return {
        "risk_score": total_score,
        "classification": classification,
        "score_disclaimer": (
            "Heuristic estimate (0–100) derived from explainable weighted rule evidence, "
            "not a statistically calibrated probability of compromise."
        ),
        "evidence_strength": evidence_strength,
        "evidence_strength_note": evidence_strength_note,
        "analysis_coverage_pct": coverage_pct,
        "incomplete_analysis": incomplete_analysis,
        "coverage_summary": {
            "total_modules": total_modules,
            "completed": completed_modules,
            "partial": partial_modules,
            "unavailable": unavailable_modules,
            "failed": failed_modules,
        },
        "duplicates_merged": duplicates_merged,
        "corroboration_adjustment": corroboration_adjustment,
        "corroboration_reason": corroboration_reason,
        "main_detection_reason": main_reason,
        "score_breakdown": breakdown,
        "evidence": [e.to_dict() for e in deduped_evidence],
        "beginner_summary": beginner_summary,
        "technical_summary": technical_summary,
        "recommendations": recommendations,
    }


def _build_beginner_summary(
    classification: str,
    score: int,
    top_evidence: List[EvidenceItem],
    incomplete_analysis: bool,
) -> str:
    if classification == "High Risk":
        lead = f"This email received a High Risk estimate ({score}/100) with multiple strong phishing or scam indicators."
    elif classification == "Suspicious":
        lead = f"This email appears Suspicious ({score}/100) and shows warning signs commonly associated with impersonation or fraud."
    elif classification == "Caution":
        lead = f"This email warrants Caution ({score}/100). Some unusual patterns were observed, so double-check before acting."
    else:
        lead = f"This email scored Low Risk ({score}/100) with no high-confidence phishing indicators detected."

    if top_evidence:
        highlights = " Key findings: " + "; ".join(e.title.lower() for e in top_evidence[:3]) + "."
    else:
        highlights = ""

    cov_note = " Note: Some technical headers or modules were unavailable, so treat unexpected requests cautiously." if incomplete_analysis else ""
    return lead + highlights + cov_note


def _build_technical_summary(
    classification: str,
    score: int,
    active_categories: int,
    duplicates_merged: int,
    completed: int,
    total: int,
    failed: int,
) -> str:
    return (
        f"Classification={classification} ({score}/100 heuristic score) across {active_categories}/6 weighted risk vectors. "
        f"Evidence correlation deduplicated {duplicates_merged} overlapping signal(s). "
        f"Module execution: {completed}/{total} completed cleanly, {failed} failed."
    )


def _build_recommendations(
    classification: str,
    evidence: List[EvidenceItem],
    incomplete_analysis: bool,
) -> List[str]:
    recs: List[str] = []
    categories_hit = {e.category for e in evidence if e.status in {"detected", "failed_check"} and e.points > 0}

    if classification in {"High Risk", "Suspicious"}:
        recs.append("Treat this message as suspicious. Do not click links, scan QR codes, or download attachments.")
        recs.append("Verify any account, payment, or delivery claim independently by typing the organization's official website directly into your browser or calling a known trusted number.")
    elif classification == "Caution":
        recs.append("Verify the sender through a second trusted channel before replying or sharing any information.")
    else:
        recs.append("No strong threat indicators were detected, but continue verifying unexpected financial or credential requests.")

    if "url_destination" in categories_hit:
        recs.append("Avoid interacting with the extracted destination links; inspect the defanged domain carefully before trusting any login page.")
    if "attachments_qr" in categories_hit:
        recs.append("Do not open attached files or scan embedded QR codes with your phone camera.")
    if "auth_headers" in categories_hit:
        recs.append("Email authentication checks (SPF/DKIM/DMARC) failed, indicating the sender address may have been spoofed.")
    if "brand_impersonation" in categories_hit:
        recs.append("Sign in to the real service through your own bookmark or mobile app to check whether any genuine alert exists.")
    if incomplete_analysis:
        recs.append("Analysis coverage was partial due to unavailable headers or external checks; apply extra caution if the sender is unfamiliar.")

    return recs
