"""Module J: Ephemeral RAM-Only Campaign Detector.

Groups potentially related suspicious emails within the active session based on:
- Shared sender root domains
- Normalized subject similarity (Jaccard token overlap)
- Shared suspicious URL destination domains
- Overlapping impersonated brands and attack techniques

All campaign clusters live strictly in RAM and disappear immediately when the session clears.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Set


STOPWORDS = {
    "re", "fwd", "fw", "the", "a", "an", "to", "for", "of", "in", "on", "your",
    "you", "is", "are", "with", "at", "by", "from", "this", "that", "has", "been",
}


def _subject_tokens(subject: str) -> Set[str]:
    clean = re.sub(r"[^a-z0-9\s]", " ", (subject or "").lower())
    return {w for w in clean.split() if len(w) > 2 and w not in STOPWORDS}


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def detect_campaigns(reports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Cluster suspicious reports (risk_score >= 30) into RAM-only campaigns."""
    suspicious = [r for r in reports if int(r.get("risk_score", 0)) >= 30]
    if len(suspicious) < 2:
        return []

    n = len(suspicious)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[ri] = rj

    # Pre-extract comparable features
    features = []
    for r in suspicious:
        sender_meta = (r.get("module_details") or {}).get("sender_analyzer") or {}
        url_meta = (r.get("module_details") or {}).get("url_analyzer") or {}
        brand_meta = (r.get("module_details") or {}).get("brand_impersonation_detector") or {}
        se_meta = (r.get("module_details") or {}).get("social_engineering_detector") or {}
        content_meta = (r.get("module_details") or {}).get("content_analyzer") or {}

        sender_root = str(sender_meta.get("sender_root") or "").lower()
        url_domains = {str(d).lower() for d in (url_meta.get("unique_domains") or []) if d}
        brands = {str(b.get("brand")).lower() for b in (brand_meta.get("impersonated_brands") or []) if b.get("brand")}
        techniques = set(se_meta.get("detected_tactics") or []) | set(content_meta.get("matched_scam_categories") or [])
        tokens = _subject_tokens(str((r.get("email_overview") or {}).get("subject") or ""))
        features.append({
            "sender_root": sender_root,
            "url_domains": url_domains,
            "brands": brands,
            "techniques": techniques,
            "tokens": tokens,
        })

    # Link emails with strong structural/campaign correlation
    pair_reasons: Dict[int, Set[str]] = {i: set() for i in range(n)}
    for i in range(n):
        for j in range(i + 1, n):
            fi, fj = features[i], features[j]
            linked = False
            reasons: List[str] = []

            if fi["sender_root"] and fi["sender_root"] == fj["sender_root"] and fi["sender_root"] not in {"gmail.com", "yahoo.com", "outlook.com"}:
                linked = True
                reasons.append(f"Shared sender domain ({fi['sender_root']})")

            shared_urls = fi["url_domains"] & fj["url_domains"]
            if shared_urls:
                linked = True
                reasons.append(f"Shared URL domain ({sorted(shared_urls)[0]})")

            shared_brands = fi["brands"] & fj["brands"]
            subj_sim = _jaccard(fi["tokens"], fj["tokens"])
            shared_tech = fi["techniques"] & fj["techniques"]

            if shared_brands and (subj_sim >= 0.25 or len(shared_tech) >= 2):
                linked = True
                reasons.append(f"Coordinated {sorted(shared_brands)[0].title()} impersonation wave")

            if subj_sim >= 0.45:
                linked = True
                reasons.append("Highly similar subject pattern")

            if linked:
                union(i, j)
                pair_reasons[i].update(reasons)
                pair_reasons[j].update(reasons)

    # Group clusters with >= 2 emails
    groups: Dict[int, List[int]] = {}
    for i in range(n):
        root = find(i)
        groups.setdefault(root, []).append(i)

    campaigns: List[Dict[str, Any]] = []
    for idx_list in groups.values():
        if len(idx_list) < 2:
            continue

        members = [suspicious[i] for i in idx_list]
        sender_domains = sorted({features[i]["sender_root"] for i in idx_list if features[i]["sender_root"]})
        url_patterns = sorted({d for i in idx_list for d in features[i]["url_domains"]})
        brands = sorted({b.title() for i in idx_list for b in features[i]["brands"]})
        techniques = sorted({t for i in idx_list for t in features[i]["techniques"]})
        correlation_reasons = sorted({r for i in idx_list for r in pair_reasons[i]})
        subjects = [str((m.get("email_overview") or {}).get("subject") or "") for m in members]
        avg_score = round(sum(int(m.get("risk_score", 0)) for m in members) / len(members))
        max_score = max(int(m.get("risk_score", 0)) for m in members)

        # Deterministic ephemeral RAM identifier derived from active cluster members
        sig = "|".join(sorted(str(m.get("report_id", "")) for m in members))
        cmp_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:8].upper()
        campaign_id = f"CMP-RAM-{cmp_hash}"

        title_brand = f"{brands[0]} Impersonation" if brands else (techniques[0] if techniques else "Coordinated Phishing")
        threat_level = "High Risk" if max_score >= 70 else ("Suspicious" if avg_score >= 45 else "Caution")

        campaigns.append({
            "campaign_id": campaign_id,
            "name": f"{title_brand} Campaign",
            "email_count": len(members),
            "average_risk_score": avg_score,
            "peak_risk_score": max_score,
            "combined_threat_assessment": threat_level,
            "shared_sender_domains": sender_domains,
            "shared_url_domains": url_patterns[:8],
            "similar_subjects": subjects,
            "common_techniques": techniques[:8],
            "correlation_reasons": correlation_reasons,
            "related_reports": [
                {
                    "report_id": m.get("report_id"),
                    "message_id": m.get("message_id"),
                    "sender": (m.get("email_overview") or {}).get("sender"),
                    "subject": (m.get("email_overview") or {}).get("subject"),
                    "risk_score": m.get("risk_score"),
                    "classification": m.get("classification"),
                    "received_at": (m.get("email_overview") or {}).get("received_at"),
                }
                for m in members
            ],
            "storage_notice": "Ephemeral RAM cluster — purged automatically on session clear or expiry.",
        })

    campaigns.sort(key=lambda c: (-c["peak_risk_score"], -c["email_count"]))
    return campaigns
