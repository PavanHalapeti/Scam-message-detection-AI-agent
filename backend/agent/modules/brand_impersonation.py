"""Module G: Brand Impersonation Detector."""

from __future__ import annotations

import re
import time
from typing import Dict, List

from ..brand_library import BRAND_LIBRARY
from ..models import EmailInput, EvidenceItem, ModuleOutcome
from .sender_analyzer import extract_email_parts, get_registrable_domain


def _domain_matches_brand(domain: str, official_domains: List[str]) -> bool:
    dom = (domain or "").lower().strip(".")
    if not dom:
        return False
    root = get_registrable_domain(dom)
    for official in official_domains:
        if official.startswith("."):
            if dom.endswith(official):
                return True
        else:
            if dom == official or dom.endswith("." + official) or root == official:
                return True
    return False


def analyze_brand_impersonation(email_data: EmailInput) -> ModuleOutcome:
    started = time.perf_counter()
    evidence: List[EvidenceItem] = []
    impersonated_brands: List[Dict[str, str]] = []

    _, sender_domain = extract_email_parts(email_data.sender)
    display_and_subject = f"{email_data.sender_display_name} {email_data.subject}".lower()
    body_sample = (email_data.body_text or "")[:2000].lower()

    for brand in BRAND_LIBRARY:
        brand_name = brand["name"]
        official_domains = brand["official_domains"]
        keywords = brand["keywords"]

        brand_name_pat = rf"\b{re.escape(brand_name.lower())}\b"
        mentioned_in_header = bool(re.search(brand_name_pat, display_and_subject)) or any(
            kw in display_and_subject for kw in keywords
        )
        mentioned_in_body = any(kw in body_sample for kw in keywords)

        if not (mentioned_in_header or mentioned_in_body):
            continue

        # Check if sender actually originates from an official domain for this brand
        if _domain_matches_brand(sender_domain, official_domains):
            continue

        # Higher confidence if the brand is in the sender display name or subject line
        if mentioned_in_header:
            impersonated_brands.append({
                "brand": brand_name,
                "sector": brand["sector"],
                "official_domains": ", ".join(official_domains),
                "observed_sender_domain": sender_domain or "(missing)",
                "match_location": "Display Name / Subject",
            })
            evidence.append(
                EvidenceItem(
                    id=f"brand-imp-{brand_name.lower().replace(' ', '-')}",
                    dedup_key=f"brand:impersonation:{brand_name.lower()}",
                    module="brand_impersonation_detector",
                    category="brand_impersonation",
                    title=f"Possible {brand_name} ({brand['sector']}) impersonation",
                    severity="high",
                    points=9,
                    status="detected",
                    beginner_explanation=(
                        f"This message presents itself as {brand_name}, but it was sent from '{sender_domain or 'an unrecognized domain'}' instead of an official {brand_name} domain ({official_domains[0]})."
                    ),
                    technical_detail=(
                        f"Brand '{brand_name}' matched in display-name/subject while envelope From domain '{sender_domain}' is outside official allowlist {official_domains}."
                    ),
                    indicator=f"{brand_name} != {sender_domain}",
                )
            )
        elif mentioned_in_body and re.search(r"\b(verify|suspended|locked|unauthorized|invoice|refund|login|security alert)\b", display_and_subject + " " + body_sample):
            impersonated_brands.append({
                "brand": brand_name,
                "sector": brand["sector"],
                "official_domains": ", ".join(official_domains),
                "observed_sender_domain": sender_domain or "(missing)",
                "match_location": "Body + Alert Lure",
            })
            evidence.append(
                EvidenceItem(
                    id=f"brand-body-imp-{brand_name.lower().replace(' ', '-')}",
                    dedup_key=f"brand:impersonation:{brand_name.lower()}",
                    module="brand_impersonation_detector",
                    category="brand_impersonation",
                    title=f"Unofficial sender referencing {brand_name} in security/account notice",
                    severity="medium",
                    points=6,
                    status="detected",
                    beginner_explanation=(
                        f"The email mentions {brand_name} along with an account alert, but did not come from an official {brand_name} address."
                    ),
                    technical_detail=(
                        f"Body references '{brand_name}' with account-action keywords from non-official sender domain '{sender_domain}'."
                    ),
                    indicator=f"{brand_name} != {sender_domain}",
                )
            )

    return ModuleOutcome(
        module_name="brand_impersonation_detector",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "impersonated_brands": impersonated_brands,
            "library_size": len(BRAND_LIBRARY),
        },
    )
