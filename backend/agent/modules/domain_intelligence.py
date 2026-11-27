"""Module D: Domain Intelligence (Lookalike, Typosquatting, Punycode, Registration Patterns)."""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from ..brand_library import BRAND_LIBRARY, SUSPICIOUS_TLDS, get_brand_domain_map
from ..models import EmailInput, EvidenceItem, ModuleOutcome
from .sender_analyzer import extract_email_parts, get_registrable_domain


# Common character confusables used in homoglyph / lookalike attacks
LEET_TRANSLATION = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_lookalike(label: str) -> str:
    norm = label.lower().replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return norm.translate(LEET_TRANSLATION)


def detect_lookalike_domain(domain: str) -> Optional[Tuple[str, str, str]]:
    """Return (brand_name, official_domain, reason) if domain mimics a known brand."""
    dom = domain.lower().strip(".")
    if not dom or "." not in dom:
        return None
    root = get_registrable_domain(dom)
    brand_map = get_brand_domain_map()

    # If it's an exact official domain or official subdomain, it's NOT a lookalike
    for official_dom in brand_map:
        if dom == official_dom or dom.endswith("." + official_dom):
            return None

    dom_label = root.split(".")[0]
    norm_dom_label = normalize_lookalike(dom_label)
    norm_full_dom = normalize_lookalike(dom)
    dom_tokens = [t for t in re.split(r"[\-.]", dom) if len(t) >= 4]

    for official_dom, entry in brand_map.items():
        official_label = official_dom.split(".")[0]
        if len(official_label) < 4:
            continue

        # 1. Brand name (or leetspeak/homoglyph equivalent) stuffed inside a deceptive domain/subdomain
        if (official_label in dom or official_label in norm_full_dom) and not dom.endswith(official_dom):
            return (
                entry["name"],
                official_dom,
                f"Domain '{dom}' embeds or mimics protected brand token '{official_label}' outside official domain '{official_dom}'.",
            )

        # 2. Homoglyph / leetspeak match on root label or any hyphenated token
        if norm_dom_label == official_label and dom_label != official_label:
            return (
                entry["name"],
                official_dom,
                f"Character substitution / homoglyph detected: '{dom_label}' mimics '{official_label}'.",
            )

        # 3. Typosquatting Levenshtein distance <= 1 (or <= 2 for longer brands >= 7 chars)
        max_dist = 2 if len(official_label) >= 7 else 1
        for candidate_token in [dom_label, *dom_tokens]:
            norm_tok = normalize_lookalike(candidate_token)
            dist = min(levenshtein_distance(candidate_token, official_label), levenshtein_distance(norm_tok, official_label))
            if 1 <= dist <= max_dist and abs(len(candidate_token) - len(official_label)) <= 2:
                if candidate_token[0] == official_label[0] or candidate_token[-1] == official_label[-1]:
                    return (
                        entry["name"],
                        official_dom,
                        f"Typosquatting similarity (edit distance {dist}) between '{candidate_token}' and '{official_label}'.",
                    )

    return None


def is_punycode_or_idn(domain: str) -> bool:
    if "xn--" in domain.lower():
        return True
    return any(ord(ch) > 127 for ch in domain)


def inspect_domain(domain: str) -> Dict[str, Any]:
    """Produce a structured domain intelligence profile for a single domain."""
    dom = domain.lower().strip(".")
    root = get_registrable_domain(dom)
    tld = dom.rsplit(".", 1)[-1] if "." in dom else ""
    puny = is_punycode_or_idn(dom)
    lookalike = detect_lookalike_domain(dom)
    suspicious_tld = tld in SUSPICIOUS_TLDS
    subdomain_depth = max(0, len(dom.split(".")) - len(root.split(".")))

    # Suspicious keyword combo in registration name (e.g., secure-login-update-account.com)
    lure_tokens = re.findall(r"(secure|verify|login|account|update|support|billing|wallet|confirm|alert|auth)", root)
    suspicious_reg_pattern = len(set(lure_tokens)) >= 2

    return {
        "domain": dom,
        "registrable_domain": root,
        "tld": tld,
        "is_punycode_or_idn": puny,
        "lookalike_brand": lookalike[0] if lookalike else None,
        "lookalike_official": lookalike[1] if lookalike else None,
        "lookalike_reason": lookalike[2] if lookalike else None,
        "suspicious_tld": suspicious_tld,
        "subdomain_depth": subdomain_depth,
        "suspicious_registration_pattern": suspicious_reg_pattern,
        "domain_age_status": "Unavailable (offline/privacy mode — RDAP lookup disabled by default)",
    }


def analyze_domain_intelligence(email_data: EmailInput) -> ModuleOutcome:
    started = time.perf_counter()
    evidence: List[EvidenceItem] = []

    _, sender_domain = extract_email_parts(email_data.sender)
    if not sender_domain:
        return ModuleOutcome(
            module_name="domain_intelligence",
            status="unavailable",
            duration_ms=(time.perf_counter() - started) * 1000,
            evidence=[],
            metadata={"sender_profile": None},
        )

    profile = inspect_domain(sender_domain)

    if profile["is_punycode_or_idn"]:
        evidence.append(
            EvidenceItem(
                id="domain-punycode",
                dedup_key=f"domain:punycode:{profile['registrable_domain']}",
                module="domain_intelligence",
                category="sender_domain",
                title="Internationalized / Punycode sender domain detected",
                severity="high",
                points=10,
                status="detected",
                beginner_explanation=(
                    f"The sender domain ({sender_domain}) uses special internationalized encoding (Punycode), which attackers sometimes use to mimic trusted brand names visually."
                ),
                technical_detail=f"IDN/Punycode indicator detected in sender domain '{sender_domain}'.",
                indicator=sender_domain,
            )
        )

    if profile["lookalike_brand"]:
        brand = profile["lookalike_brand"]
        official = profile["lookalike_official"]
        evidence.append(
            EvidenceItem(
                id="domain-lookalike",
                dedup_key=f"domain:lookalike:{brand.lower()}:{profile['registrable_domain']}",
                module="domain_intelligence",
                category="sender_domain",
                title=f"Sender domain resembles trusted brand ({brand})",
                severity="critical",
                points=14,
                status="detected",
                beginner_explanation=(
                    f"The sender's web address ({sender_domain}) looks very similar to {brand}'s official domain ({official}), a classic spoofing trick."
                ),
                technical_detail=str(profile["lookalike_reason"]),
                indicator=f"{sender_domain} ~ {official}",
            )
        )

    if profile["suspicious_registration_pattern"]:
        evidence.append(
            EvidenceItem(
                id="domain-reg-pattern",
                dedup_key=f"domain:lure_registration:{profile['registrable_domain']}",
                module="domain_intelligence",
                category="sender_domain",
                title="Sender domain combines multiple security/account lure keywords",
                severity="medium",
                points=6,
                status="detected",
                beginner_explanation=(
                    f"The domain '{profile['registrable_domain']}' strings together words like 'secure', 'verify', or 'account' — a common pattern for newly registered phishing domains."
                ),
                technical_detail=f"Multiple credential-lure tokens detected in registrable domain '{profile['registrable_domain']}'.",
                indicator=profile["registrable_domain"],
            )
        )

    return ModuleOutcome(
        module_name="domain_intelligence",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={"sender_profile": profile},
    )
