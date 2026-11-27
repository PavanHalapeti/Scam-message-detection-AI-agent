"""Configurable local brand-pattern library for Brand Impersonation & Lookalike Detection."""

from __future__ import annotations

from typing import Dict, List, TypedDict


class BrandEntry(TypedDict):
    name: str
    sector: str
    official_domains: List[str]
    keywords: List[str]


BRAND_LIBRARY: List[BrandEntry] = [
    # Payment Platforms
    {
        "name": "PayPal",
        "sector": "Payment Platform",
        "official_domains": ["paypal.com", "paypal.me", "e.paypal.com"],
        "keywords": ["paypal", "pay pal", "paypal resolution center", "paypal security"],
    },
    {
        "name": "Stripe",
        "sector": "Payment Platform",
        "official_domains": ["stripe.com"],
        "keywords": ["stripe", "stripe payout", "stripe dashboard"],
    },
    {
        "name": "Wise",
        "sector": "Payment Platform",
        "official_domains": ["wise.com", "transferwise.com"],
        "keywords": ["wise transfer", "transferwise"],
    },
    # Banks
    {
        "name": "Chase Bank",
        "sector": "Banking",
        "official_domains": ["chase.com", "jpmorgan.com", "jpmchase.com"],
        "keywords": ["chase bank", "jpmorgan chase", "chase online", "chase fraud"],
    },
    {
        "name": "Bank of America",
        "sector": "Banking",
        "official_domains": ["bankofamerica.com", "bofa.com", "ealerts.bankofamerica.com"],
        "keywords": ["bank of america", "bofa", "bankofamerica"],
    },
    {
        "name": "Wells Fargo",
        "sector": "Banking",
        "official_domains": ["wellsfargo.com"],
        "keywords": ["wells fargo", "wellsfargo"],
    },
    {
        "name": "HDFC Bank",
        "sector": "Banking",
        "official_domains": ["hdfcbank.com", "hdfcbank.net"],
        "keywords": ["hdfc bank", "hdfc netbanking", "hdfc kyc"],
    },
    {
        "name": "State Bank of India",
        "sector": "Banking",
        "official_domains": ["sbi.co.in", "onlinesbi.sbi"],
        "keywords": ["sbi yono", "state bank of india", "onlinesbi"],
    },
    # Technology Companies
    {
        "name": "Microsoft",
        "sector": "Technology",
        "official_domains": ["microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"],
        "keywords": ["microsoft 365", "office 365", "microsoft account", "outlook security", "onedrive", "sharepoint"],
    },
    {
        "name": "Google",
        "sector": "Technology",
        "official_domains": ["google.com", "accounts.google.com", "gmail.com"],
        "keywords": ["google account", "google security", "google workspace", "gmail team", "google drive"],
    },
    {
        "name": "Apple",
        "sector": "Technology",
        "official_domains": ["apple.com", "icloud.com", "email.apple.com"],
        "keywords": ["apple id", "icloud", "apple support", "app store billing"],
    },
    {
        "name": "Amazon",
        "sector": "Online Service",
        "official_domains": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"],
        "keywords": ["amazon prime", "amazon order", "amazon account", "aws billing"],
    },
    {
        "name": "DocuSign",
        "sector": "Online Service",
        "official_domains": ["docusign.com", "docusign.net"],
        "keywords": ["docusign", "review document", "docusign envelope"],
    },
    {
        "name": "Netflix",
        "sector": "Online Service",
        "official_domains": ["netflix.com", "mailer.netflix.com"],
        "keywords": ["netflix", "netflix membership", "netflix payment"],
    },
    # Delivery Services
    {
        "name": "DHL Express",
        "sector": "Delivery Service",
        "official_domains": ["dhl.com", "dhl.de"],
        "keywords": ["dhl express", "dhl parcel", "dhl delivery", "dhl customs"],
    },
    {
        "name": "FedEx",
        "sector": "Delivery Service",
        "official_domains": ["fedex.com"],
        "keywords": ["fedex", "fedex tracking", "fedex delivery"],
    },
    {
        "name": "UPS",
        "sector": "Delivery Service",
        "official_domains": ["ups.com"],
        "keywords": ["ups parcel", "ups delivery", "ups tracking"],
    },
    {
        "name": "USPS",
        "sector": "Delivery Service",
        "official_domains": ["usps.com", "usps.gov"],
        "keywords": ["usps", "postal service", "usps package"],
    },
    # Social Media
    {
        "name": "LinkedIn",
        "sector": "Social Media",
        "official_domains": ["linkedin.com", "e.linkedin.com"],
        "keywords": ["linkedin", "linkedin security", "linkedin message"],
    },
    {
        "name": "Meta / Instagram",
        "sector": "Social Media",
        "official_domains": ["meta.com", "facebook.com", "facebookmail.com", "instagram.com"],
        "keywords": ["meta verified", "instagram copyright", "facebook security", "meta business"],
    },
    # Government Services
    {
        "name": "IRS / Tax Authority",
        "sector": "Government Service",
        "official_domains": ["irs.gov", "incometax.gov.in", "gov.uk"],
        "keywords": ["internal revenue service", "irs tax refund", "tax audit notice", "hmrc refund", "income tax refund"],
    },
    # Universities
    {
        "name": "University Portal",
        "sector": "University",
        "official_domains": [".edu", ".ac.uk", ".ac.in"],
        "keywords": ["university IT desk", "student portal", "faculty email upgrade", "tuition refund", "campus mailbox"],
    },
]

FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "icloud.com",
    "mail.com",
    "gmx.com",
    "yandex.com",
    "zoho.com",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "loan", "work", "gq", "tk", "ml", "cf", "ga",
    "zip", "mov", "cfd", "icu", "buzz", "monster", "rest", "surf", "quest",
    "cam", "shop", "vip", "cc", "ru", "cn", "su",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
    "s.id", "v.gd", "lnkd.in", "qr.ae",
}


def get_brand_domain_map() -> Dict[str, BrandEntry]:
    result: Dict[str, BrandEntry] = {}
    for entry in BRAND_LIBRARY:
        for domain in entry["official_domains"]:
            if not domain.startswith("."):
                result[domain] = entry
    return result
