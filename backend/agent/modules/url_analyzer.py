"""Module C: URL Analyzer (Safe, non-interactive static URL & anchor inspection)."""

from __future__ import annotations

import ipaddress
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from ..brand_library import SUSPICIOUS_TLDS, URL_SHORTENERS
from ..models import EmailInput, EvidenceItem, ModuleOutcome, UrlFinding
from .domain_intelligence import detect_lookalike_domain, is_punycode_or_idn
from .sender_analyzer import get_registrable_domain


URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
DOMAIN_IN_TEXT_REGEX = re.compile(r"\b([a-z0-9\-]+\.(?:com|org|net|gov|edu|co\.uk|co\.in|io|me|bank))\b", re.IGNORECASE)
RISKY_PATH_REGEX = re.compile(
    r"/(login|signin|sign-in|verify|verification|confirm|account|secure|update|wallet|banking|password|reset|otp|mfa|owa|webmail|invoice|billing)",
    re.IGNORECASE,
)


class _AnchorExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.anchors: List[Tuple[str, str]] = []
        self._current_href: Optional[str] = None
        self._current_text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "a":
            attr_map = dict(attrs)
            href = attr_map.get("href")
            if href:
                self._current_href = href.strip()
                self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            text = " ".join("".join(self._current_text).split()).strip()
            self.anchors.append((self._current_href, text))
            self._current_href = None
            self._current_text = []


def defang_url(url: str) -> str:
    """Render a URL safe for forensic display so it cannot be accidentally clicked."""
    safe = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    safe = re.sub(r"^http://", "hxxp://", safe, flags=re.IGNORECASE)
    parsed = urlparse(url)
    if parsed.netloc:
        defanged_host = parsed.netloc.replace(".", "[.]")
        safe = safe.replace(parsed.netloc, defanged_host, 1)
    return safe


def _is_ip_host(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Decimal or hex obfuscated IPv4 (e.g. http://3232235777 or 0x7f.0.0.1)
    if re.fullmatch(r"\d{8,10}", clean) or re.fullmatch(r"0x[0-9a-f]+(?:\.0x[0-9a-f]+)*", clean, re.IGNORECASE):
        return True
    return False


def analyze_single_url(raw_url: str, display_text: str = "") -> Tuple[UrlFinding, List[EvidenceItem]]:
    """Inspect a single URL statically without ever opening or fetching it."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cleaned_url = raw_url.strip().rstrip(".,;)>]")
    parsed = urlparse(cleaned_url)
    scheme = (parsed.scheme or "http").lower()
    netloc = parsed.netloc or ""
    host = (parsed.hostname or "").lower().strip(".")
    root = get_registrable_domain(host) if host else ""
    path_preview = (parsed.path or "/")[:120] + (f"?{parsed.query[:60]}" if parsed.query else "")

    findings: List[str] = []
    evidence: List[EvidenceItem] = []
    risk_pts = 0

    is_ip = _is_ip_host(host)
    is_short = root in URL_SHORTENERS or host in URL_SHORTENERS
    is_puny = is_punycode_or_idn(host)
    lookalike = detect_lookalike_domain(host) if host and not is_ip else None
    anchor_mismatch = False
    obfuscated = False
    redirect_suspected = False

    # 1. Credential/user-info @ obfuscation (e.g., https://paypal.com@evil.xyz/login)
    if "@" in netloc:
        obfuscated = True
        risk_pts += 14
        findings.append("URL uses '@' credential obfuscation to disguise true destination host.")
        evidence.append(
            EvidenceItem(
                id=f"url-at-obfuscation-{host}",
                dedup_key=f"url:at_obfuscation:{host}",
                module="url_analyzer",
                category="url_destination",
                title="Obfuscated URL hides true destination behind '@' symbol",
                severity="critical",
                points=14,
                status="detected",
                beginner_explanation=f"A link pretends to lead somewhere else, but browsers ignore everything before '@' and send you to '{host}'.",
                technical_detail=f"Userinfo '@' found in netloc '{netloc}'; real destination hostname is '{host}'.",
                indicator=defang_url(cleaned_url),
            )
        )

    # 2. IP-based URL
    if is_ip:
        risk_pts += 14
        findings.append(f"Link points directly to raw IP address ({host}) instead of a registered domain.")
        evidence.append(
            EvidenceItem(
                id=f"url-ip-host-{host}",
                dedup_key=f"url:ip_based:{host}",
                module="url_analyzer",
                category="url_destination",
                title="Link navigates directly to a raw IP address",
                severity="high",
                points=13,
                status="detected",
                beginner_explanation="Legitimate services rarely send emails linking directly to a numeric IP address instead of their official website name.",
                technical_detail=f"Direct IP hostname '{host}' in URL '{defang_url(cleaned_url)}'.",
                indicator=defang_url(cleaned_url),
            )
        )

    # 3. Lookalike / Typosquatting destination domain
    if lookalike:
        brand, official, reason = lookalike
        risk_pts += 16
        findings.append(f"Destination domain mimics {brand} ({official}).")
        evidence.append(
            EvidenceItem(
                id=f"url-lookalike-{root}",
                dedup_key=f"url:lookalike:{brand.lower()}:{root}",
                module="url_analyzer",
                category="url_destination",
                title=f"Suspicious lookalike destination domain mimicking {brand}",
                severity="critical",
                points=15,
                status="detected",
                beginner_explanation=f"A link in this email leads to '{host}', which looks like {brand}'s site ({official}) but is controlled by someone else.",
                technical_detail=reason,
                indicator=host,
            )
        )

    # 4. Misleading anchor text (displayed URL/domain != href destination)
    if display_text:
        disp_domains = DOMAIN_IN_TEXT_REGEX.findall(display_text.lower())
        for disp_dom in disp_domains:
            disp_root = get_registrable_domain(disp_dom)
            if disp_root and root and disp_root != root:
                anchor_mismatch = True
                risk_pts += 13
                findings.append(f"Misleading link text displays '{disp_dom}' but actually navigates to '{host}'.")
                evidence.append(
                    EvidenceItem(
                        id=f"url-anchor-mismatch-{root}",
                        dedup_key=f"url:anchor_mismatch:{disp_root}:{root}",
                        module="url_analyzer",
                        category="url_destination",
                        title="Misleading link text disguises the real destination",
                        severity="high",
                        points=13,
                        status="detected",
                        beginner_explanation=f"The clickable text shows '{disp_dom}', but clicking it would actually take you to '{host}'.",
                        technical_detail=f"HTML anchor text domain '{disp_dom}' conflicts with href destination '{host}'.",
                        indicator=f"{disp_dom} -> {host}",
                    )
                )
                break

    # 5. URL shortener
    if is_short:
        risk_pts += 7
        findings.append(f"Uses URL shortener ({host}) concealing final destination.")
        evidence.append(
            EvidenceItem(
                id=f"url-shortener-{host}",
                dedup_key=f"url:shortener:{host}",
                module="url_analyzer",
                category="url_destination",
                title=f"Shortened URL ({host}) conceals true destination",
                severity="medium",
                points=7,
                status="detected",
                beginner_explanation="A link shortener hides the real website address. Phishing campaigns frequently use shorteners to bypass filters.",
                technical_detail=f"Shortener domain '{host}' detected; active redirect chasing disabled to protect user privacy and avoid beacon tracking.",
                indicator=defang_url(cleaned_url),
            )
        )

    # 6. Open-redirect / nested URL parameter detection
    decoded_query = unquote(parsed.query or "")
    if re.search(r"(redirect|url|next|continue|dest|goto|return)=https?://", decoded_query, re.IGNORECASE):
        redirect_suspected = True
        risk_pts += 8
        findings.append("URL query parameters contain an embedded redirect target.")
        evidence.append(
            EvidenceItem(
                id=f"url-open-redirect-{host}",
                dedup_key=f"url:redirect_param:{host}",
                module="url_analyzer",
                category="url_destination",
                title="Suspicious redirect parameter embedded in URL",
                severity="medium",
                points=8,
                status="detected",
                beginner_explanation="This link uses a redirect parameter that can bounce you from one website to an untrusted destination.",
                technical_detail=f"Embedded redirect URL parameter detected in query string on host '{host}'.",
                indicator=defang_url(cleaned_url),
            )
        )

    # 7. Punycode / IDN URL
    if is_puny:
        risk_pts += 11
        findings.append("URL hostname uses Punycode / internationalized encoding.")
        evidence.append(
            EvidenceItem(
                id=f"url-punycode-{host}",
                dedup_key=f"url:punycode:{host}",
                module="url_analyzer",
                category="url_destination",
                title="Link uses Punycode / internationalized domain characters",
                severity="high",
                points=11,
                status="detected",
                beginner_explanation="The link address contains hidden international encoding often used to impersonate familiar websites.",
                technical_detail=f"Punycode/non-ASCII hostname '{host}'.",
                indicator=host,
            )
        )

    # 8. Excessive subdomain depth or suspicious TLD + risky credential path
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    subdomain_depth = max(0, len(host.split(".")) - len(root.split("."))) if root else 0
    if subdomain_depth >= 3:
        risk_pts += 7
        findings.append(f"Deeply nested subdomains ({subdomain_depth} levels) may mimic legitimate brands.")
        evidence.append(
            EvidenceItem(
                id=f"url-deep-sub-{host}",
                dedup_key=f"url:deep_subdomain:{root}",
                module="url_analyzer",
                category="url_destination",
                title="Suspiciously deep subdomain structure",
                severity="medium",
                points=7,
                status="detected",
                beginner_explanation=f"The web address '{host}' stacks many subdomains to push the real domain ({root}) out of sight.",
                technical_detail=f"Subdomain depth={subdomain_depth} on registrable domain '{root}'.",
                indicator=host,
            )
        )

    if tld in SUSPICIOUS_TLDS:
        risk_pts += 6
        findings.append(f"Destination uses high-risk TLD (.{tld}).")
        evidence.append(
            EvidenceItem(
                id=f"url-suspicious-tld-{root}",
                dedup_key=f"url:suspicious_tld:{root}",
                module="url_analyzer",
                category="url_destination",
                title=f"Link leads to a high-abuse top-level domain (.{tld})",
                severity="medium",
                points=6,
                status="detected",
                beginner_explanation=f"The destination website ends in '.{tld}', which is disproportionately abused for phishing pages.",
                technical_detail=f"Destination '{host}' uses watchlist TLD '.{tld}'.",
                indicator=host,
            )
        )

    if "%2f" in cleaned_url.lower() or "%40" in cleaned_url.lower() or len(re.findall(r"%[0-9a-f]{2}", cleaned_url, re.I)) >= 6:
        obfuscated = True
        risk_pts += 6
        findings.append("Heavy percent-encoding / URL obfuscation detected.")
        evidence.append(
            EvidenceItem(
                id=f"url-encoded-{host}",
                dedup_key=f"url:encoded_obfuscation:{host}",
                module="url_analyzer",
                category="url_destination",
                title="Heavily encoded or obfuscated link structure",
                severity="medium",
                points=6,
                status="detected",
                beginner_explanation="Parts of this link are encoded to conceal where it leads or evade security scanners.",
                technical_detail=f"Excessive percent-encoding in URL on host '{host}'.",
                indicator=defang_url(cleaned_url),
            )
        )

    if RISKY_PATH_REGEX.search(parsed.path or "") and (tld in SUSPICIOUS_TLDS or lookalike or is_ip or scheme == "http"):
        risk_pts += 5
        findings.append("Credential/account path combined with untrusted domain or insecure HTTP.")
        if scheme == "http":
            evidence.append(
                EvidenceItem(
                    id=f"url-insecure-http-{host}",
                    dedup_key=f"url:http_credential_path:{host}",
                    module="url_analyzer",
                    category="url_destination",
                    title="Unencrypted HTTP link leading to an account or login path",
                    severity="medium",
                    points=6,
                    status="detected",
                    beginner_explanation="This link asks you to visit an account or login page over unencrypted HTTP rather than HTTPS.",
                    technical_detail=f"Plain HTTP scheme with sensitive path '{parsed.path[:60]}' on '{host}'.",
                    indicator=defang_url(cleaned_url),
                )
            )

    if risk_pts >= 14:
        risk_level = "High"
    elif risk_pts >= 8:
        risk_level = "Suspicious"
    elif risk_pts >= 4:
        risk_level = "Caution"
    else:
        risk_level = "Low"

    finding = UrlFinding(
        raw_url=cleaned_url,
        defanged_url=defang_url(cleaned_url),
        display_text=display_text or cleaned_url[:80],
        destination_domain=host or "(invalid host)",
        scheme=scheme,
        path_preview=path_preview,
        is_shortener=is_short,
        is_ip_based=is_ip,
        is_punycode=is_puny,
        is_lookalike=lookalike is not None,
        lookalike_target=lookalike[1] if lookalike else None,
        anchor_mismatch=anchor_mismatch,
        obfuscated=obfuscated,
        redirect_chain_suspected=redirect_suspected,
        risk_level=risk_level,
        findings=findings,
        reputation_checked_at=now_iso,
    )
    return finding, evidence


def analyze_urls(email_data: EmailInput) -> ModuleOutcome:
    started = time.perf_counter()
    url_pairs: List[Tuple[str, str]] = []
    seen_urls: Dict[str, str] = {}

    # 1. Extract HTML anchors first so we preserve displayed anchor text
    if email_data.body_html:
        parser = _AnchorExtractor()
        try:
            parser.feed(email_data.body_html)
        except Exception:
            pass
        for href, text in parser.anchors:
            if href.lower().startswith(("http://", "https://")):
                seen_urls[href] = text
                url_pairs.append((href, text))

    # 2. Extract plain-text URLs
    for text_blob in (email_data.body_text, email_data.subject):
        for match in URL_REGEX.findall(text_blob or ""):
            cleaned = match.rstrip(".,;)>]")
            if cleaned not in seen_urls:
                seen_urls[cleaned] = ""
                url_pairs.append((cleaned, ""))

    # 3. Also inspect any safely decoded QR payloads that are URLs
    for qr_payload in email_data.qr_payloads:
        if qr_payload.lower().startswith(("http://", "https://")) and qr_payload not in seen_urls:
            seen_urls[qr_payload] = "[QR Code Destination]"
            url_pairs.append((qr_payload, "[QR Code Destination]"))

    findings: List[UrlFinding] = []
    evidence: List[EvidenceItem] = []

    for raw_url, disp_text in url_pairs[:25]:
        finding, ev_list = analyze_single_url(raw_url, disp_text)
        findings.append(finding)
        evidence.extend(ev_list)

    return ModuleOutcome(
        module_name="url_analyzer",
        status="completed",
        duration_ms=(time.perf_counter() - started) * 1000,
        evidence=evidence,
        metadata={
            "url_count": len(findings),
            "urls": [f.to_dict() for f in findings],
            "unique_domains": sorted({f.destination_domain for f in findings if f.destination_domain}),
        },
    )
