"""Scam Detector V3.0 — Standalone FastAPI Backend.

Features:
- Strictly Read-Only Gmail Scope: https://www.googleapis.com/auth/gmail.readonly
- Zero Database / Zero Permanent Storage (RAM-only ephemeral session state)
- Zero External AI / LLM dependencies (100% Python rule-based Security Agent)
- Complete 16-endpoint REST API + Google Cloud Pub/Sub push handler & Gmail users.watch renewal
- Safe ownership validation & CSRF/OAuth state checks
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from .agent.campaign_detector import detect_campaigns
from .agent.email_parser import parse_gmail_api_message, parse_raw_eml
from .agent.modules.threat_intel import get_feed_catalog, lookup_indicator
from .agent.orchestrator import SecurityAgent
from .session_store import EphemeralSession, RamSessionStore


REQUIRED_GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
MESSAGE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{4,128}$")

app = FastAPI(
    title="Scam Detector V3.0 Security API",
    version="3.0.0",
    description="Zero-permanent-storage Gmail security monitoring & forensic investigation API.",
)

allowed_origin = os.getenv("APP_URL", "http://localhost:3000").rstrip("/")
allowed_origins = [allowed_origin, "http://localhost:3000", "http://127.0.0.1:3000"]
vercel_url = os.getenv("VERCEL_URL", "").strip()
if vercel_url:
    vercel_origin = vercel_url if vercel_url.startswith("http") else f"https://{vercel_url}"
    allowed_origins.append(vercel_origin.rstrip("/"))
vercel_prod_url = os.getenv("VERCEL_PROJECT_PRODUCTION_URL", "").strip()
if vercel_prod_url:
    prod_origin = vercel_prod_url if vercel_prod_url.startswith("http") else f"https://{vercel_prod_url}"
    allowed_origins.append(prod_origin.rstrip("/"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(dict.fromkeys(allowed_origins)),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Session-ID", "X-Requested-With"],
)


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    msg = str(exc.detail) if exc.detail is not None else f"Request failed ({exc.status_code})"
    return JSONResponse(status_code=exc.status_code, content={"error": msg, "detail": msg})


session_store = RamSessionStore(default_ttl_seconds=int(os.getenv("SESSION_TTL_MINUTES", "30")) * 60)
security_agent = SecurityAgent()


class SingleScanRequest(BaseModel):
    sensitivity: Optional[str] = None


class BatchScanRequest(BaseModel):
    message_ids: List[str] = Field(default_factory=list, max_length=25)
    sensitivity: str = Field(default="balanced")


class RawScanRequest(BaseModel):
    raw_eml: str = Field(..., min_length=10, max_length=250_000)
    sensitivity: str = Field(default="balanced")


class MonitorStartRequest(BaseModel):
    folders: str = Field(default="inbox")  # "inbox" | "spam" | "all"
    sensitivity: str = Field(default="balanced")


class MonitorSyncRequest(BaseModel):
    initial_scan: bool = Field(default=False)
    history_id: Optional[str] = None
    processed_message_ids: List[str] = Field(default_factory=list, max_length=200)
    folders: Optional[str] = None
    sensitivity: Optional[str] = None


class SessionSettingsRequest(BaseModel):
    sensitivity: Optional[str] = None
    folders: Optional[str] = None
    auto_scan: Optional[bool] = None
    ttl_minutes: Optional[int] = None


class IndicatorLookupRequest(BaseModel):
    indicator: str = Field(..., min_length=2, max_length=512)


def _build_analytics(sess: EphemeralSession) -> Dict[str, Any]:
    reports = [sess.reports[rid] for rid in sess.report_order if rid in sess.reports]
    safe_emails = 0
    caution_emails = 0
    suspicious_emails = 0
    high_risk_emails = 0

    category_counts = {
        "Sender & Domain": 0,
        "URL & Destination": 0,
        "Auth & Headers": 0,
        "Social Engineering": 0,
        "Brand Impersonation": 0,
        "Attachments & QR": 0,
    }
    cat_key_map = {
        "sender_domain": "Sender & Domain",
        "url_destination": "URL & Destination",
        "auth_headers": "Auth & Headers",
        "social_engineering": "Social Engineering",
        "brand_impersonation": "Brand Impersonation",
        "attachments_qr": "Attachments & QR",
    }

    technique_counts: Dict[str, int] = {}
    sender_risk_map: Dict[str, Dict[str, Any]] = {}
    auth_outcomes = {
        "SPF": {"pass": 0, "fail": 0, "unavailable": 0},
        "DKIM": {"pass": 0, "fail": 0, "unavailable": 0},
        "DMARC": {"pass": 0, "fail": 0, "unavailable": 0},
    }
    risk_histogram = [0, 0, 0, 0, 0]
    timeline: List[Dict[str, Any]] = []

    for r in reports:
        score = int(r.get("risk_score", 0) or 0)
        cls = str(r.get("classification", "Low Risk"))
        if cls == "High Risk":
            high_risk_emails += 1
        elif cls == "Suspicious":
            suspicious_emails += 1
        elif cls == "Caution":
            caution_emails += 1
        else:
            safe_emails += 1

        bucket_idx = min(4, max(0, score // 20))
        risk_histogram[bucket_idx] += 1

        overview = r.get("email_overview") or {}
        sender = str(overview.get("sender") or "unknown")
        if sender not in sender_risk_map:
            sender_risk_map[sender] = {"sender": sender, "count": 1, "maxScore": score}
        else:
            sender_risk_map[sender]["count"] += 1
            sender_risk_map[sender]["maxScore"] = max(sender_risk_map[sender]["maxScore"], score)

        for b in r.get("score_breakdown") or []:
            key = str(b.get("category_key") or "")
            if int(b.get("score", 0) or 0) > 0 and key in cat_key_map:
                category_counts[cat_key_map[key]] += 1

        for ev in r.get("evidence") or []:
            if ev.get("status") in ("detected", "failed_check"):
                title = str(ev.get("title") or "")
                if title:
                    technique_counts[title] = technique_counts.get(title, 0) + 1

        for chk in r.get("auth_checks") or []:
            mech = str(chk.get("mechanism") or "")
            st = str(chk.get("status") or "unavailable")
            if mech in auth_outcomes:
                if st == "pass":
                    auth_outcomes[mech]["pass"] += 1
                elif st in ("fail", "softfail"):
                    auth_outcomes[mech]["fail"] += 1
                else:
                    auth_outcomes[mech]["unavailable"] += 1

        ts = str(r.get("analyzed_at") or "")
        time_label = ts[11:19] if len(ts) >= 19 else "--:--"
        timeline.append({
            "label": time_label,
            "score": score,
            "classification": cls,
            "subject": str(overview.get("subject") or "(No Subject)")[:42],
        })

    top_techniques = [
        {"name": name, "count": count}
        for name, count in sorted(technique_counts.items(), key=lambda x: x[1], reverse=True)[:8]
    ]
    suspicious_senders = sorted(
        [s for s in sender_risk_map.values() if s["maxScore"] >= 20],
        key=lambda s: (-s["maxScore"], -s["count"]),
    )[:8]

    return {
        "session_id": sess.session_id,
        "expires_at": datetime.fromtimestamp(sess.expires_at, tz=timezone.utc).isoformat(),
        "ttl_minutes": round(sess.ttl_seconds / 60),
        "total_scanned": len(reports),
        "safe_emails": safe_emails,
        "caution_emails": caution_emails,
        "suspicious_emails": suspicious_emails,
        "high_risk_emails": high_risk_emails,
        "threats_detected": suspicious_emails + high_risk_emails,
        "monitoring_active": sess.monitoring_active,
        "gmail_connected": bool(sess.gmail_email),
        "gmail_email": sess.gmail_email,
        "last_sync_at": sess.last_sync_at,
        "category_distribution": category_counts,
        "risk_histogram": risk_histogram,
        "top_techniques": top_techniques,
        "suspicious_senders": suspicious_senders,
        "auth_outcomes": auth_outcomes,
        "timeline": list(reversed(timeline)),
        "campaigns": sess.campaigns,
        "reports": reports,
    }


def _get_or_create_session(x_session_id: Optional[str] = Header(default=None)) -> EphemeralSession:
    if x_session_id:
        sess = session_store.get_session(x_session_id)
        if sess:
            return sess
    return session_store.create_session()


def _extract_bearer_token(
    authorization: Optional[str] = Header(default=None),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> str:
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            return token
    if sess.gmail_access_token:
        return sess.gmail_access_token
    raise HTTPException(status_code=401, detail="Gmail account is not connected. Sign in with Gmail first.")


async def _gmail_request(token: str, method: str, path: str, params: Optional[Dict[str, Any]] = None, json_body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    url = f"{GMAIL_API_BASE}{path}"
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.request(method, url, headers=headers, params=params, json=json_body)
    if resp.status_code == 401:
        raise HTTPException(status_code=401, detail="Gmail access token expired or revoked. Please reconnect Gmail.")
    if resp.status_code == 403:
        google_msg = ""
        google_reason = ""
        try:
            err_payload = resp.json().get("error") or {}
            google_msg = str(err_payload.get("message") or "")
            errors_list = err_payload.get("errors") or []
            if errors_list and isinstance(errors_list[0], dict):
                google_reason = str(errors_list[0].get("reason") or "")
        except Exception:
            pass

        lower_msg = google_msg.lower()
        if google_reason == "accessNotConfigured" or "has not been used in project" in lower_msg or "it is disabled" in lower_msg:
            raise HTTPException(
                status_code=403,
                detail="Gmail API is disabled in your Google Cloud project. Enable Gmail API in Google Cloud Console and retry in 1 minute.",
            )
        if google_reason == "insufficientPermissions" or "insufficient authentication scopes" in lower_msg:
            raise HTTPException(
                status_code=403,
                detail="Gmail read-only permission was not checked on Google's consent screen. Reconnect Gmail and tick 'View your email messages and settings'.",
            )
        detail = f"Gmail API 403: {google_msg}" if google_msg else "Insufficient Gmail permissions or API rate limit reached."
        raise HTTPException(status_code=403, detail=detail)
    if resp.status_code == 429:
        raise HTTPException(status_code=429, detail="Gmail API rate limit exceeded. Please retry shortly.")
    if resp.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"Gmail API error ({resp.status_code}).")
    return resp.json()


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "product": "Scam Detector V3.0",
        "engine": "Python Rule-Based Security Agent",
        "v2_adapter_mode": security_agent.v2_adapter.mode,
        "database": "disabled",
        "permanent_storage": "disabled",
        "external_ai": "disabled",
        "required_gmail_scope": REQUIRED_GMAIL_SCOPE,
        "pubsub_configured": bool(os.getenv("GMAIL_PUBSUB_TOPIC")),
        "active_ram_sessions": session_store.active_count(),
    }


@app.get("/api/auth/google")
async def auth_google(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    client_id = os.getenv("GOOGLE_CLIENT_ID")
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI")
    if not client_id or not redirect_uri:
        raise HTTPException(
            status_code=503,
            detail="GOOGLE_CLIENT_ID and GOOGLE_REDIRECT_URI must be configured in environment variables for standalone server OAuth.",
        )
    state = secrets.token_urlsafe(24)
    sess.oauth_state = state
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": f"{REQUIRED_GMAIL_SCOPE} email profile",
        "access_type": "online",  # Never request persistent offline refresh tokens
        "include_granted_scopes": "true",
        "state": f"{sess.session_id}:{state}",
        "prompt": "consent",
    }
    return {
        "auth_url": f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}",
        "session_id": sess.session_id,
        "scope": REQUIRED_GMAIL_SCOPE,
    }


@app.get("/api/auth/callback")
async def auth_callback(code: str = Query(...), state: str = Query(...)) -> RedirectResponse:
    if ":" not in state:
        raise HTTPException(status_code=400, detail="Invalid OAuth state parameter.")
    sid, csrf_token = state.split(":", 1)
    sess = session_store.get_session(sid)
    if not sess or not sess.oauth_state or not hmac.compare_digest(sess.oauth_state, csrf_token):
        raise HTTPException(status_code=400, detail="OAuth CSRF state validation failed.")
    sess.oauth_state = None

    client_id = os.getenv("GOOGLE_CLIENT_ID", "")
    client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "")
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI", "")

    async with httpx.AsyncClient(timeout=15.0) as client:
        token_resp = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )
    if token_resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Google OAuth token exchange failed.")

    token_data = token_resp.json()
    granted_scope = str(token_data.get("scope", ""))
    if REQUIRED_GMAIL_SCOPE not in granted_scope:
        raise HTTPException(status_code=403, detail="Required read-only Gmail permission was not granted.")

    # Store access token strictly in RAM (never in DB or disk; never exposed to frontend JS)
    sess.gmail_access_token = token_data.get("access_token")
    return RedirectResponse(url=f"{allowed_origin}/?gmail_connected=1", status_code=302)


@app.get("/api/gmail/profile")
async def gmail_profile(
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    profile = await _gmail_request(token, "GET", "/profile")
    sess.gmail_email = profile.get("emailAddress")
    if not sess.gmail_history_id and profile.get("historyId"):
        sess.gmail_history_id = str(profile.get("historyId"))
    return {
        "session_id": sess.session_id,
        "email_address": profile.get("emailAddress"),
        "messages_total": profile.get("messagesTotal", 0),
        "threads_total": profile.get("threadsTotal", 0),
        "history_id": profile.get("historyId"),
        "permission": "Read-Only (gmail.readonly)",
    }


@app.get("/api/gmail/emails")
async def list_gmail_emails(
    q: str = Query(default="", max_length=200),
    folder: str = Query(default="inbox"),
    page_token: Optional[str] = Query(default=None),
    max_results: int = Query(default=15, ge=1, le=30),
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    params: Dict[str, Any] = {"maxResults": max_results}
    if q:
        params["q"] = q
    if page_token:
        params["pageToken"] = page_token
    if folder == "inbox":
        params["labelIds"] = "INBOX"
    elif folder == "spam":
        params["labelIds"] = "SPAM"
        params["includeSpamTrash"] = "true"
    elif folder == "all":
        params["includeSpamTrash"] = "true"

    listing = await _gmail_request(token, "GET", "/messages", params=params)
    messages = listing.get("messages") or []
    existing_by_msg_id = {str(r.get("message_id") or ""): r for r in sess.reports.values()}

    async def _fetch_summary(msg_ref: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = str(msg_ref.get("id", ""))
        if not MESSAGE_ID_RE.match(mid):
            return None
        try:
            meta = await _gmail_request(
                token,
                "GET",
                f"/messages/{mid}",
                params=[("format", "metadata"), ("metadataHeaders", "From"), ("metadataHeaders", "Subject"), ("metadataHeaders", "Date")],  # type: ignore
            )
            hdrs = {h["name"].lower(): h["value"] for h in (meta.get("payload") or {}).get("headers") or []}
            existing_report = existing_by_msg_id.get(mid)
            return {
                "message_id": mid,
                "sender": hdrs.get("from", "Unknown sender"),
                "subject": hdrs.get("subject", "(No Subject)"),
                "received_at": hdrs.get("date", ""),
                "labels": meta.get("labelIds") or [],
                "snippet": meta.get("snippet", ""),
                "scanned": existing_report is not None,
                "report_id": existing_report.get("report_id") if existing_report else None,
                "risk_score": existing_report.get("risk_score") if existing_report else None,
                "classification": existing_report.get("classification") if existing_report else None,
                "main_detection_reason": existing_report.get("main_detection_reason") if existing_report else None,
            }
        except Exception:
            return None

    fetched = await asyncio.gather(*[_fetch_summary(m) for m in messages[:max_results]])
    summaries = [item for item in fetched if item is not None]

    return {
        "session_id": sess.session_id,
        "emails": summaries,
        "next_page_token": listing.get("nextPageToken"),
        "result_size_estimate": listing.get("resultSizeEstimate", len(summaries)),
    }


@app.get("/api/gmail/message-ids")
async def list_gmail_message_ids(
    q: str = Query(default="", max_length=200),
    folder: str = Query(default="all"),
    page_token: Optional[str] = Query(default=None),
    max_results: int = Query(default=500, ge=1, le=500),
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    params: Dict[str, Any] = {"maxResults": max_results}
    if q:
        params["q"] = q
    if page_token:
        params["pageToken"] = page_token
    if folder == "inbox":
        params["labelIds"] = "INBOX"
    elif folder == "spam":
        params["labelIds"] = "SPAM"
        params["includeSpamTrash"] = "true"
    elif folder == "all":
        params["includeSpamTrash"] = "true"

    listing = await _gmail_request(token, "GET", "/messages", params=params)
    message_ids = [
        str(m.get("id", ""))
        for m in (listing.get("messages") or [])
        if MESSAGE_ID_RE.match(str(m.get("id", "")))
    ]
    return {
        "session_id": sess.session_id,
        "message_ids": message_ids,
        "next_page_token": listing.get("nextPageToken"),
        "result_size_estimate": listing.get("resultSizeEstimate", len(message_ids)),
    }


@app.get("/api/gmail/email/{message_id}")
async def get_gmail_email_metadata(
    message_id: str,
    token: str = Depends(_extract_bearer_token),
) -> Dict[str, Any]:
    if not MESSAGE_ID_RE.match(message_id):
        raise HTTPException(status_code=400, detail="Invalid Gmail message ID format.")
    full_msg = await _gmail_request(token, "GET", f"/messages/{message_id}", params={"format": "full"})
    parsed = parse_gmail_api_message(full_msg)
    return {
        "message_id": parsed.message_id,
        "sender": parsed.sender,
        "sender_display_name": parsed.sender_display_name,
        "recipient": parsed.recipient,
        "reply_to": parsed.reply_to,
        "subject": parsed.subject,
        "received_at": parsed.received_at,
        "labels": parsed.labels,
        "attachment_count": len(parsed.attachments),
    }


@app.post("/api/scan/email/{message_id}")
async def scan_gmail_email(
    message_id: str,
    sensitivity: Optional[str] = Query(default=None),
    body: Optional[SingleScanRequest] = Body(default=None),
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    if not MESSAGE_ID_RE.match(message_id):
        raise HTTPException(status_code=400, detail="Invalid Gmail message ID format.")
    effective_sensitivity = (body.sensitivity if body and body.sensitivity else None) or sensitivity or sess.sensitivity or "balanced"
    full_msg = await _gmail_request(token, "GET", f"/messages/{message_id}", params={"format": "full"})
    parsed = parse_gmail_api_message(full_msg, source="live_gmail")
    report = security_agent.analyze_email(parsed, sensitivity=effective_sensitivity)

    rid = str(report["report_id"])
    sess.reports[rid] = report
    sess.report_order = [rid, *[x for x in sess.report_order if x != rid]]
    sess.processed_message_ids.add(message_id)
    sess.campaigns = detect_campaigns(list(sess.reports.values()))

    return {"session_id": sess.session_id, "report": report, "campaigns": sess.campaigns}


@app.post("/api/scan/batch")
async def scan_batch(
    req: BatchScanRequest,
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    semaphore = asyncio.Semaphore(5)

    async def _fetch_and_analyze(mid: str) -> Dict[str, Any]:
        if not MESSAGE_ID_RE.match(mid):
            return {"ok": False, "message_id": mid, "error": "Invalid message ID"}
        async with semaphore:
            try:
                full_msg = await _gmail_request(token, "GET", f"/messages/{mid}", params={"format": "full"})
                parsed = parse_gmail_api_message(full_msg, source="live_gmail")
                report = security_agent.analyze_email(parsed, sensitivity=req.sensitivity)
                return {"ok": True, "message_id": mid, "report": report}
            except HTTPException as exc:
                return {"ok": False, "message_id": mid, "error": str(exc.detail), "status": exc.status_code}
            except Exception as exc:
                return {"ok": False, "message_id": mid, "error": str(exc)}

    results = await asyncio.gather(*[_fetch_and_analyze(mid) for mid in req.message_ids[:25]])
    for item in results:
        if item.get("ok"):
            report = item["report"]
            rid = str(report["report_id"])
            sess.reports[rid] = report
            sess.report_order = [rid, *[x for x in sess.report_order if x != rid]]
            sess.processed_message_ids.add(item["message_id"])
            reports.append(report)
        else:
            errors.append({"message_id": item["message_id"], "error": str(item.get("error") or "Scan error")})

    sess.campaigns = detect_campaigns(list(sess.reports.values()))
    return {"session_id": sess.session_id, "reports": reports, "errors": errors, "campaigns": sess.campaigns}


@app.post("/api/scan/raw")
async def scan_raw_email(
    req: RawScanRequest,
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    parsed = parse_raw_eml(req.raw_eml, message_id=f"manual-{secrets.token_hex(4)}", source="manual_paste")
    report = security_agent.analyze_email(parsed, sensitivity=req.sensitivity)
    rid = str(report["report_id"])
    sess.reports[rid] = report
    sess.report_order = [rid, *[x for x in sess.report_order if x != rid]]
    sess.campaigns = detect_campaigns(list(sess.reports.values()))
    return {"session_id": sess.session_id, "report": report, "campaigns": sess.campaigns}


@app.get("/api/monitor/status")
async def monitor_status(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    pubsub_topic = os.getenv("GMAIL_PUBSUB_TOPIC", "")
    return {
        "session_id": sess.session_id,
        "gmail_connected": bool(sess.gmail_email),
        "gmail_email": sess.gmail_email,
        "monitoring_active": sess.monitoring_active,
        "folders": sess.monitor_folders,
        "auto_scan": sess.auto_scan,
        "sensitivity": sess.sensitivity,
        "last_sync_at": sess.last_sync_at,
        "total_processed": len(sess.reports),
        "new_emails_detected": sess.new_emails_detected,
        "pubsub_configured": bool(pubsub_topic),
        "watch_expiration_ms": sess.watch_expiration_ms,
        "health": "Active (RAM Sync)" if sess.monitoring_active else "Idle",
        "mode_description": (
            "Google Cloud Pub/Sub Push + Gmail history.list Recovery"
            if pubsub_topic
            else "Periodic Gmail history.list Synchronization (Pub/Sub push not configured)"
        ),
    }


@app.post("/api/monitor/start")
async def monitor_start(
    req: MonitorStartRequest,
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    profile = await _gmail_request(token, "GET", "/profile")
    sess.gmail_email = str(profile.get("emailAddress") or sess.gmail_email or "")
    if profile.get("historyId"):
        sess.gmail_history_id = str(profile.get("historyId"))
    sess.monitoring_active = True
    sess.monitor_folders = req.folders if req.folders in ("inbox", "spam", "all") else "inbox"
    sess.sensitivity = req.sensitivity if req.sensitivity in ("low", "balanced", "high") else "balanced"
    sess.last_sync_at = datetime.now(timezone.utc).isoformat()

    pubsub_topic = os.getenv("GMAIL_PUBSUB_TOPIC", "")
    watch_registered = False
    if pubsub_topic:
        label_ids = ["INBOX"] if sess.monitor_folders == "inbox" else ["INBOX", "SPAM"]
        watch_resp = await _gmail_request(
            token,
            "POST",
            "/watch",
            json_body={"topicName": pubsub_topic, "labelIds": label_ids, "labelFilterAction": "include"},
        )
        sess.gmail_history_id = str(watch_resp.get("historyId", sess.gmail_history_id or ""))
        sess.watch_expiration_ms = int(watch_resp.get("expiration", 0) or 0) or None
        watch_registered = True

    return {
        "session_id": sess.session_id,
        "monitoring_active": True,
        "gmail_email": sess.gmail_email,
        "folders": sess.monitor_folders,
        "history_id": sess.gmail_history_id,
        "watch_registered": watch_registered,
        "watch_expiration_ms": sess.watch_expiration_ms,
        "last_sync_at": sess.last_sync_at,
    }


@app.post("/api/monitor/stop")
async def monitor_stop(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    sess.monitoring_active = False
    return {"session_id": sess.session_id, "monitoring_active": False}


@app.post("/api/monitor/sync")
async def monitor_sync(
    req: Optional[MonitorSyncRequest] = Body(default=None),
    token: str = Depends(_extract_bearer_token),
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    payload = req or MonitorSyncRequest()
    if payload.folders in ("inbox", "spam", "all"):
        sess.monitor_folders = payload.folders
    if payload.sensitivity in ("low", "balanced", "high"):
        sess.sensitivity = payload.sensitivity
    if payload.history_id and not sess.gmail_history_id:
        sess.gmail_history_id = payload.history_id

    known_processed = set(sess.processed_message_ids)
    for mid in payload.processed_message_ids:
        if MESSAGE_ID_RE.match(mid):
            known_processed.add(mid)

    candidate_ids: List[str] = []
    if sess.gmail_history_id:
        try:
            hist = await _gmail_request(
                token,
                "GET",
                "/history",
                params={"startHistoryId": sess.gmail_history_id, "historyTypes": "messageAdded"},
            )
            if hist.get("historyId"):
                sess.gmail_history_id = str(hist.get("historyId"))
            for rec in hist.get("history") or []:
                for added in rec.get("messagesAdded") or []:
                    mid = str((added.get("message") or {}).get("id") or "")
                    if mid and MESSAGE_ID_RE.match(mid) and mid not in known_processed:
                        candidate_ids.append(mid)
        except Exception:
            profile = await _gmail_request(token, "GET", "/profile")
            sess.gmail_history_id = str(profile.get("historyId")) if profile.get("historyId") else None

    if not candidate_ids and payload.initial_scan:
        params: Dict[str, Any] = {"maxResults": 15}
        if sess.monitor_folders == "inbox":
            params["labelIds"] = "INBOX"
        elif sess.monitor_folders == "spam":
            params["labelIds"] = "SPAM"
            params["includeSpamTrash"] = "true"
        else:
            params["includeSpamTrash"] = "true"
        recent = await _gmail_request(token, "GET", "/messages", params=params)
        for m in recent.get("messages") or []:
            mid = str(m.get("id") or "")
            if mid and MESSAGE_ID_RE.match(mid) and mid not in known_processed:
                candidate_ids.append(mid)

    unique_ids = list(dict.fromkeys(candidate_ids))[:15]
    new_reports: List[Dict[str, Any]] = []
    for mid in unique_ids:
        full_msg = await _gmail_request(token, "GET", f"/messages/{mid}", params={"format": "full"})
        parsed = parse_gmail_api_message(full_msg, source="live_gmail")
        report = security_agent.analyze_email(parsed, sensitivity=sess.sensitivity)
        rid = str(report["report_id"])
        sess.reports[rid] = report
        sess.report_order = [rid, *[x for x in sess.report_order if x != rid]]
        sess.processed_message_ids.add(mid)
        sess.new_emails_detected += 1
        new_reports.append(report)

    sess.last_sync_at = datetime.now(timezone.utc).isoformat()
    if new_reports:
        sess.campaigns = detect_campaigns(list(sess.reports.values()))

    return {
        "session_id": sess.session_id,
        "history_id": sess.gmail_history_id,
        "last_sync_at": sess.last_sync_at,
        "new_reports": new_reports,
        "total_processed": len(sess.reports),
        "new_emails_detected": sess.new_emails_detected,
        "campaigns": sess.campaigns,
    }


@app.post("/api/pubsub/notifications")
async def pubsub_notifications(request: Request, token: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    expected = os.getenv("PUBSUB_VERIFICATION_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="PUBSUB_VERIFICATION_TOKEN is not configured on this server.")
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=403, detail="Unauthorized Pub/Sub push notification.")

    envelope = await request.json()
    msg_data_b64 = ((envelope.get("message") or {}).get("data")) or ""
    decoded = json.loads(base64.b64decode(msg_data_b64).decode("utf-8")) if msg_data_b64 else {}
    return {
        "acknowledged": True,
        "history_id": decoded.get("historyId"),
        "note": "Notification accepted for RAM-only history.list incremental synchronization.",
    }


@app.get("/api/analytics/session")
async def analytics_session(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    return _build_analytics(sess)


@app.get("/api/investigation/{session_report_id}")
async def get_investigation(
    session_report_id: str,
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    report = sess.reports.get(session_report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Investigation report not found in active RAM session.")
    return {"session_id": sess.session_id, "report": report}


@app.get("/api/threat-intel")
async def threat_intel_catalog(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    session_indicators: List[Dict[str, Any]] = []
    for rep in sess.reports.values():
        for u in rep.get("urls") or []:
            if u.get("risk_level") in ("High", "Suspicious") or u.get("is_lookalike"):
                session_indicators.append({
                    "report_id": rep.get("report_id"),
                    "indicator": u.get("destination_domain"),
                    "defanged": u.get("defanged_url"),
                    "type": "Lookalike Domain" if u.get("is_lookalike") else "Suspicious URL Indicator",
                    "source": u.get("reputation_source"),
                    "status": u.get("reputation_status"),
                    "checked_at": u.get("reputation_checked_at"),
                })
    return {
        "session_id": sess.session_id,
        **get_feed_catalog(),
        "session_indicators": session_indicators,
    }


@app.post("/api/threat-intel/lookup")
async def threat_intel_lookup(req: IndicatorLookupRequest) -> Dict[str, Any]:
    return lookup_indicator(req.indicator)


@app.post("/api/session/settings")
async def session_settings(
    req: SessionSettingsRequest,
    sess: EphemeralSession = Depends(_get_or_create_session),
) -> Dict[str, Any]:
    if req.sensitivity in ("low", "balanced", "high"):
        sess.sensitivity = req.sensitivity
    if req.folders in ("inbox", "spam", "all"):
        sess.monitor_folders = req.folders
    if isinstance(req.auto_scan, bool):
        sess.auto_scan = req.auto_scan
    if isinstance(req.ttl_minutes, int) and 5 <= req.ttl_minutes <= 120:
        sess.ttl_seconds = req.ttl_minutes * 60
        sess.expires_at = time.time() + sess.ttl_seconds
    return {
        "session_id": sess.session_id,
        "sensitivity": sess.sensitivity,
        "folders": sess.monitor_folders,
        "auto_scan": sess.auto_scan,
        "ttl_minutes": round(sess.ttl_seconds / 60),
        "expires_at": datetime.fromtimestamp(sess.expires_at, tz=timezone.utc).isoformat(),
    }


@app.post("/api/session/clear")
async def clear_session(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    sess.clear_scan_data()
    return {
        "session_id": sess.session_id,
        "cleared": True,
        "message": "All temporary scan results, statistics, and campaign clusters were wiped from RAM.",
    }


@app.post("/api/auth/disconnect")
async def disconnect_auth(sess: EphemeralSession = Depends(_get_or_create_session)) -> Dict[str, Any]:
    session_store.destroy_session(sess.session_id)
    return {
        "disconnected": True,
        "message": "Gmail disconnected and all session credentials and scan memory purged.",
    }
