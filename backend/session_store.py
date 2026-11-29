"""Zero-Permanent-Storage RAM-Only Session Store.

CRITICAL PRIVACY ARCHITECTURE:
- Zero database, zero disk writes, zero persistent cookies or log dumps of email data.
- All user access tokens, scanned reports, monitoring state, and campaign clusters
  live exclusively in Python process RAM and are wiped on disconnect, session clear,
  TTL expiry, or server restart.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EphemeralSession:
    session_id: str
    created_at: float
    expires_at: float
    ttl_seconds: int = 1800
    oauth_state: Optional[str] = None
    gmail_access_token: Optional[str] = None
    gmail_email: Optional[str] = None
    gmail_history_id: Optional[str] = None
    watch_expiration_ms: Optional[int] = None
    monitoring_active: bool = False
    monitor_folders: str = "inbox"  # "inbox" | "spam" | "all"
    auto_scan: bool = True
    last_sync_at: Optional[str] = None
    new_emails_detected: int = 0
    sensitivity: str = "balanced"
    reports: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    report_order: List[str] = field(default_factory=list)
    campaigns: List[Dict[str, Any]] = field(default_factory=list)
    processed_message_ids: set = field(default_factory=set)

    def clear_scan_data(self) -> None:
        """Wipe all scan reports, campaigns, and message tracking strictly in RAM."""
        self.reports.clear()
        self.report_order.clear()
        self.campaigns.clear()
        self.processed_message_ids.clear()
        self.new_emails_detected = 0

    def wipe_all(self) -> None:
        """Wipe all credentials, tokens, and email telemetry from RAM."""
        self.clear_scan_data()
        self.gmail_access_token = None
        self.gmail_email = None
        self.gmail_history_id = None
        self.watch_expiration_ms = None
        self.monitoring_active = False
        self.oauth_state = None


class RamSessionStore:
    """Thread-safe volatile in-memory session manager."""

    def __init__(self, default_ttl_seconds: int = 1800) -> None:
        self._lock = threading.RLock()
        self._sessions: Dict[str, EphemeralSession] = {}
        self._default_ttl = default_ttl_seconds

    def create_session(self, ttl_seconds: Optional[int] = None) -> EphemeralSession:
        with self._lock:
            self.purge_expired()
            sid = secrets.token_urlsafe(32)
            ttl = ttl_seconds or self._default_ttl
            now = time.time()
            sess = EphemeralSession(
                session_id=sid,
                created_at=now,
                expires_at=now + ttl,
                ttl_seconds=ttl,
            )
            self._sessions[sid] = sess
            return sess

    def get_session(self, session_id: str) -> Optional[EphemeralSession]:
        with self._lock:
            self.purge_expired()
            sess = self._sessions.get(session_id)
            if not sess:
                return None
            if time.time() > sess.expires_at:
                sess.wipe_all()
                del self._sessions[session_id]
                return None
            # Sliding expiration refresh
            sess.expires_at = time.time() + sess.ttl_seconds
            return sess

    def clear_session_data(self, session_id: str) -> bool:
        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess:
                return False
            sess.clear_scan_data()
            return True

    def destroy_session(self, session_id: str) -> bool:
        with self._lock:
            sess = self._sessions.pop(session_id, None)
            if not sess:
                return False
            sess.wipe_all()
            return True

    def purge_expired(self) -> int:
        now = time.time()
        expired_ids = [sid for sid, s in self._sessions.items() if now > s.expires_at]
        for sid in expired_ids:
            sess = self._sessions.pop(sid, None)
            if sess:
                sess.wipe_all()
        return len(expired_ids)

    def active_count(self) -> int:
        with self._lock:
            self.purge_expired()
            return len(self._sessions)
