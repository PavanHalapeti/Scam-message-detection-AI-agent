/**
 * Tab-scoped volatile session storage helpers for Gmail OAuth connection state.
 * Stores ONLY the short-lived OAuth access token, expiry timestamp, and monitoring
 * toggle in window.sessionStorage so page refreshes stay connected while closing
 * the browser tab or clicking Disconnect wipes it immediately.
 * NEVER stores emails, subjects, senders, or scan reports.
 */

export const GMAIL_SESSION_STORAGE_KEY = 'scam_detector_v3_gmail_session';
export const API_SESSION_ID_STORAGE_KEY = 'scam_detector_v3_session_id';
export const DEFAULT_TOKEN_LIFETIME_MS = 55 * 60 * 1000; // 55 minutes (Google tokens expire at ~60m)

function getDefaultStorage() {
  if (typeof window !== 'undefined' && window.sessionStorage) {
    return window.sessionStorage;
  }
  return null;
}

export function readGmailTabSession(storage = getDefaultStorage(), now = Date.now()) {
  if (!storage) return null;
  try {
    const raw = storage.getItem(GMAIL_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.accessToken !== 'string' || parsed.accessToken.length < 10) {
      storage.removeItem(GMAIL_SESSION_STORAGE_KEY);
      return null;
    }
    if (typeof parsed.expiresAt !== 'number' || now >= parsed.expiresAt) {
      storage.removeItem(GMAIL_SESSION_STORAGE_KEY);
      return null;
    }
    return {
      accessToken: parsed.accessToken,
      expiresAt: parsed.expiresAt,
      email: typeof parsed.email === 'string' ? parsed.email : null,
      monitoringActive: Boolean(parsed.monitoringActive),
    };
  } catch {
    return null;
  }
}

export function writeGmailTabSession(
  { accessToken, email = null, monitoringActive = false, expiresAt },
  storage = getDefaultStorage(),
  now = Date.now()
) {
  if (!storage || !accessToken) return null;
  const record = {
    accessToken,
    email,
    monitoringActive: Boolean(monitoringActive),
    expiresAt: typeof expiresAt === 'number' ? expiresAt : now + DEFAULT_TOKEN_LIFETIME_MS,
  };
  try {
    storage.setItem(GMAIL_SESSION_STORAGE_KEY, JSON.stringify(record));
  } catch {
    // Ignore storage quota or restricted iframe storage errors
  }
  return record;
}

export function patchGmailTabSession(patch, storage = getDefaultStorage(), now = Date.now()) {
  const existing = readGmailTabSession(storage, now);
  if (!existing) return null;
  return writeGmailTabSession({ ...existing, ...patch }, storage, now);
}

export function clearGmailTabSession(storage = getDefaultStorage()) {
  if (!storage) return;
  try {
    storage.removeItem(GMAIL_SESSION_STORAGE_KEY);
  } catch {
    // Ignore storage access errors
  }
}

export function readApiSessionId(storage = getDefaultStorage()) {
  if (!storage) return null;
  try {
    const sid = storage.getItem(API_SESSION_ID_STORAGE_KEY);
    return sid && sid.length >= 16 ? sid : null;
  } catch {
    return null;
  }
}

export function writeApiSessionId(sessionId, storage = getDefaultStorage()) {
  if (!storage || !sessionId) return;
  try {
    storage.setItem(API_SESSION_ID_STORAGE_KEY, sessionId);
  } catch {
    // Ignore storage access errors
  }
}

export function clearApiSessionId(storage = getDefaultStorage()) {
  if (!storage) return;
  try {
    storage.removeItem(API_SESSION_ID_STORAGE_KEY);
  } catch {
    // Ignore storage access errors
  }
}
