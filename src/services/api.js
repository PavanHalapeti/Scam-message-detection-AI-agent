import { getGmailAccessToken } from './gmailAuth.js';
import {
  clearApiSessionId,
  readApiSessionId,
  writeApiSessionId,
} from '../utils/gmailSessionStorage.js';

// Tab-scoped session ID — cleared on Disconnect or when the browser tab closes.
let activeSessionId = readApiSessionId();

export function getActiveSessionId() {
  return activeSessionId;
}

export function resetClientSessionId() {
  activeSessionId = null;
  clearApiSessionId();
}

async function apiRequest(url, options = {}) {
  const headers = {
    'X-Requested-With': 'ScamDetectorV3',
  };
  if (activeSessionId) {
    headers['X-Session-ID'] = activeSessionId;
  }
  if (options.body) {
    headers['Content-Type'] = 'application/json';
  }
  const token = options.explicitToken || getGmailAccessToken();
  if (options.requireGmailAuth) {
    if (!token) {
      throw new Error('Gmail account is not connected. Open Connect Mailbox to sign in.');
    }
    headers['Authorization'] = `Bearer ${token}`;
  } else if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const resp = await fetch(url, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  const data = await resp.json().catch(() => ({}));
  if (typeof data.session_id === 'string' && data.session_id) {
    activeSessionId = data.session_id;
    writeApiSessionId(activeSessionId);
  }

  if (!resp.ok) {
    const errMsg =
      typeof data.error === 'string'
        ? data.error
        : typeof data.detail === 'string'
        ? data.detail
        : `Request failed (${resp.status})`;
    throw new Error(errMsg);
  }
  return data;
}

export async function fetchHealth() {
  return apiRequest('/api/health');
}

export async function fetchGmailProfile(explicitToken) {
  return apiRequest('/api/gmail/profile', {
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function fetchGmailEmails(params) {
  const qs = new URLSearchParams();
  if (params.q) qs.set('q', params.q);
  if (params.folder) qs.set('folder', params.folder);
  if (params.pageToken) qs.set('page_token', params.pageToken);
  if (params.maxResults) qs.set('max_results', String(params.maxResults));
  return apiRequest(`/api/gmail/emails?${qs.toString()}`, { requireGmailAuth: true });
}

export async function fetchGmailMessageIds(params = {}) {
  const qs = new URLSearchParams();
  if (params.q) qs.set('q', params.q);
  if (params.folder) qs.set('folder', params.folder);
  if (params.pageToken) qs.set('page_token', params.pageToken);
  if (params.maxResults) qs.set('max_results', String(params.maxResults));
  return apiRequest(`/api/gmail/message-ids?${qs.toString()}`, { requireGmailAuth: true });
}

export async function scanGmailEmail(messageId, sensitivity) {
  return apiRequest(`/api/scan/email/${encodeURIComponent(messageId)}`, {
    method: 'POST',
    body: { sensitivity },
    requireGmailAuth: true,
  });
}

export async function scanBatchEmails(messageIds, sensitivity) {
  return apiRequest('/api/scan/batch', {
    method: 'POST',
    body: { message_ids: messageIds, sensitivity },
    requireGmailAuth: true,
  });
}

export async function scanRawEmail(rawEml, sensitivity) {
  return apiRequest('/api/scan/raw', {
    method: 'POST',
    body: { raw_eml: rawEml, sensitivity },
  });
}

export async function fetchMonitorStatus() {
  return apiRequest('/api/monitor/status');
}

export async function startMonitoring(folders, sensitivity, explicitToken) {
  return apiRequest('/api/monitor/start', {
    method: 'POST',
    body: { folders, sensitivity },
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function stopMonitoring() {
  return apiRequest('/api/monitor/stop', {
    method: 'POST',
  });
}

export async function syncMonitoring(initialScan = false, explicitToken, syncHints = {}) {
  return apiRequest('/api/monitor/sync', {
    method: 'POST',
    body: {
      initial_scan: initialScan,
      ...(syncHints.historyId ? { history_id: syncHints.historyId } : {}),
      ...(Array.isArray(syncHints.processedMessageIds)
        ? { processed_message_ids: syncHints.processedMessageIds.slice(0, 200) }
        : {}),
      ...(syncHints.folders ? { folders: syncHints.folders } : {}),
      ...(syncHints.sensitivity ? { sensitivity: syncHints.sensitivity } : {}),
    },
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function fetchSessionAnalytics() {
  return apiRequest('/api/analytics/session');
}

export async function fetchInvestigation(reportId) {
  return apiRequest(`/api/investigation/${encodeURIComponent(reportId)}`);
}

export async function fetchThreatIntelCatalog() {
  return apiRequest('/api/threat-intel');
}

export async function lookupThreatIndicator(indicator) {
  return apiRequest('/api/threat-intel/lookup', {
    method: 'POST',
    body: { indicator },
  });
}

export async function updateSessionSettings(settings) {
  return apiRequest('/api/session/settings', {
    method: 'POST',
    body: settings,
  });
}

export async function clearSessionData() {
  return apiRequest('/api/session/clear', {
    method: 'POST',
  });
}

export async function disconnectAccount() {
  const res = await apiRequest('/api/auth/disconnect', {
    method: 'POST',
  });
  resetClientSessionId();
  return res;
}
