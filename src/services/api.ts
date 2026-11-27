import type {
  CampaignCluster,
  GmailEmailSummary,
  GmailProfileInfo,
  IndicatorLookupResult,
  MonitorFolderScope,
  MonitorStatusInfo,
  SecurityReport,
  SensitivityLevel,
  SessionAnalytics,
  ThreatIntelCatalog,
} from '../types/security';
import { getGmailAccessToken } from './gmailAuth';

// Volatile RAM-only session ID — NEVER persisted to localStorage, sessionStorage, or cookies.
let activeSessionId: string | null = null;

export function getActiveSessionId(): string | null {
  return activeSessionId;
}

export function resetClientSessionId(): void {
  activeSessionId = null;
}

async function apiRequest<T>(
  url: string,
  options: {
    method?: 'GET' | 'POST';
    body?: Record<string, unknown>;
    requireGmailAuth?: boolean;
    explicitToken?: string;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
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

  const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  if (typeof data.session_id === 'string' && data.session_id) {
    activeSessionId = data.session_id;
  }

  if (!resp.ok) {
    throw new Error(typeof data.error === 'string' ? data.error : `Request failed (${resp.status})`);
  }
  return data as T;
}

export async function fetchHealth() {
  return apiRequest<{
    status: string;
    product: string;
    engine: string;
    database: string;
    permanent_storage: string;
    external_ai: string;
    required_gmail_scope: string;
    pubsub_configured: boolean;
    active_ram_sessions: number;
  }>('/api/health');
}

export async function fetchGmailProfile(explicitToken?: string) {
  return apiRequest<GmailProfileInfo & { session_id: string }>('/api/gmail/profile', {
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function fetchGmailEmails(params: {
  q?: string;
  folder?: MonitorFolderScope;
  pageToken?: string | null;
  maxResults?: number;
}) {
  const qs = new URLSearchParams();
  if (params.q) qs.set('q', params.q);
  if (params.folder) qs.set('folder', params.folder);
  if (params.pageToken) qs.set('page_token', params.pageToken);
  if (params.maxResults) qs.set('max_results', String(params.maxResults));
  return apiRequest<{
    session_id: string;
    emails: GmailEmailSummary[];
    next_page_token: string | null;
    result_size_estimate: number;
  }>(`/api/gmail/emails?${qs.toString()}`, { requireGmailAuth: true });
}

export async function scanGmailEmail(messageId: string, sensitivity: SensitivityLevel) {
  return apiRequest<{
    session_id: string;
    report: SecurityReport;
    campaigns: CampaignCluster[];
  }>(`/api/scan/email/${encodeURIComponent(messageId)}`, {
    method: 'POST',
    body: { sensitivity },
    requireGmailAuth: true,
  });
}

export async function scanBatchEmails(messageIds: string[], sensitivity: SensitivityLevel) {
  return apiRequest<{
    session_id: string;
    reports: SecurityReport[];
    errors: { message_id: string; error: string }[];
    campaigns: CampaignCluster[];
  }>('/api/scan/batch', {
    method: 'POST',
    body: { message_ids: messageIds, sensitivity },
    requireGmailAuth: true,
  });
}

export async function scanRawEmail(rawEml: string, sensitivity: SensitivityLevel) {
  return apiRequest<{
    session_id: string;
    report: SecurityReport;
    campaigns: CampaignCluster[];
  }>('/api/scan/raw', {
    method: 'POST',
    body: { raw_eml: rawEml, sensitivity },
  });
}

export async function fetchMonitorStatus() {
  return apiRequest<MonitorStatusInfo & { session_id: string }>('/api/monitor/status');
}

export async function startMonitoring(folders: MonitorFolderScope, sensitivity: SensitivityLevel, explicitToken?: string) {
  return apiRequest<{
    session_id: string;
    monitoring_active: boolean;
    gmail_email: string;
    folders: MonitorFolderScope;
    watch_registered: boolean;
    watch_expiration_ms: number | null;
    last_sync_at: string;
  }>('/api/monitor/start', {
    method: 'POST',
    body: { folders, sensitivity },
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function stopMonitoring() {
  return apiRequest<{ session_id: string; monitoring_active: boolean }>('/api/monitor/stop', {
    method: 'POST',
  });
}

export async function syncMonitoring(initialScan = false, explicitToken?: string) {
  return apiRequest<{
    session_id: string;
    last_sync_at: string;
    new_reports: SecurityReport[];
    total_processed: number;
    new_emails_detected: number;
    campaigns: CampaignCluster[];
  }>('/api/monitor/sync', {
    method: 'POST',
    body: { initial_scan: initialScan },
    requireGmailAuth: true,
    explicitToken,
  });
}

export async function fetchSessionAnalytics() {
  return apiRequest<SessionAnalytics>('/api/analytics/session');
}

export async function fetchInvestigation(reportId: string) {
  return apiRequest<{ session_id: string; report: SecurityReport }>(
    `/api/investigation/${encodeURIComponent(reportId)}`
  );
}

export async function fetchThreatIntelCatalog() {
  return apiRequest<ThreatIntelCatalog>('/api/threat-intel');
}

export async function lookupThreatIndicator(indicator: string) {
  return apiRequest<IndicatorLookupResult>('/api/threat-intel/lookup', {
    method: 'POST',
    body: { indicator },
  });
}

export async function updateSessionSettings(settings: {
  sensitivity?: SensitivityLevel;
  folders?: MonitorFolderScope;
  auto_scan?: boolean;
  ttl_minutes?: number;
}) {
  return apiRequest<{
    session_id: string;
    sensitivity: SensitivityLevel;
    folders: MonitorFolderScope;
    auto_scan: boolean;
    ttl_minutes: number;
    expires_at: string;
  }>('/api/session/settings', {
    method: 'POST',
    body: settings,
  });
}

export async function clearSessionData() {
  return apiRequest<{ session_id: string; cleared: boolean; message: string }>('/api/session/clear', {
    method: 'POST',
  });
}

export async function disconnectAccount() {
  const res = await apiRequest<{ disconnected: boolean; message: string }>('/api/auth/disconnect', {
    method: 'POST',
  });
  resetClientSessionId();
  return res;
}
