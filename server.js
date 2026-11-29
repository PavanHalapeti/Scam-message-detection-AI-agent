import 'dotenv/config';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const PYTHON_BIN = process.env.PYTHON_BIN || 'python3';
const CLI_RUNNER_PATH = path.resolve(__dirname, 'backend/agent/cli_runner.py');
const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';
const MESSAGE_ID_RE = /^[a-zA-Z0-9_-]{4,128}$/;
const DEFAULT_TTL_MS = Math.max(5, Number(process.env.SESSION_TTL_MINUTES || 30)) * 60 * 1000;

// Strictly volatile RAM-only session storage (zero database, zero disk writes).
const ramSessions = new Map();

function createSessionBucket(ttlMs = DEFAULT_TTL_MS) {
  const now = Date.now();
  const bucket = {
    sessionId: crypto.randomBytes(24).toString('hex'),
    createdAt: now,
    expiresAt: now + ttlMs,
    ttlMs,
    gmailEmail: null,
    historyId: null,
    watchExpirationMs: null,
    monitoringActive: false,
    monitorFolders: 'inbox',
    autoScan: true,
    sensitivity: 'balanced',
    lastSyncAt: null,
    newEmailsDetected: 0,
    reports: new Map(),
    reportOrder: [],
    campaigns: [],
    processedMessageIds: new Set(),
  };
  ramSessions.set(bucket.sessionId, bucket);
  return bucket;
}

function purgeExpiredSessions() {
  const now = Date.now();
  let purged = 0;
  for (const [sid, bucket] of ramSessions.entries()) {
    if (now > bucket.expiresAt) {
      bucket.reports.clear();
      bucket.reportOrder.length = 0;
      bucket.campaigns.length = 0;
      bucket.processedMessageIds.clear();
      ramSessions.delete(sid);
      purged += 1;
    }
  }
  return purged;
}

const sweepTimer = setInterval(purgeExpiredSessions, 60_000);
sweepTimer.unref();

function getOrCreateSession(req) {
  purgeExpiredSessions();
  const rawSid = req.header('x-session-id');
  if (rawSid && /^[a-f0-9]{48}$/.test(rawSid)) {
    const existing = ramSessions.get(rawSid);
    if (existing && Date.now() <= existing.expiresAt) {
      existing.expiresAt = Date.now() + existing.ttlMs;
      return existing;
    }
  }
  return createSessionBucket();
}

function extractBearerToken(req) {
  const auth = req.header('authorization') || '';
  if (!auth.toLowerCase().startsWith('bearer ')) {
    return null;
  }
  const token = auth.slice(7).trim();
  return token.length > 10 ? token : null;
}

function runPythonAgent(payload) {
  return new Promise((resolve, reject) => {
    // Fixed script path, shell: false, data streamed strictly through stdio RAM pipes.
    const child = spawn(PYTHON_BIN, [CLI_RUNNER_PATH], {
      cwd: __dirname,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks = [];
    const stderrChunks = [];

    const timeout = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Python security agent timed out.'));
    }, 20_000);

    child.stdout.on('data', (chunk) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk) => stderrChunks.push(chunk));

    child.on('error', (err) => {
      clearTimeout(timeout);
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timeout);
      const out = Buffer.concat(stdoutChunks).toString('utf8').trim();
      const errOut = Buffer.concat(stderrChunks).toString('utf8').trim();
      if (code !== 0 || !out) {
        reject(new Error(errOut || `Python security agent exited with code ${code}`));
        return;
      }
      try {
        const parsed = JSON.parse(out);
        if (parsed.ok === false) {
          reject(new Error(parsed.error || 'Python security agent reported an error.'));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new Error('Invalid JSON response from Python security agent.'));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

async function gmailFetchJson(token, endpointPath, options) {
  const resp = await fetch(`${GMAIL_API_BASE}${endpointPath}`, {
    method: options?.method || 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
      ...(options?.body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(options?.body ? { body: JSON.stringify(options.body) } : {}),
  });

  if (resp.status === 401) {
    const err = new Error('Gmail access token expired or revoked. Please reconnect Gmail.');
    err.status = 401;
    throw err;
  }
  if (resp.status === 403) {
    let googleMsg = '';
    let googleReason = '';
    try {
      const payload = await resp.json();
      googleMsg = String(payload?.error?.message || '');
      googleReason = String(payload?.error?.errors?.[0]?.reason || '');
    } catch {
      // ignore non-JSON body
    }
    const lower = googleMsg.toLowerCase();
    let msg = googleMsg ? `Gmail API 403: ${googleMsg}` : 'Gmail permission denied or API quota exceeded. Verify read-only Gmail access.';
    if (googleReason === 'accessNotConfigured' || lower.includes('has not been used in project') || lower.includes('it is disabled')) {
      msg = 'Gmail API is disabled in your Google Cloud project. Enable Gmail API in Google Cloud Console and retry in 1 minute.';
    } else if (googleReason === 'insufficientPermissions' || lower.includes('insufficient authentication scopes')) {
      msg = "Gmail read-only permission was not checked on Google's consent screen. Reconnect Gmail and tick 'View your email messages and settings'.";
    }
    const err = new Error(msg);
    err.status = 403;
    throw err;
  }
  if (resp.status === 429) {
    const err = new Error('Gmail API rate limit reached. Please wait a moment and try again.');
    err.status = 429;
    throw err;
  }
  if (!resp.ok) {
    const err = new Error(`Gmail API returned status ${resp.status}.`);
    err.status = 502;
    throw err;
  }
  return await resp.json();
}

async function refreshCampaigns(session) {
  const reports = session.reportOrder
    .map((id) => session.reports.get(id))
    .filter(Boolean);
  if (reports.length < 2) {
    session.campaigns = [];
    return;
  }
  const res = await runPythonAgent({
    command: 'campaigns',
    reports,
  });
  session.campaigns = res.campaigns || [];
}

function buildAnalytics(session) {
  const reports = session.reportOrder
    .map((id) => session.reports.get(id))
    .filter(Boolean);

  let safeEmails = 0;
  let cautionEmails = 0;
  let suspiciousEmails = 0;
  let highRiskEmails = 0;

  const categoryCounts = {
    'Sender & Domain': 0,
    'URL & Destination': 0,
    'Auth & Headers': 0,
    'Social Engineering': 0,
    'Brand Impersonation': 0,
    'Attachments & QR': 0,
  };
  const catKeyMap = {
    sender_domain: 'Sender & Domain',
    url_destination: 'URL & Destination',
    auth_headers: 'Auth & Headers',
    social_engineering: 'Social Engineering',
    brand_impersonation: 'Brand Impersonation',
    attachments_qr: 'Attachments & QR',
  };

  const techniqueCounts = new Map();
  const senderRiskMap = new Map();
  const authOutcomes = {
    SPF: { pass: 0, fail: 0, unavailable: 0 },
    DKIM: { pass: 0, fail: 0, unavailable: 0 },
    DMARC: { pass: 0, fail: 0, unavailable: 0 },
  };
  const riskHistogram = [0, 0, 0, 0, 0]; // 0-19, 20-39, 40-59, 60-79, 80-100
  const timeline = [];

  for (const r of reports) {
    const score = Number(r.risk_score || 0);
    const cls = String(r.classification || 'Low Risk');
    if (cls === 'High Risk') highRiskEmails += 1;
    else if (cls === 'Suspicious') suspiciousEmails += 1;
    else if (cls === 'Caution') cautionEmails += 1;
    else safeEmails += 1;

    const bucketIdx = Math.min(4, Math.floor(score / 20));
    riskHistogram[bucketIdx] += 1;

    const overview = r.email_overview || {};
    const sender = String(overview.sender || 'unknown');
    const prevSender = senderRiskMap.get(sender);
    if (!prevSender) {
      senderRiskMap.set(sender, { sender, count: 1, maxScore: score });
    } else {
      prevSender.count += 1;
      prevSender.maxScore = Math.max(prevSender.maxScore, score);
    }

    const breakdown = r.score_breakdown || [];
    for (const b of breakdown) {
      const key = String(b.category_key || '');
      if (Number(b.score || 0) > 0 && catKeyMap[key]) {
        categoryCounts[catKeyMap[key]] += 1;
      }
    }

    const evidenceList = r.evidence || [];
    for (const ev of evidenceList) {
      if (ev.status === 'detected' || ev.status === 'failed_check') {
        const title = String(ev.title || '');
        if (title) {
          techniqueCounts.set(title, (techniqueCounts.get(title) || 0) + 1);
        }
      }
    }

    const authChecks = r.auth_checks || [];
    for (const chk of authChecks) {
      const mech = String(chk.mechanism || '');
      const st = String(chk.status || 'unavailable');
      if (authOutcomes[mech]) {
        if (st === 'pass') authOutcomes[mech].pass += 1;
        else if (st === 'fail' || st === 'softfail') authOutcomes[mech].fail += 1;
        else authOutcomes[mech].unavailable += 1;
      }
    }

    const ts = String(r.analyzed_at || '');
    const timeLabel = ts ? ts.slice(11, 19) : '--:--';
    timeline.push({
      label: timeLabel,
      score,
      classification: cls,
      subject: String(overview.subject || '(No Subject)').slice(0, 42),
    });
  }

  const topTechniques = [...techniqueCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, count]) => ({ name, count }));

  const suspiciousSenders = [...senderRiskMap.values()]
    .filter((s) => s.maxScore >= 20)
    .sort((a, b) => b.maxScore - a.maxScore || b.count - a.count)
    .slice(0, 8);

  return {
    session_id: session.sessionId,
    expires_at: new Date(session.expiresAt).toISOString(),
    ttl_minutes: Math.round(session.ttlMs / 60_000),
    total_scanned: reports.length,
    safe_emails: safeEmails,
    caution_emails: cautionEmails,
    suspicious_emails: suspiciousEmails,
    high_risk_emails: highRiskEmails,
    threats_detected: suspiciousEmails + highRiskEmails,
    monitoring_active: session.monitoringActive,
    gmail_connected: Boolean(session.gmailEmail),
    gmail_email: session.gmailEmail,
    last_sync_at: session.lastSyncAt,
    category_distribution: categoryCounts,
    risk_histogram: riskHistogram,
    top_techniques: topTechniques,
    suspicious_senders: suspiciousSenders,
    auth_outcomes: authOutcomes,
    timeline: timeline.reverse(),
    campaigns: session.campaigns,
    reports,
  };
}

async function createServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '512kb' }));

  // Basic security headers compatible with AI Studio iframe embedding
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      product: 'Scam Detector V3.0',
      engine: 'Python Rule-Based Security Agent',
      database: 'disabled',
      permanent_storage: 'disabled',
      external_ai: 'disabled',
      required_gmail_scope: 'https://www.googleapis.com/auth/gmail.readonly',
      pubsub_configured: Boolean(process.env.GMAIL_PUBSUB_TOPIC),
      active_ram_sessions: ramSessions.size,
    });
  });

  app.get('/api/gmail/profile', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail access token required. Connect Gmail first.' });
      return;
    }
    const session = getOrCreateSession(req);
    try {
      const profile = await gmailFetchJson(token, '/profile');
      session.gmailEmail = String(profile.emailAddress || '');
      if (!session.historyId && profile.historyId) {
        session.historyId = String(profile.historyId);
      }
      res.json({
        session_id: session.sessionId,
        email_address: session.gmailEmail,
        messages_total: Number(profile.messagesTotal || 0),
        threads_total: Number(profile.threadsTotal || 0),
        history_id: profile.historyId ? String(profile.historyId) : null,
        permission: 'Read-Only (gmail.readonly)',
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Failed to fetch Gmail profile.' });
    }
  });

  app.get('/api/gmail/emails', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const session = getOrCreateSession(req);
    const q = String(req.query.q || '').slice(0, 200);
    const folder = String(req.query.folder || 'inbox');
    const pageToken = String(req.query.page_token || '');
    const maxResults = Math.min(25, Math.max(1, Number(req.query.max_results || 15)));

    const params = new URLSearchParams({ maxResults: String(maxResults) });
    if (q) params.set('q', q);
    if (pageToken) params.set('pageToken', pageToken);
    if (folder === 'inbox') {
      params.set('labelIds', 'INBOX');
    } else if (folder === 'spam') {
      params.set('labelIds', 'SPAM');
      params.set('includeSpamTrash', 'true');
    } else if (folder === 'all') {
      params.set('includeSpamTrash', 'true');
    }

    try {
      const listing = await gmailFetchJson(token, `/messages?${params.toString()}`);
      const messages = listing.messages || [];
      const existingByMsgId = new Map();
      for (const rep of session.reports.values()) {
        existingByMsgId.set(String(rep.message_id || ''), rep);
      }

      const summaries = await Promise.all(
        messages.slice(0, maxResults).map(async (m) => {
          const mid = String(m.id || '');
          if (!MESSAGE_ID_RE.test(mid)) return null;
          try {
            const meta = await gmailFetchJson(
              token,
              `/messages/${mid}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`
            );
            const payload = meta.payload || {};
            const hdrs = {};
            for (const h of payload.headers || []) {
              if (h.name) hdrs[h.name.toLowerCase()] = String(h.value || '');
            }
            const rep = existingByMsgId.get(mid);
            return {
              message_id: mid,
              sender: hdrs.from || 'Unknown sender',
              subject: hdrs.subject || '(No Subject)',
              received_at: hdrs.date || '',
              labels: meta.labelIds || [],
              snippet: String(meta.snippet || ''),
              scanned: Boolean(rep),
              report_id: rep ? String(rep.report_id) : null,
              risk_score: rep ? Number(rep.risk_score) : null,
              classification: rep ? String(rep.classification) : null,
              main_detection_reason: rep ? String(rep.main_detection_reason) : null,
            };
          } catch {
            return null;
          }
        })
      );

      res.json({
        session_id: session.sessionId,
        emails: summaries.filter(Boolean),
        next_page_token: listing.nextPageToken ? String(listing.nextPageToken) : null,
        result_size_estimate: Number(listing.resultSizeEstimate || 0),
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Failed to list Gmail emails.' });
    }
  });

  app.get('/api/gmail/message-ids', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const session = getOrCreateSession(req);
    const q = String(req.query.q || '').slice(0, 200);
    const folder = String(req.query.folder || 'all');
    const pageToken = String(req.query.page_token || '');
    const maxResults = Math.min(500, Math.max(1, Number(req.query.max_results || 500)));

    const params = new URLSearchParams({ maxResults: String(maxResults) });
    if (q) params.set('q', q);
    if (pageToken) params.set('pageToken', pageToken);
    if (folder === 'inbox') {
      params.set('labelIds', 'INBOX');
    } else if (folder === 'spam') {
      params.set('labelIds', 'SPAM');
      params.set('includeSpamTrash', 'true');
    } else if (folder === 'all') {
      params.set('includeSpamTrash', 'true');
    }

    try {
      const listing = await gmailFetchJson(token, `/messages?${params.toString()}`);
      const messageIds = (listing.messages || [])
        .map((m) => String(m.id || ''))
        .filter((id) => MESSAGE_ID_RE.test(id));
      res.json({
        session_id: session.sessionId,
        message_ids: messageIds,
        next_page_token: listing.nextPageToken ? String(listing.nextPageToken) : null,
        result_size_estimate: Number(listing.resultSizeEstimate || messageIds.length),
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Failed to list Gmail message IDs.' });
    }
  });

  app.get('/api/gmail/email/:messageId', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const messageId = String(req.params.messageId || '');
    if (!MESSAGE_ID_RE.test(messageId)) {
      res.status(400).json({ error: 'Invalid Gmail message ID format.' });
      return;
    }
    try {
      const meta = await gmailFetchJson(
        token,
        `/messages/${messageId}?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Reply-To&metadataHeaders=Subject&metadataHeaders=Date`
      );
      const payload = meta.payload || {};
      const hdrs = {};
      for (const h of payload.headers || []) {
        if (h.name) hdrs[h.name.toLowerCase()] = String(h.value || '');
      }
      res.json({
        message_id: messageId,
        sender: hdrs.from || '',
        recipient: hdrs.to || '',
        reply_to: hdrs['reply-to'] || '',
        subject: hdrs.subject || '(No Subject)',
        received_at: hdrs.date || '',
        labels: meta.labelIds || [],
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Failed to fetch email metadata.' });
    }
  });

  app.post('/api/scan/email/:messageId', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const messageId = String(req.params.messageId || '');
    if (!MESSAGE_ID_RE.test(messageId)) {
      res.status(400).json({ error: 'Invalid Gmail message ID format.' });
      return;
    }
    const session = getOrCreateSession(req);
    const sensitivity = String(req.body?.sensitivity || session.sensitivity || 'balanced');

    try {
      const fullMsg = await gmailFetchJson(token, `/messages/${messageId}?format=full`);
      const pyRes = await runPythonAgent({
        command: 'analyze',
        sensitivity,
        email: { gmail_payload: fullMsg, source: 'live_gmail' },
      });

      const report = pyRes.report;
      const reportId = String(report.report_id);
      session.reports.set(reportId, report);
      session.reportOrder = [reportId, ...session.reportOrder.filter((id) => id !== reportId)];
      session.processedMessageIds.add(messageId);
      await refreshCampaigns(session);

      res.json({ session_id: session.sessionId, report, campaigns: session.campaigns });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Failed to scan email.' });
    }
  });

  app.post('/api/scan/batch', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const session = getOrCreateSession(req);
    const messageIds = Array.isArray(req.body?.message_ids) ? req.body.message_ids.slice(0, 25) : [];
    const sensitivity = String(req.body?.sensitivity || session.sensitivity || 'balanced');

    const reports = [];
    const errors = [];
    const fetchedPayloads = [];

    // Fetch Gmail messages concurrently in waves of 5 to respect Gmail rate limits
    for (let i = 0; i < messageIds.length; i += 5) {
      const wave = messageIds.slice(i, i + 5);
      const waveResults = await Promise.all(
        wave.map(async (rawMid) => {
          const mid = String(rawMid);
          if (!MESSAGE_ID_RE.test(mid)) {
            return { ok: false, message_id: mid, error: 'Invalid message ID' };
          }
          try {
            const fullMsg = await gmailFetchJson(token, `/messages/${mid}?format=full`);
            return { ok: true, message_id: mid, fullMsg };
          } catch (err) {
            return { ok: false, message_id: mid, error: err instanceof Error ? err.message : 'Fetch error' };
          }
        })
      );
      for (const item of waveResults) {
        if (item.ok) {
          fetchedPayloads.push(item);
        } else {
          errors.push({ message_id: item.message_id, error: item.error });
        }
      }
    }

    if (fetchedPayloads.length > 0) {
      try {
        const pyRes = await runPythonAgent({
          command: 'analyze_batch',
          sensitivity,
          emails: fetchedPayloads.map((p) => ({ gmail_payload: p.fullMsg, source: 'live_gmail' })),
        });
        for (const report of pyRes.reports || []) {
          const reportId = String(report.report_id);
          session.reports.set(reportId, report);
          session.reportOrder = [reportId, ...session.reportOrder.filter((id) => id !== reportId)];
          if (report.message_id) session.processedMessageIds.add(String(report.message_id));
          reports.push(report);
        }
      } catch (err) {
        for (const p of fetchedPayloads) {
          errors.push({ message_id: p.message_id, error: err instanceof Error ? err.message : 'Scan error' });
        }
      }
    }

    await refreshCampaigns(session);
    res.json({ session_id: session.sessionId, reports, errors, campaigns: session.campaigns });
  });

  app.post('/api/scan/raw', async (req, res) => {
    const session = getOrCreateSession(req);
    const rawEml = String(req.body?.raw_eml || '');
    const sensitivity = String(req.body?.sensitivity || session.sensitivity || 'balanced');

    if (rawEml.trim().length < 10) {
      res.status(400).json({ error: 'Please enter a valid raw email or RFC-2822 EML message (at least 10 characters).' });
      return;
    }
    if (rawEml.length > 250_000) {
      res.status(413).json({ error: 'Email content exceeds maximum temporary RAM scan size (250 KB).' });
      return;
    }

    try {
      const pyRes = await runPythonAgent({
        command: 'analyze',
        sensitivity,
        email: {
          raw_eml: rawEml,
          message_id: `manual-${crypto.randomBytes(4).toString('hex')}`,
          source: 'manual_paste',
        },
      });
      const report = pyRes.report;
      const reportId = String(report.report_id);
      session.reports.set(reportId, report);
      session.reportOrder = [reportId, ...session.reportOrder.filter((id) => id !== reportId)];
      await refreshCampaigns(session);

      res.json({ session_id: session.sessionId, report, campaigns: session.campaigns });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Python agent analysis failed.' });
    }
  });

  app.get('/api/monitor/status', (req, res) => {
    const session = getOrCreateSession(req);
    const pubsubConfigured = Boolean(process.env.GMAIL_PUBSUB_TOPIC);
    res.json({
      session_id: session.sessionId,
      gmail_connected: Boolean(session.gmailEmail),
      gmail_email: session.gmailEmail,
      monitoring_active: session.monitoringActive,
      folders: session.monitorFolders,
      auto_scan: session.autoScan,
      sensitivity: session.sensitivity,
      last_sync_at: session.lastSyncAt,
      total_processed: session.reports.size,
      new_emails_detected: session.newEmailsDetected,
      pubsub_configured: pubsubConfigured,
      watch_expiration_ms: session.watchExpirationMs,
      health: session.monitoringActive ? 'Active (RAM Sync)' : 'Idle',
      mode_description: pubsubConfigured
        ? 'Google Cloud Pub/Sub Push + Gmail history.list Recovery'
        : 'Periodic Gmail history.list Synchronization (Pub/Sub push not configured)',
    });
  });

  app.post('/api/monitor/start', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Connect your Gmail account before starting live monitoring.' });
      return;
    }
    const session = getOrCreateSession(req);
    const folders = req.body?.folders === 'all' || req.body?.folders === 'spam' ? req.body.folders : 'inbox';
    const sensitivity =
      req.body?.sensitivity === 'low' || req.body?.sensitivity === 'high' ? req.body.sensitivity : 'balanced';

    try {
      const profile = await gmailFetchJson(token, '/profile');
      session.gmailEmail = String(profile.emailAddress || session.gmailEmail || '');
      session.historyId = profile.historyId ? String(profile.historyId) : session.historyId;
      session.monitoringActive = true;
      session.monitorFolders = folders;
      session.sensitivity = sensitivity;
      session.lastSyncAt = new Date().toISOString();

      let watchRegistered = false;
      const pubsubTopic = process.env.GMAIL_PUBSUB_TOPIC || '';
      if (pubsubTopic) {
        const labelIds = folders === 'inbox' ? ['INBOX'] : ['INBOX', 'SPAM'];
        const watchResp = await gmailFetchJson(token, '/watch', {
          method: 'POST',
          body: { topicName: pubsubTopic, labelIds, labelFilterAction: 'include' },
        });
        session.historyId = watchResp.historyId ? String(watchResp.historyId) : session.historyId;
        session.watchExpirationMs = watchResp.expiration ? Number(watchResp.expiration) : null;
        watchRegistered = true;
      }

      res.json({
        session_id: session.sessionId,
        monitoring_active: true,
        gmail_email: session.gmailEmail,
        folders: session.monitorFolders,
        watch_registered: watchRegistered,
        watch_expiration_ms: session.watchExpirationMs,
        last_sync_at: session.lastSyncAt,
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Unable to start monitoring.' });
    }
  });

  app.post('/api/monitor/stop', (req, res) => {
    const session = getOrCreateSession(req);
    session.monitoringActive = false;
    res.json({ session_id: session.sessionId, monitoring_active: false });
  });

  // Incremental Gmail history.list sync + fallback recovery for automatic monitoring
  app.post('/api/monitor/sync', async (req, res) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Gmail account is not connected.' });
      return;
    }
    const session = getOrCreateSession(req);
    const newReports = [];

    try {
      let candidateIds = [];

      if (session.historyId) {
        try {
          const hist = await gmailFetchJson(
            token,
            `/history?startHistoryId=${encodeURIComponent(session.historyId)}&historyTypes=messageAdded`
          );
          if (hist.historyId) {
            session.historyId = String(hist.historyId);
          }
          const records = hist.history || [];
          for (const rec of records) {
            for (const added of rec.messagesAdded || []) {
              const mid = added.message?.id;
              if (mid && MESSAGE_ID_RE.test(mid) && !session.processedMessageIds.has(mid)) {
                candidateIds.push(mid);
              }
            }
          }
        } catch {
          // Expired historyId (404) recovery: refresh historyId from profile and check latest inbox messages
          const profile = await gmailFetchJson(token, '/profile');
          session.historyId = profile.historyId ? String(profile.historyId) : null;
        }
      }

      // If initial sync or explicit fetchRecent requested, scan up to 15 recent unscanned messages
      if (candidateIds.length === 0 && req.body?.initial_scan === true) {
        const labelParam = session.monitorFolders === 'inbox' ? '&labelIds=INBOX' : '&includeSpamTrash=true';
        const recent = await gmailFetchJson(token, `/messages?maxResults=15${labelParam}`);
        const msgs = recent.messages || [];
        candidateIds = msgs
          .map((m) => String(m.id || ''))
          .filter((id) => MESSAGE_ID_RE.test(id) && !session.processedMessageIds.has(id));
      }

      const uniqueIds = [...new Set(candidateIds)].slice(0, 15);
      for (const mid of uniqueIds) {
        const fullMsg = await gmailFetchJson(token, `/messages/${mid}?format=full`);
        const pyRes = await runPythonAgent({
          command: 'analyze',
          sensitivity: session.sensitivity,
          email: { gmail_payload: fullMsg, source: 'live_gmail' },
        });
        const report = pyRes.report;
        const reportId = String(report.report_id);
        session.reports.set(reportId, report);
        session.reportOrder = [reportId, ...session.reportOrder.filter((id) => id !== reportId)];
        session.processedMessageIds.add(mid);
        session.newEmailsDetected += 1;
        newReports.push(report);
      }

      session.lastSyncAt = new Date().toISOString();
      if (newReports.length > 0) {
        await refreshCampaigns(session);
      }

      res.json({
        session_id: session.sessionId,
        last_sync_at: session.lastSyncAt,
        new_reports: newReports,
        total_processed: session.reports.size,
        new_emails_detected: session.newEmailsDetected,
        campaigns: session.campaigns,
      });
    } catch (err) {
      const status = err?.status || 500;
      res.status(status).json({ error: err instanceof Error ? err.message : 'Monitoring sync failed.' });
    }
  });

  app.post('/api/pubsub/notifications', (req, res) => {
    const expected = process.env.PUBSUB_VERIFICATION_TOKEN || '';
    if (!expected) {
      res.status(503).json({ error: 'PUBSUB_VERIFICATION_TOKEN is not configured.' });
      return;
    }
    const provided = String(req.query.token || '');
    const expectedBuf = Buffer.from(expected);
    const providedBuf = Buffer.from(provided);
    if (expectedBuf.length !== providedBuf.length || !crypto.timingSafeEqual(expectedBuf, providedBuf)) {
      res.status(403).json({ error: 'Unauthorized Pub/Sub push request.' });
      return;
    }
    res.json({ acknowledged: true, received_at: new Date().toISOString() });
  });

  app.get('/api/analytics/session', (req, res) => {
    const session = getOrCreateSession(req);
    res.json(buildAnalytics(session));
  });

  app.get('/api/investigation/:sessionReportId', (req, res) => {
    const session = getOrCreateSession(req);
    const reportId = String(req.params.sessionReportId || '');
    const report = session.reports.get(reportId);
    if (!report) {
      res.status(404).json({ error: 'Investigation report not found in your active RAM session.' });
      return;
    }
    res.json({ session_id: session.sessionId, report });
  });

  app.get('/api/threat-intel', async (req, res) => {
    const session = getOrCreateSession(req);
    try {
      const pyRes = await runPythonAgent({
        command: 'threat_catalog',
      });
      // Extract session-only lookalike/brand/malicious findings from RAM
      const sessionIndicators = [];
      for (const rep of session.reports.values()) {
        const urls = rep.urls || [];
        for (const u of urls) {
          if (u.risk_level === 'High' || u.risk_level === 'Suspicious' || u.is_lookalike) {
            sessionIndicators.push({
              report_id: rep.report_id,
              indicator: u.destination_domain,
              defanged: u.defanged_url,
              type: u.is_lookalike ? 'Lookalike Domain' : 'Suspicious URL Indicator',
              source: u.reputation_source,
              status: u.reputation_status,
              checked_at: u.reputation_checked_at,
            });
          }
        }
      }
      res.json({
        session_id: session.sessionId,
        ...pyRes.catalog,
        session_indicators: sessionIndicators,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load threat intelligence catalog.' });
    }
  });

  app.post('/api/threat-intel/lookup', async (req, res) => {
    const indicator = String(req.body?.indicator || '').trim();
    if (indicator.length < 3 || indicator.length > 512) {
      res.status(400).json({ error: 'Enter a valid domain or URL indicator (3–512 characters).' });
      return;
    }
    try {
      const pyRes = await runPythonAgent({
        command: 'lookup_indicator',
        indicator,
      });
      res.json(pyRes.result);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Indicator lookup failed.' });
    }
  });

  app.post('/api/session/settings', (req, res) => {
    const session = getOrCreateSession(req);
    if (req.body?.sensitivity && ['low', 'balanced', 'high'].includes(req.body.sensitivity)) {
      session.sensitivity = req.body.sensitivity;
    }
    if (req.body?.folders && ['inbox', 'spam', 'all'].includes(req.body.folders)) {
      session.monitorFolders = req.body.folders;
    }
    if (typeof req.body?.auto_scan === 'boolean') {
      session.autoScan = req.body.auto_scan;
    }
    if (typeof req.body?.ttl_minutes === 'number' && req.body.ttl_minutes >= 5 && req.body.ttl_minutes <= 120) {
      session.ttlMs = req.body.ttl_minutes * 60_000;
      session.expiresAt = Date.now() + session.ttlMs;
    }
    res.json({
      session_id: session.sessionId,
      sensitivity: session.sensitivity,
      folders: session.monitorFolders,
      auto_scan: session.autoScan,
      ttl_minutes: Math.round(session.ttlMs / 60_000),
      expires_at: new Date(session.expiresAt).toISOString(),
    });
  });

  app.post('/api/session/clear', (req, res) => {
    const session = getOrCreateSession(req);
    session.reports.clear();
    session.reportOrder = [];
    session.campaigns = [];
    session.processedMessageIds.clear();
    session.newEmailsDetected = 0;
    res.json({
      session_id: session.sessionId,
      cleared: true,
      message: 'All temporary scan reports, analytics, and campaign data have been purged from RAM.',
    });
  });

  app.post('/api/auth/disconnect', (req, res) => {
    const rawSid = req.header('x-session-id');
    if (rawSid && ramSessions.has(rawSid)) {
      const bucket = ramSessions.get(rawSid);
      if (bucket) {
        bucket.reports.clear();
        bucket.reportOrder = [];
        bucket.campaigns = [];
        bucket.processedMessageIds.clear();
        bucket.gmailEmail = null;
        bucket.monitoringActive = false;
      }
      ramSessions.delete(rawSid);
    }
    res.json({
      disconnected: true,
      message: 'Gmail disconnected and volatile session memory cleared.',
    });
  });

  // Frontend mounting: Vite dev middleware in development, static dist/ in production
  const distDir = path.resolve(__dirname, 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (isProd) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Scam Detector V3.0 running on http://0.0.0.0:${PORT} (RAM-only mode, Python agent active)`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start Scam Detector V3.0 server:', err);
  process.exit(1);
});
