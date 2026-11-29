import React from 'react';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Eye,
  Lock,
  Mail,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Unplug,
} from 'lucide-react';
import { GoogleSignInButton } from '../components/GoogleSignInButton.jsx';
import { formatTimestamp } from '../utils/securityHelpers.js';

export function ConnectMailboxPage({
  gmailConnected,
  gmailProfile,
  monitorStatus,
  isConnecting,
  isSyncing,
  fullScanProgress,
  scannedCount = 0,
  folders,
  sensitivity,
  autoScan,
  ttlMinutes,
  authError,
  onConnectGmail,
  onStartMonitoring,
  onStopMonitoring,
  onSyncNow,
  onScanAllEmails,
  onStopFullScan,
  onDisconnect,
  onChangeFolders,
  onChangeSensitivity,
  onChangeAutoScan,
  onChangeTtl,
  onNavigate,
}) {
  const monitoringActive = Boolean(monitorStatus?.monitoring_active);

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          Connect Your Mailbox
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-600 dark:text-slate-400">
          Authorize read-only access to your Gmail account to monitor incoming messages in real time with the
          Python Security Agent. No emails, tokens, or reports are ever saved permanently.
        </p>
      </div>

      {authError && (
        <div
          role="alert"
          className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-4 text-sm text-red-800 dark:text-red-300"
        >
          <p className="font-semibold">Connection Error</p>
          <p className="mt-1">{authError}</p>
        </div>
      )}

      {/* Main 2-column onboarding / connection workspace */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
        {/* Left: Account Connection & Status */}
        <section className="lg:col-span-7 flex flex-col justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
          <div>
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                  <Mail className="h-5 w-5" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    Gmail Read-Only Connection
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Google OAuth 2.0 · Scope: gmail.readonly
                  </p>
                </div>
              </div>
              <span
                className={`text-xs font-semibold whitespace-nowrap ${
                  gmailConnected
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {gmailConnected ? 'Connected' : 'Not Connected'}
              </span>
            </div>

            {!gmailConnected ? (
              <div className="py-6 space-y-5">
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Sign in with the Gmail ID you want Scam Detector V3.0 to monitor. Your access token stays
                  exclusively inside browser RAM for this session and is discarded as soon as you disconnect or
                  close the tab.
                </p>

                <div className="flex flex-wrap items-center gap-4 pt-1">
                  <GoogleSignInButton
                    onClick={onConnectGmail}
                    disabled={isConnecting}
                    label={isConnecting ? 'Connecting Gmail...' : 'Connect Gmail with Google'}
                  />
                  <button
                    type="button"
                    onClick={() => onNavigate('email-scanner')}
                    className="inline-flex items-center gap-1.5 text-sm font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                  >
                    Or analyze a pasted raw email
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>

                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs">
                  <div>
                    <dt className="font-semibold text-slate-900 dark:text-slate-100">Read-Only Access</dt>
                    <dd className="mt-1 text-slate-600 dark:text-slate-400">
                      Can inspect headers, links, and metadata. Cannot delete, send, modify, or label your mail.
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-900 dark:text-slate-100">RAM-Only Analysis</dt>
                    <dd className="mt-1 text-slate-600 dark:text-slate-400">
                      Emails are transmitted to our backend for temporary RAM analysis and are never saved to any database.
                    </dd>
                  </div>
                </dl>
              </div>
            ) : (
              <div className="py-5 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-xs text-slate-500 dark:text-slate-400">Connected Gmail ID</p>
                    <p className="mt-0.5 font-mono text-base font-semibold text-slate-900 dark:text-slate-100">
                      {gmailProfile?.email_address || monitorStatus?.gmail_email}
                    </p>
                  </div>
                  <div className="text-right">
                    <p className="text-xs text-slate-500 dark:text-slate-400">Permission Level</p>
                    <p className="mt-0.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                      Read-Only Verified
                    </p>
                  </div>
                </div>

                <dl className="grid grid-cols-3 gap-4 py-4 border-y border-slate-200 dark:border-slate-800">
                  <div>
                    <dt className="text-xs text-slate-500 dark:text-slate-400">Mailbox Messages</dt>
                    <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {(gmailProfile?.messages_total ?? 0).toLocaleString()}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs text-slate-500 dark:text-slate-400">Scanned This Session</dt>
                    <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {Math.max(monitorStatus?.total_processed ?? 0, scannedCount).toLocaleString()}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs text-slate-500 dark:text-slate-400">Monitoring State</dt>
                    <dd
                      className={`mt-1 text-sm font-semibold ${
                        monitoringActive
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {monitoringActive ? 'Active' : 'Paused'}
                    </dd>
                  </div>
                </dl>

                <div className="flex flex-wrap items-center gap-3">
                  {!monitoringActive ? (
                    <button
                      type="button"
                      onClick={onStartMonitoring}
                      className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Play className="h-4 w-4" aria-hidden="true" />
                      Start Monitoring
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={onStopMonitoring}
                      className="inline-flex items-center gap-2 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-4 py-2 text-sm font-medium text-amber-800 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-950/60 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Pause className="h-4 w-4" aria-hidden="true" />
                      Pause Monitoring
                    </button>
                  )}

                  {fullScanProgress ? (
                    <button
                      type="button"
                      onClick={onStopFullScan}
                      className="inline-flex items-center gap-2 rounded-lg bg-amber-600 px-4 py-2 text-sm font-medium text-white hover:bg-amber-700 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Pause className="h-4 w-4" aria-hidden="true" />
                      Stop Scan ({fullScanProgress.scanned}/{fullScanProgress.total || '...'})
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={onScanAllEmails}
                      disabled={isSyncing}
                      className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      <Mail className="h-4 w-4" aria-hidden="true" />
                      Scan All Emails
                      {gmailProfile?.messages_total ? ` (${gmailProfile.messages_total.toLocaleString()})` : ''}
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={onSyncNow}
                    disabled={isSyncing || Boolean(fullScanProgress)}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <RefreshCw className={`h-4 w-4 ${isSyncing ? 'animate-spin' : ''}`} aria-hidden="true" />
                    {isSyncing ? 'Syncing Inbox...' : 'Sync Latest Mail'}
                  </button>

                  <button
                    type="button"
                    onClick={onDisconnect}
                    className="inline-flex items-center gap-2 rounded-lg border border-red-200 dark:border-red-900/60 px-4 py-2 text-sm font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Unplug className="h-4 w-4" aria-hidden="true" />
                    Disconnect Gmail
                  </button>
                </div>

                <div className="pt-2 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-500 dark:text-slate-400">
                  <span>Last sync: <strong className="font-mono text-slate-700 dark:text-slate-300">{formatTimestamp(monitorStatus?.last_sync_at)}</strong></span>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => onNavigate('live-monitoring')}
                    className="font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Open Live Monitoring
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => onNavigate('email-scanner')}
                    className="font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Browse & Scan Emails
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Transport: {monitorStatus?.mode_description || 'Periodic Gmail history.list Sync'}</span>
          </div>
        </section>

        {/* Right: Pre-Connection Monitoring Options */}
        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-5">
          <div className="pb-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Monitoring Configuration
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Choose what folders and sensitivity rules apply when your mailbox is monitored.
            </p>
          </div>

          <div className="space-y-4">
            <div>
              <label htmlFor="connect-folders" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                Folders to Monitor
              </label>
              <select
                id="connect-folders"
                value={folders}
                onChange={(e) => onChangeFolders(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="inbox">Inbox Only</option>
                <option value="spam">Spam Folder Only (where permitted)</option>
                <option value="all">All Accessible Mail (Inbox + Spam)</option>
              </select>
            </div>

            <div>
              <label htmlFor="connect-sensitivity" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                Detection Sensitivity
              </label>
              <div id="connect-sensitivity" className="mt-1.5 grid grid-cols-3 gap-1 rounded-lg bg-slate-100 dark:bg-[#0B0F17] p-1">
                {['low', 'balanced', 'high'].map((level) => (
                  <button
                    key={level}
                    type="button"
                    onClick={() => onChangeSensitivity(level)}
                    className={`rounded-md py-1.5 text-xs font-medium capitalize transition-colors ${
                      sensitivity === level
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {level}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label htmlFor="connect-ttl" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                Automatic RAM Session Expiration
              </label>
              <select
                id="connect-ttl"
                value={ttlMinutes}
                onChange={(e) => onChangeTtl(Number(e.target.value))}
                className="mt-1.5 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value={15}>15 minutes of inactivity</option>
                <option value={30}>30 minutes of inactivity (Recommended)</option>
                <option value={60}>60 minutes of inactivity</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Automatic Incoming Scan</p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Analyze newly arrived mail automatically while connected.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={autoScan}
                aria-label="Toggle automatic incoming scan"
                onClick={() => onChangeAutoScan(!autoScan)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                  autoScan ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                    autoScan ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Privacy & Architecture Safeguards Strip */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          What Happens When You Connect Your Gmail ID
        </h2>
        <div className="mt-3.5 grid grid-cols-1 gap-5 md:grid-cols-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Eye className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              Strictly Read-Only
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Requests only <code className="font-mono">gmail.readonly</code>. Your emails are never altered, deleted, or forwarded.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Activity className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              11-Module Python Agent
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Inspects headers (SPF/DKIM/DMARC), sender spoofing, URLs, lookalike domains, attachments, and QR phishing locally.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Lock className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              Zero Permanent Storage
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              No database, no disk files, and no browser storage for email data. Everything is wiped on Clear Session or Disconnect.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              Zero External AI / LLMs
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Your private emails are never sent to generative AI models. Scoring is 100% deterministic, explainable Python rules.
            </p>
          </div>
        </div>
        <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          <span>
            Transparency notice: Emails fetched from Gmail are temporarily transmitted to this application&apos;s backend RAM for analysis and are never stored permanently.
          </span>
        </div>
      </section>
    </div>
  );
}
