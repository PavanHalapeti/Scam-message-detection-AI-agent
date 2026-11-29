import React from 'react';
import {
  Activity,
  MailPlus,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { formatTimestamp, getRiskMeta } from '../utils/securityHelpers.js';

export function LiveMonitoringPage({
  monitorStatus,
  reports,
  isSyncing,
  fullScanProgress,
  onStartMonitoring,
  onStopMonitoring,
  onSyncNow,
  onScanAllEmails,
  onStopFullScan,
  onSelectReport,
  onNavigate,
}) {
  const connected = Boolean(monitorStatus?.gmail_connected);
  const active = Boolean(monitorStatus?.monitoring_active);
  const liveReports = reports.filter((r) => r.source === 'live_gmail');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Live Email Monitoring
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Monitors incoming Gmail activity in real time without modifying, deleting, or permanently storing messages.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {!connected ? (
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <MailPlus className="h-4 w-4" aria-hidden="true" />
              Connect Gmail ID
            </button>
          ) : (
            <>
              {!active ? (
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
                  Stop Full Scan
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onScanAllEmails}
                  disabled={isSyncing}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Activity className="h-4 w-4" aria-hidden="true" />
                  Scan All Previous Mail
                </button>
              )}
              <button
                type="button"
                onClick={onSyncNow}
                disabled={isSyncing || Boolean(fullScanProgress)}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`h-4 w-4 ${isSyncing ? 'animate-spin' : ''}`} aria-hidden="true" />
                {isSyncing ? 'Synchronizing...' : 'Sync Now'}
              </button>
            </>
          )}
        </div>
      </div>

      {/* Monitoring Telemetry Grid */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Gmail Account</p>
          <p className="mt-1.5 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
            {connected ? monitorStatus?.gmail_email : 'Disconnected'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Scope: {monitorStatus?.folders === 'all' ? 'All Accessible Mail' : monitorStatus?.folders === 'spam' ? 'Spam Only' : 'Inbox Only'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Monitoring Engine</p>
          <p
            className={`mt-1.5 text-base font-bold ${
              active
                ? 'text-emerald-700 dark:text-emerald-400'
                : 'text-slate-600 dark:text-slate-300'
            }`}
          >
            {active ? 'Active' : 'Paused'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {isSyncing ? 'Analyzing incoming messages...' : `Health: ${monitorStatus?.health || 'Idle'}`}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Processed / New Detected</p>
          <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {Math.max(monitorStatus?.total_processed ?? 0, reports.length).toLocaleString()}{' '}
            <span className="text-sm font-normal text-slate-500 dark:text-slate-400">
              / {monitorStatus?.new_emails_detected ?? 0} new
            </span>
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Last sync: {formatTimestamp(monitorStatus?.last_sync_at)}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Gmail Watch &amp; Pub/Sub</p>
          <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
            {monitorStatus?.pubsub_configured ? 'Pub/Sub Push Active' : 'History Sync Fallback'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {monitorStatus?.watch_expiration_ms
              ? `Watch expires ${formatTimestamp(new Date(monitorStatus.watch_expiration_ms).toISOString())}`
              : 'Configure GMAIL_PUBSUB_TOPIC for push'}
          </p>
        </div>
      </section>

      {/* Honest Transport Notice */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] px-5 py-3.5 text-xs text-slate-600 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2">
        <span>
          <strong className="text-slate-900 dark:text-slate-200">Active Sync Mode:</strong>{' '}
          {monitorStatus?.mode_description || 'Periodic Gmail history.list Synchronization (Pub/Sub topic not configured)'}
        </span>
        <span>Gmail messages are never modified or deleted automatically.</span>
      </div>

      {/* Live Email Activity List */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <Activity className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live Incoming Activity Feed
            </h2>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {liveReports.length} live Gmail scan(s)
          </span>
        </div>

        {!connected ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              No Gmail mailbox connected for live monitoring
            </p>
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              Go to the Connect Mailbox page to authorize read-only access to your Gmail ID and enable live monitoring.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="mt-5 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors"
            >
              <MailPlus className="h-4 w-4" aria-hidden="true" />
              Go to Connect Mailbox
            </button>
          </div>
        ) : liveReports.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {active ? 'Monitoring active — waiting for new emails' : 'Monitoring is paused'}
            </p>
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              Click &ldquo;Sync Now&rdquo; to fetch and scan recent incoming messages immediately, or leave monitoring active to check automatically every 30 seconds.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {liveReports.map((r) => {
              const meta = getRiskMeta(r.risk_score);
              return (
                <div
                  key={r.report_id}
                  className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono text-slate-700 dark:text-slate-300">{r.email_overview.sender}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{formatTimestamp(r.analyzed_at)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{r.processing_time_ms} ms</span>
                    </div>
                    <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {r.email_overview.subject}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 truncate">
                      {r.main_detection_reason}
                    </p>
                  </div>

                  <div className="flex items-center gap-5 shrink-0">
                    <div className="text-right">
                      <p className={`font-mono text-base font-bold tabular-nums ${meta.textClass}`}>
                        {r.risk_score}/100
                      </p>
                      <p className={`inline-flex items-center gap-1 text-xs font-semibold ${meta.textClass}`}>
                        {r.risk_score >= 40 ? (
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        {r.classification}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onSelectReport(r)}
                      className="rounded-lg border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      Investigate
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
