import React from 'react';
import {
  Activity,
  ArrowRight,
  MailPlus,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { BarChart, DoughnutChart, LineChart } from '../components/Charts';
import type {
  MonitorStatusInfo,
  PageId,
  SecurityReport,
  SessionAnalytics,
  ThemeMode,
} from '../types/security';
import { formatTimestamp, getRiskMeta } from '../utils/securityHelpers';

interface OverviewPageProps {
  analytics: SessionAnalytics | null;
  monitorStatus: MonitorStatusInfo | null;
  theme: ThemeMode;
  onNavigate: (page: PageId) => void;
  onSelectReport: (report: SecurityReport) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({
  analytics,
  monitorStatus,
  theme,
  onNavigate,
  onSelectReport,
}) => {
  const total = analytics?.total_scanned ?? 0;
  const safe = analytics?.safe_emails ?? 0;
  const caution = analytics?.caution_emails ?? 0;
  const suspicious = analytics?.suspicious_emails ?? 0;
  const highRisk = analytics?.high_risk_emails ?? 0;
  const threats = analytics?.threats_detected ?? 0;
  const campaigns = analytics?.campaigns ?? [];
  const reports = analytics?.reports ?? [];
  const gmailConnected = Boolean(monitorStatus?.gmail_connected);
  const monitoringActive = Boolean(monitorStatus?.monitoring_active);

  const catLabels = Object.keys(analytics?.category_distribution || {});
  const catValues = Object.values(analytics?.category_distribution || {});

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security Operations Overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Session-only telemetry from your active Python Security Agent. Zero permanent email storage.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {!gmailConnected ? (
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <MailPlus className="h-4 w-4" aria-hidden="true" />
              Connect Mailbox
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onNavigate('live-monitoring')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Activity className="h-4 w-4" aria-hidden="true" />
              Open Live Monitoring
            </button>
          )}
        </div>
      </div>

      {/* 6 Session-Only Statistics Cards */}
      <section aria-label="Session Security Statistics" className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Emails Scanned</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">{total}</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Current RAM session</p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Safe Emails</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-emerald-700 dark:text-emerald-400">{safe}</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Low Risk (0–19)</p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Suspicious Emails</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-orange-700 dark:text-orange-400">{suspicious}</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate">40–69 · Caution: {caution}</p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">High-Risk Emails</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-red-700 dark:text-red-400">{highRisk}</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Score 70–100</p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Threats Detected</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">{threats}</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{campaigns.length} active campaign(s)</p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Monitoring Status</p>
          <p
            className={`mt-2 text-lg font-bold ${
              monitoringActive
                ? 'text-emerald-700 dark:text-emerald-400'
                : gmailConnected
                ? 'text-amber-700 dark:text-amber-400'
                : 'text-slate-600 dark:text-slate-300'
            }`}
          >
            {monitoringActive ? 'Active' : gmailConnected ? 'Paused' : 'Disconnected'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate">
            {gmailConnected ? monitorStatus?.gmail_email : 'Connect Gmail ID'}
          </p>
        </div>
      </section>

      {/* Clean Empty State — Zero Preloaded User Data */}
      {total === 0 ? (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-8 md:p-10">
          <div className="mx-auto max-w-2xl text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
              <ShieldCheck className="h-6 w-6" aria-hidden="true" />
            </div>
            <h2 className="mt-4 text-xl font-bold text-slate-900 dark:text-slate-100">
              No Emails Scanned in This Session Yet
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              Scam Detector V3.0 starts with an empty memory buffer and never preloads or stores user data.
              Connect your Gmail ID on the dedicated Connect Mailbox page to monitor incoming mail, or inspect
              an individual raw email in the Email Scanner.
            </p>
            <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('connect-mailbox')}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
              >
                <MailPlus className="h-4 w-4" aria-hidden="true" />
                Connect Gmail ID &amp; Start Monitoring
              </button>
              <button
                type="button"
                onClick={() => onNavigate('email-scanner')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-5 py-2.5 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                Open Raw Email Scanner
              </button>
            </div>
            <p className="mt-6 text-xs text-slate-500 dark:text-slate-400">
              Read-Only Gmail Access · RAM-Only Processing · Zero Database · Zero External LLM
            </p>
          </div>
        </section>
      ) : (
        <>
          {/* Visualizations Row */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <section className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Risk Classification Distribution
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">Session breakdown across 4 risk tiers</p>
              <div className="mt-4">
                <DoughnutChart
                  theme={theme}
                  ariaLabel="Risk classification distribution chart"
                  labels={['Low Risk', 'Caution', 'Suspicious', 'High Risk']}
                  values={[safe, caution, suspicious, highRisk]}
                  colors={['#16a34a', '#d97706', '#ea580c', '#dc2626']}
                />
              </div>
            </section>

            <section className="lg:col-span-8 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Email Scan Risk Timeline
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Chronological heuristic risk score (0–100) for emails scanned in this session
              </p>
              <div className="mt-4">
                <LineChart
                  theme={theme}
                  ariaLabel="Email scan risk timeline chart"
                  labels={(analytics?.timeline || []).map((t) => t.label)}
                  values={(analytics?.timeline || []).map((t) => t.score)}
                  datasetLabel="Risk Score"
                />
              </div>
            </section>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <section className="lg:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Detection Category Distribution
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Frequency of triggered detection layers across scanned mail
              </p>
              <div className="mt-4">
                <BarChart
                  theme={theme}
                  horizontal
                  ariaLabel="Detection category distribution chart"
                  labels={catLabels}
                  datasets={[{ label: 'Detections', data: catValues, backgroundColor: '#2563eb' }]}
                />
              </div>
            </section>

            <section className="lg:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Suspicious Senders &amp; Campaigns
                    </h2>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      Highest-risk senders observed during this RAM session
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate('campaign-analysis')}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                  >
                    Campaigns ({campaigns.length})
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>

                {(analytics?.suspicious_senders || []).length === 0 ? (
                  <p className="mt-8 text-sm text-slate-500 dark:text-slate-400">
                    No senders have exceeded the Caution threshold (20+) in this session.
                  </p>
                ) : (
                  <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
                    {(analytics?.suspicious_senders || []).slice(0, 5).map((s) => {
                      const meta = getRiskMeta(s.maxScore);
                      return (
                        <div key={s.sender} className="flex items-center justify-between py-2.5 text-sm">
                          <span className="font-mono text-xs text-slate-800 dark:text-slate-200 truncate pr-4">
                            {s.sender}
                          </span>
                          <div className="flex items-center gap-3 shrink-0 font-mono text-xs tabular-nums">
                            <span className="text-slate-500 dark:text-slate-400">{s.count} msg</span>
                            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                            <span className={`font-semibold ${meta.textClass}`}>{s.maxScore}/100</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* Recent Scanned Activity Table */}
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Recent Session Scan Results
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Select any scanned email to inspect full forensic evidence
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('email-scanner')}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
              >
                View All in Scanner
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="px-5 py-3">Sender</th>
                    <th className="px-5 py-3">Subject</th>
                    <th className="px-5 py-3 text-right">Risk Score</th>
                    <th className="px-5 py-3">Classification</th>
                    <th className="px-5 py-3">Primary Detection Reason</th>
                    <th className="px-5 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {reports.slice(0, 8).map((r) => {
                    const meta = getRiskMeta(r.risk_score);
                    return (
                      <tr key={r.report_id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors">
                        <td className="px-5 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 max-w-[200px] truncate">
                          {r.email_overview.sender}
                        </td>
                        <td className="px-5 py-3 text-slate-900 dark:text-slate-100 max-w-[260px] truncate">
                          {r.email_overview.subject}
                        </td>
                        <td className={`px-5 py-3 text-right font-mono font-semibold tabular-nums ${meta.textClass}`}>
                          {r.risk_score}/100
                        </td>
                        <td className="px-5 py-3 whitespace-nowrap">
                          <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${meta.textClass}`}>
                            {r.risk_score >= 40 ? (
                              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            ) : (
                              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                            {r.classification}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-xs text-slate-600 dark:text-slate-400 max-w-[260px] truncate">
                          {r.main_detection_reason}
                        </td>
                        <td className="px-5 py-3 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => onSelectReport(r)}
                            className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                          >
                            Investigate
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>Last sync: {formatTimestamp(monitorStatus?.last_sync_at)}</span>
              <span>Session expires: {formatTimestamp(analytics?.expires_at)}</span>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
