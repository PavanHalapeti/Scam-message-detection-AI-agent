import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileSearch,
  Link2,
  Paperclip,
  QrCode,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { InterfaceMode, PageId, SecurityReport } from '../types/security';
import { formatBytes, formatReportForClipboard, formatTimestamp, getRiskMeta } from '../utils/securityHelpers';

interface EmailInvestigationPageProps {
  report: SecurityReport | null;
  allReports: SecurityReport[];
  interfaceMode: InterfaceMode;
  onSelectReport: (report: SecurityReport) => void;
  onNavigate: (page: PageId) => void;
}

export const EmailInvestigationPage: React.FC<EmailInvestigationPageProps> = ({
  report,
  allReports,
  interfaceMode,
  onSelectReport,
  onNavigate,
}) => {
  const [copied, setCopied] = useState(false);

  if (!report) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Email Forensic Investigation
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Inspect deep header authentication, defanged URLs, attachment metadata, and explainable scoring evidence.
          </p>
        </div>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-10 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300">
            <FileSearch className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="mt-4 text-base font-semibold text-slate-900 dark:text-slate-100">
            No Investigation Report Selected
          </h2>
          <p className="mt-1.5 max-w-md mx-auto text-xs text-slate-500 dark:text-slate-400">
            Scan an email from your connected Gmail mailbox or paste a raw email in the Email Scanner, then click Investigate.
          </p>
          <div className="mt-5 flex items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('email-scanner')}
              className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors"
            >
              Open Email Scanner
            </button>
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              Connect Mailbox
            </button>
          </div>
        </section>
      </div>
    );
  }

  const meta = getRiskMeta(report.risk_score);

  const handleCopyReport = async () => {
    try {
      await navigator.clipboard.writeText(formatReportForClipboard(report));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Bar */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-mono">{report.report_id}</span>
            <span aria-hidden="true">·</span>
            <span>{report.source === 'live_gmail' ? 'Live Gmail Scan' : 'Manual Raw EML Scan'}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{report.processing_time_ms} ms</span>
            <span aria-hidden="true">·</span>
            <span>{interfaceMode === 'beginner' ? 'Beginner View' : 'Technical Forensic View'}</span>
          </div>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {report.email_overview.subject}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {allReports.length > 1 && (
            <select
              aria-label="Switch active investigation report"
              value={report.report_id}
              onChange={(e) => {
                const target = allReports.find((r) => r.report_id === e.target.value);
                if (target) onSelectReport(target);
              }}
              className="max-w-[240px] rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              {allReports.map((r) => (
                <option key={r.report_id} value={r.report_id}>
                  [{r.risk_score}] {r.email_overview.subject.slice(0, 38)}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={handleCopyReport}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied to Clipboard' : 'Copy Forensic Report'}
          </button>
        </div>
      </div>

      {/* Section A & B: Risk Assessment + Email Overview */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 flex flex-col justify-between">
          <div>
            <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Explainable Risk Assessment</p>
            <div className="mt-3 flex items-baseline gap-3">
              <span className={`font-mono text-5xl font-bold tabular-nums ${meta.textClass}`}>
                {report.risk_score}
              </span>
              <span className="font-mono text-lg text-slate-400">/ 100</span>
              <span className={`ml-auto inline-flex items-center gap-1.5 text-sm font-bold ${meta.textClass}`}>
                {report.risk_score >= 40 ? (
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                )}
                {report.classification}
              </span>
            </div>

            <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
              <div
                className={`h-full transition-all ${meta.barClass}`}
                style={{ width: `${Math.max(3, report.risk_score)}%` }}
              />
            </div>

            <p className="mt-3 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              {report.score_disclaimer}
            </p>
          </div>

          {/* Separate Metrics: Evidence Strength & Analysis Coverage */}
          <dl className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 gap-4 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Evidence Strength</dt>
              <dd className="mt-1 font-semibold text-slate-900 dark:text-slate-100">{report.evidence_strength}</dd>
              <dd className="mt-0.5 text-slate-500 dark:text-slate-400 leading-snug">
                {report.evidence_strength_note}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">Analysis Coverage</dt>
              <dd className="mt-1 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                {report.analysis_coverage_pct}% ({report.coverage_summary.completed}/{report.coverage_summary.total_modules} modules)
              </dd>
              <dd className="mt-0.5 text-slate-500 dark:text-slate-400 leading-snug">
                {report.incomplete_analysis
                  ? `Incomplete: ${report.coverage_summary.unavailable} unavailable, ${report.coverage_summary.failed} failed (not penalized as fraud).`
                  : 'All 11 detection modules completed cleanly.'}
              </dd>
            </div>
          </dl>
        </section>

        <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Email Overview</h2>
            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Sender</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                  {report.email_overview.sender_display_name
                    ? `${report.email_overview.sender_display_name} <${report.email_overview.sender}>`
                    : report.email_overview.sender}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Reply-To</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                  {report.email_overview.reply_to || 'Same as sender / Not specified'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Recipient</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                  {report.email_overview.recipient || 'Not specified'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Received Date</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {formatTimestamp(report.email_overview.received_at)}
                </dd>
              </div>
            </dl>
          </div>

          {/* 6-Category Weighted Score Breakdown */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Weighted Score Breakdown (100 pts)
              </h2>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {report.duplicates_merged} duplicate signal(s) merged
              </span>
            </div>

            <div className="mt-3 space-y-2.5">
              {report.score_breakdown.map((cat) => {
                const pct = Math.round((cat.score / Math.max(1, cat.max_score)) * 100);
                return (
                  <div key={cat.category_key}>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-700 dark:text-slate-300">{cat.category_label}</span>
                      <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {cat.score} / {cat.max_score}
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                      <div
                        className={`h-full ${
                          pct >= 70
                            ? 'bg-red-600 dark:bg-red-500'
                            : pct >= 35
                            ? 'bg-amber-600 dark:bg-amber-500'
                            : 'bg-blue-600 dark:bg-blue-500'
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            {report.corroboration_adjustment ? (
              <p className="mt-3 text-xs text-amber-700 dark:text-amber-400">
                {report.corroboration_reason}
              </p>
            ) : null}
          </div>
        </section>
      </div>

      {/* Section F & G: Explanation Engine & Recommended Actions */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Explanation Engine ({interfaceMode === 'beginner' ? 'Plain-Language Summary' : 'Technical Assessment'})
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
            {interfaceMode === 'beginner' ? report.beginner_summary : report.technical_summary}
          </p>

          <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800">
            <h3 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
              Detected Evidence ({report.evidence.length})
            </h3>
            {report.evidence.length === 0 ? (
              <p className="mt-2 text-sm text-emerald-700 dark:text-emerald-400">
                No suspicious signatures or failed checks were detected in the inspected fields.
              </p>
            ) : (
              <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
                {report.evidence.map((ev) => (
                  <div key={ev.id} className="py-3 first:pt-0 last:pb-0">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{ev.title}</p>
                      <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
                        <span className="capitalize text-slate-500 dark:text-slate-400">{ev.severity}</span>
                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                        <span className={ev.points > 0 ? 'font-semibold text-red-700 dark:text-red-400' : 'text-slate-500 dark:text-slate-400'}>
                          +{ev.points} pts
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      {interfaceMode === 'beginner' ? ev.beginner_explanation : ev.technical_detail}
                    </p>
                    {interfaceMode === 'technical' && (
                      <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-500">
                        Module: {ev.module} · Key: {ev.dedup_key}
                        {ev.corroborated_by.length > 1 ? ` · Corroborated by: ${ev.corroborated_by.join(', ')}` : ''}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-6">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recommended Actions</h2>
            <ul className="mt-3 space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
              {report.recommendations.map((rec, i) => (
                <li key={i} className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                  <span className="leading-relaxed">{rec}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* SPF / DKIM / DMARC Authentication Summary */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Email Authentication (SPF, DKIM, DMARC)
            </h2>
            <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
              {report.auth_checks.map((chk) => {
                const statusColor =
                  chk.status === 'pass'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : chk.status === 'fail' || chk.status === 'softfail'
                    ? 'text-red-700 dark:text-red-400'
                    : 'text-slate-500 dark:text-slate-400';
                return (
                  <div key={chk.mechanism} className="py-2.5 first:pt-0 last:pb-0">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {chk.mechanism}
                      </span>
                      <span className={`font-mono font-semibold uppercase ${statusColor}`}>
                        {chk.status}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                      {interfaceMode === 'beginner' ? chk.beginner_note : chk.detail}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Section D: URL Investigation (Safe Defanged Preview) */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              URL Investigation ({report.urls.length})
            </h2>
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            All URLs are defanged and never auto-opened
          </span>
        </div>

        {report.urls.length === 0 ? (
          <p className="p-5 text-xs text-slate-500 dark:text-slate-400">
            No external HTTP/HTTPS links were extracted from this email.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 font-semibold text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3">Displayed Link Text</th>
                  <th className="px-5 py-3">Destination Domain</th>
                  <th className="px-5 py-3">Safe Defanged Preview</th>
                  <th className="px-5 py-3">Reputation &amp; Findings</th>
                  <th className="px-5 py-3 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {report.urls.map((u, idx) => {
                  const uMeta = getRiskMeta(
                    u.risk_level === 'High' ? 80 : u.risk_level === 'Suspicious' ? 50 : u.risk_level === 'Caution' ? 25 : 0
                  );
                  return (
                    <tr key={`${u.raw_url}-${idx}`}>
                      <td className="px-5 py-3 text-slate-800 dark:text-slate-200 max-w-[180px] truncate">
                        {u.display_text}
                      </td>
                      <td className="px-5 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {u.destination_domain}
                      </td>
                      <td className="px-5 py-3 font-mono text-slate-600 dark:text-slate-400 max-w-[260px] break-all">
                        {u.defanged_url}
                      </td>
                      <td className="px-5 py-3 text-slate-600 dark:text-slate-400">
                        <p className="font-medium text-slate-800 dark:text-slate-200">{u.reputation_status}</p>
                        <p className="text-[11px] text-slate-500">Source: {u.reputation_source}</p>
                        {u.findings.length > 0 && (
                          <p className="mt-1 text-red-700 dark:text-red-400">{u.findings.join(' ')}</p>
                        )}
                      </td>
                      <td className={`px-5 py-3 text-right font-semibold whitespace-nowrap ${uMeta.textClass}`}>
                        {u.risk_level}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Attachments & QR Findings */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <Paperclip className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Attachment Metadata Analysis ({report.attachments.length})
              </h2>
            </div>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">Never executed or opened</span>
          </div>

          {report.attachments.length === 0 ? (
            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">No attachments present on this email.</p>
          ) : (
            <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
              {report.attachments.map((att, i) => (
                <div key={`${att.filename}-${i}`} className="py-3 first:pt-0 last:pb-0 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{att.filename}</span>
                    <span className="font-semibold text-slate-600 dark:text-slate-300">{att.risk_level}</span>
                  </div>
                  <p className="mt-1 font-mono text-slate-500 dark:text-slate-400">
                    {att.mime_type} · {formatBytes(att.size_bytes)} · Ext: {att.extension}
                  </p>
                  {att.warnings.length > 0 && (
                    <p className="mt-1 text-red-700 dark:text-red-400">{att.warnings.join(' ')}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
          <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <QrCode className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                QR Phishing (&ldquo;Quishing&rdquo;) Findings ({report.qr_findings.length})
              </h2>
            </div>
          </div>

          {report.qr_findings.length === 0 ? (
            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
              No embedded QR code phishing indicators detected in this message.
            </p>
          ) : (
            <div className="mt-3 space-y-3 text-xs">
              {report.qr_findings.map((q, i) => (
                <div key={i} className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">{q.source_hint}</span>
                    <span className="font-semibold text-red-700 dark:text-red-400">{q.risk_level}</span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">{q.explanation}</p>
                  {q.defanged_destination && (
                    <p className="font-mono text-slate-800 dark:text-slate-200 break-all">
                      Destination: {q.defanged_destination}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Section E: Technical Forensics & Module Telemetry (Expanded in Technical Mode) */}
      {interfaceMode === 'technical' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Selected Technical Email Headers
            </h2>
            {Object.keys(report.selected_headers || {}).length === 0 ? (
              <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                No raw RFC-2822 technical headers were available on this copy.
              </p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {Object.entries(report.selected_headers).map(([k, v]) => (
                      <tr key={k}>
                        <td className="py-2 pr-4 font-semibold text-slate-600 dark:text-slate-400 whitespace-nowrap align-top">
                          {k}
                        </td>
                        <td className="py-2 text-slate-900 dark:text-slate-200 break-all">{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Python Agent Module Execution ({report.module_statuses.length})
            </h2>
            <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {report.module_statuses.map((m) => (
                <div key={m.module_name} className="flex items-center justify-between py-2">
                  <div>
                    <p className="font-mono text-slate-900 dark:text-slate-100">{m.module_name}</p>
                    {m.error_message && (
                      <p className="text-red-600 dark:text-red-400 flex items-center gap-1 mt-0.5">
                        <AlertTriangle className="h-3 w-3" /> {m.error_message}
                      </p>
                    )}
                  </div>
                  <div className="flex items-center gap-2 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    <span className="capitalize">{m.status}</span>
                    <span>·</span>
                    <span>{m.duration_ms}ms</span>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
