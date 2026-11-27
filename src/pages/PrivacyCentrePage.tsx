import React from 'react';
import { CheckCircle2, Lock, Trash2 } from 'lucide-react';
import type { SessionAnalytics } from '../types/security';
import { formatTimestamp } from '../utils/securityHelpers';

interface PrivacyCentrePageProps {
  analytics: SessionAnalytics | null;
  gmailConnected: boolean;
  onRequestClearSession: () => void;
}

export const PrivacyCentrePage: React.FC<PrivacyCentrePageProps> = ({
  analytics,
  gmailConnected,
  onRequestClearSession,
}) => {
  const guarantees = [
    { label: 'Gmail Permission Scope', value: 'Read-Only (gmail.readonly)', detail: 'Cannot delete, send, modify, or alter labels on any email.' },
    { label: 'Email Data Processing', value: 'Temporary RAM Only', detail: 'Emails are processed transiently in backend memory and never written to disk.' },
    { label: 'Database Usage', value: 'Not Used (Disabled)', detail: 'No SQL, NoSQL, Firebase Firestore, Supabase, MongoDB, or Redis backend.' },
    { label: 'Permanent Email Storage', value: 'Disabled', detail: 'Zero email bodies, subjects, senders, or attachments are ever persisted.' },
    { label: 'Scan History Storage', value: 'Disabled', detail: 'Risk scores and forensic reports exist strictly during your active session.' },
    { label: 'External AI / LLM Processing', value: 'Disabled', detail: 'Zero calls to Gemini, OpenAI, or any external generative AI service.' },
    { label: 'Local Browser Storage of Email Data', value: 'Disabled', detail: 'No localStorage, sessionStorage, or IndexedDB storage of emails, reports, or tokens.' },
    {
      label: 'Current Session Status',
      value: `${analytics?.total_scanned ?? 0} report(s) in volatile RAM`,
      detail: `Auto-expires at ${formatTimestamp(analytics?.expires_at)} (${analytics?.ttl_minutes ?? 30} min TTL).`,
    },
    {
      label: 'Temporary Memory Cleanup Status',
      value: 'Automatic Sweeper Active',
      detail: 'Server purges expired session memory every 60 seconds and immediately on Clear or Disconnect.',
    },
  ];

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Privacy Centre
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Zero-permanent-storage architecture controls and full data-handling transparency.
          </p>
        </div>

        <button
          type="button"
          onClick={onRequestClearSession}
          className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-red-700 transition-colors whitespace-nowrap shrink-0"
        >
          <Trash2 className="h-4 w-4" aria-hidden="true" />
          Clear Session Data
        </button>
      </div>

      {/* Safeguards Table */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex items-center gap-2 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <Lock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Verified Privacy &amp; Storage Safeguards
          </h2>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {guarantees.map((item) => (
            <div key={item.label} className="grid grid-cols-1 gap-1 px-6 py-4 sm:grid-cols-12 sm:items-center">
              <div className="sm:col-span-4 text-sm font-medium text-slate-900 dark:text-slate-100">
                {item.label}
              </div>
              <div className="sm:col-span-3 flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                {item.value}
              </div>
              <div className="sm:col-span-5 text-xs text-slate-600 dark:text-slate-400">
                {item.detail}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Clear Session Action Card */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          What &ldquo;Clear Session Data&rdquo; Does
        </h2>
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          Clicking <strong>Clear Session Data</strong> immediately deletes all temporary scan results, session statistics,
          forensic investigation reports, and RAM campaign clusters from both your browser state and the backend server RAM.
          It <strong>never deletes or modifies any emails inside your Gmail account</strong>.
          {gmailConnected ? ' Your Gmail connection remains active unless you choose Disconnect.' : ''}
        </p>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs text-slate-600 dark:text-slate-400">
          <p className="font-semibold text-slate-900 dark:text-slate-100">External Systems &amp; Transmission Disclosure</p>
          <p className="leading-relaxed">
            When scanning live Gmail messages, email content is temporarily transmitted over HTTPS to this application&apos;s
            backend process for RAM-only analysis by the Python Security Agent, even though this application never stores emails permanently.
          </p>
          <p className="leading-relaxed">
            Google Gmail and any optional external threat-intelligence services you configure (e.g., URLhaus, PhishTank) are
            separate systems governed by their own privacy and data-handling policies. Private email content is never sent to
            external threat-intelligence feeds—only minimal extracted public indicators (domains/URLs) when enabled.
          </p>
        </div>
      </section>
    </div>
  );
};
