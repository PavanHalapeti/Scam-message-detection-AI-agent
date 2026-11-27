import React from 'react';
import { Layers, MailPlus, ShieldAlert } from 'lucide-react';
import type { CampaignCluster, PageId, SecurityReport } from '../types/security';
import { getRiskMeta } from '../utils/securityHelpers';

interface CampaignAnalysisPageProps {
  campaigns: CampaignCluster[];
  reports: SecurityReport[];
  onSelectReport: (report: SecurityReport) => void;
  onNavigate: (page: PageId) => void;
}

export const CampaignAnalysisPage: React.FC<CampaignAnalysisPageProps> = ({
  campaigns,
  reports,
  onSelectReport,
  onNavigate,
}) => {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          Campaign Analysis
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Correlates related suspicious emails within the active RAM session by sender domain, subject similarity, shared URLs, and attack techniques.
        </p>
      </div>

      {campaigns.length === 0 ? (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-10 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300">
            <Layers className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="mt-4 text-base font-semibold text-slate-900 dark:text-slate-100">
            No Coordinated Campaigns Detected in This Session
          </h2>
          <p className="mt-1.5 max-w-lg mx-auto text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Campaign clusters appear automatically when two or more scanned emails in your active session share suspicious sender domains, URL patterns, impersonated brands, or similar subject lines. All campaign data disappears immediately when you clear your session.
          </p>
          <div className="mt-5 flex items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors"
            >
              <MailPlus className="h-4 w-4" aria-hidden="true" />
              Connect Mailbox
            </button>
            <button
              type="button"
              onClick={() => onNavigate('email-scanner')}
              className="rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              Open Email Scanner
            </button>
          </div>
        </section>
      ) : (
        <div className="space-y-6">
          {campaigns.map((cmp) => {
            const meta = getRiskMeta(cmp.peak_risk_score);
            return (
              <section
                key={cmp.campaign_id}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
              >
                <div className="flex flex-wrap items-center justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <div>
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">{cmp.campaign_id}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{cmp.email_count} related emails</span>
                      <span aria-hidden="true">·</span>
                      <span>RAM-only cluster</span>
                    </div>
                    <h2 className="mt-1 text-lg font-bold text-slate-900 dark:text-slate-100">{cmp.name}</h2>
                  </div>

                  <div className="text-right">
                    <p className={`inline-flex items-center gap-1.5 text-sm font-bold ${meta.textClass}`}>
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      {cmp.combined_threat_assessment}
                    </p>
                    <p className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      Peak {cmp.peak_risk_score}/100 · Avg {cmp.average_risk_score}/100
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-6 p-6 md:grid-cols-3 text-xs border-b border-slate-200 dark:border-slate-800">
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-slate-100">Shared Sender Domains</p>
                    <p className="mt-1 font-mono text-slate-600 dark:text-slate-400">
                      {cmp.shared_sender_domains.length > 0 ? cmp.shared_sender_domains.join(', ') : 'Varied sender domains'}
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-slate-100">Shared URL Patterns</p>
                    <p className="mt-1 font-mono text-slate-600 dark:text-slate-400">
                      {cmp.shared_url_domains.length > 0 ? cmp.shared_url_domains.join(', ') : 'No shared external URL hosts'}
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-slate-100">Common Attack Techniques</p>
                    <p className="mt-1 text-slate-600 dark:text-slate-400">
                      {cmp.common_techniques.length > 0 ? cmp.common_techniques.join(' · ') : 'Matched structural overlap'}
                    </p>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 dark:border-slate-800 font-semibold text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="px-6 py-3">Sender</th>
                        <th className="px-6 py-3">Subject</th>
                        <th className="px-6 py-3 text-right">Risk Score</th>
                        <th className="px-6 py-3">Classification</th>
                        <th className="px-6 py-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {cmp.related_reports.map((rel) => {
                        const rMeta = getRiskMeta(rel.risk_score);
                        const fullReport = reports.find((r) => r.report_id === rel.report_id);
                        return (
                          <tr key={rel.report_id}>
                            <td className="px-6 py-3 font-mono text-slate-700 dark:text-slate-300">{rel.sender}</td>
                            <td className="px-6 py-3 text-slate-900 dark:text-slate-100">{rel.subject}</td>
                            <td className={`px-6 py-3 text-right font-mono font-semibold tabular-nums ${rMeta.textClass}`}>
                              {rel.risk_score}/100
                            </td>
                            <td className={`px-6 py-3 font-semibold ${rMeta.textClass}`}>{rel.classification}</td>
                            <td className="px-6 py-3 text-right">
                              {fullReport && (
                                <button
                                  type="button"
                                  onClick={() => onSelectReport(fullReport)}
                                  className="font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                                >
                                  Investigate
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                <div className="px-6 py-3 text-[11px] text-slate-500 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800">
                  {cmp.storage_notice}
                </div>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
};
