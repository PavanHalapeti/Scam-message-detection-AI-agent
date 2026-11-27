import React, { useMemo, useState } from 'react';
import { BarChart3, MailPlus } from 'lucide-react';
import { BarChart, DoughnutChart, LineChart } from '../components/Charts';
import type { PageId, SessionAnalytics, ThemeMode } from '../types/security';

interface SecurityAnalyticsPageProps {
  analytics: SessionAnalytics | null;
  theme: ThemeMode;
  onNavigate: (page: PageId) => void;
}

export const SecurityAnalyticsPage: React.FC<SecurityAnalyticsPageProps> = ({
  analytics,
  theme,
  onNavigate,
}) => {
  const [sourceFilter, setSourceFilter] = useState<'all' | 'live_gmail' | 'manual_paste'>('all');

  const filtered = useMemo(() => {
    const reports = analytics?.reports || [];
    if (sourceFilter === 'all') return reports;
    return reports.filter((r) => r.source === sourceFilter);
  }, [analytics, sourceFilter]);

  const computed = useMemo(() => {
    let safe = 0;
    let suspiciousOrHigh = 0;
    const hist = [0, 0, 0, 0, 0];
    const cats: Record<string, number> = {
      'Sender & Domain': 0,
      'URL & Destination': 0,
      'Auth & Headers': 0,
      'Social Engineering': 0,
      'Brand Impersonation': 0,
      'Attachments & QR': 0,
    };
    const keyMap: Record<string, string> = {
      sender_domain: 'Sender & Domain',
      url_destination: 'URL & Destination',
      auth_headers: 'Auth & Headers',
      social_engineering: 'Social Engineering',
      brand_impersonation: 'Brand Impersonation',
      attachments_qr: 'Attachments & QR',
    };
    const techMap = new Map<string, number>();
    const auth = {
      SPF: { pass: 0, fail: 0, unavailable: 0 },
      DKIM: { pass: 0, fail: 0, unavailable: 0 },
      DMARC: { pass: 0, fail: 0, unavailable: 0 },
    };

    for (const r of filtered) {
      if (r.risk_score >= 40) suspiciousOrHigh += 1;
      else safe += 1;
      hist[Math.min(4, Math.floor(r.risk_score / 20))] += 1;

      for (const b of r.score_breakdown) {
        if (b.score > 0 && keyMap[b.category_key]) {
          cats[keyMap[b.category_key]] += 1;
        }
      }
      for (const ev of r.evidence) {
        if (ev.status === 'detected' || ev.status === 'failed_check') {
          techMap.set(ev.title, (techMap.get(ev.title) || 0) + 1);
        }
      }
      for (const chk of r.auth_checks) {
        const bucket = auth[chk.mechanism];
        if (!bucket) continue;
        if (chk.status === 'pass') bucket.pass += 1;
        else if (chk.status === 'fail' || chk.status === 'softfail') bucket.fail += 1;
        else bucket.unavailable += 1;
      }
    }

    const topTech = [...techMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6);

    const timeline = [...filtered]
      .reverse()
      .map((r) => ({ label: (r.analyzed_at || '').slice(11, 19) || '--:--', score: r.risk_score }));

    return { safe, suspiciousOrHigh, hist, cats, topTech, auth, timeline };
  }, [filtered]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security Analytics
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Real-time charts generated exclusively from emails scanned during your current RAM session.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-slate-800 p-1">
          {([
            ['all', 'All Session Scans'],
            ['live_gmail', 'Live Gmail'],
            ['manual_paste', 'Raw EML'],
          ] as const).map(([val, label]) => (
            <button
              key={val}
              type="button"
              onClick={() => setSourceFilter(val)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                sourceFilter === val
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-10 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300">
            <BarChart3 className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="mt-4 text-base font-semibold text-slate-900 dark:text-slate-100">
            No Session Analytics Data Yet
          </h2>
          <p className="mt-1.5 max-w-md mx-auto text-xs text-slate-500 dark:text-slate-400">
            Scam Detector V3.0 never fabricates production charts or statistics. Connect your Gmail ID or scan raw emails to populate real-time session analytics.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('connect-mailbox')}
            className="mt-5 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors"
          >
            <MailPlus className="h-4 w-4" aria-hidden="true" />
            Connect Mailbox
          </button>
        </section>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Emails Scanned Over Time</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Risk score trajectory across session scans</p>
            <div className="mt-4">
              <LineChart
                theme={theme}
                ariaLabel="Emails scanned over time chart"
                labels={computed.timeline.map((t) => t.label)}
                values={computed.timeline.map((t) => t.score)}
                datasetLabel="Risk Score"
              />
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Safe / Caution vs Suspicious / High Risk</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Threshold split at score 40</p>
            <div className="mt-4">
              <DoughnutChart
                theme={theme}
                ariaLabel="Safe versus suspicious emails chart"
                labels={['Low Risk / Caution (< 40)', 'Suspicious / High Risk (40+)']}
                values={[computed.safe, computed.suspiciousOrHigh]}
                colors={['#16a34a', '#dc2626']}
              />
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Threat Category Distribution</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Weighted categories triggered across scanned messages</p>
            <div className="mt-4">
              <BarChart
                theme={theme}
                horizontal
                ariaLabel="Threat category distribution chart"
                labels={Object.keys(computed.cats)}
                datasets={[{ label: 'Triggers', data: Object.values(computed.cats), backgroundColor: '#2563eb' }]}
              />
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Risk Score Distribution</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Histogram grouped into 20-point intervals</p>
            <div className="mt-4">
              <BarChart
                theme={theme}
                ariaLabel="Risk score histogram chart"
                labels={['0–19', '20–39', '40–59', '60–79', '80–100']}
                datasets={[
                  {
                    label: 'Emails',
                    data: computed.hist,
                    backgroundColor: ['#16a34a', '#d97706', '#f97316', '#ea580c', '#dc2626'],
                  },
                ]}
              />
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Email Authentication Outcomes</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">SPF, DKIM, and DMARC pass / fail / unavailable breakdown</p>
            <div className="mt-4">
              <BarChart
                theme={theme}
                stacked
                ariaLabel="Email authentication outcomes chart"
                labels={['SPF', 'DKIM', 'DMARC']}
                datasets={[
                  {
                    label: 'Pass',
                    data: [computed.auth.SPF.pass, computed.auth.DKIM.pass, computed.auth.DMARC.pass],
                    backgroundColor: '#16a34a',
                  },
                  {
                    label: 'Fail / Softfail',
                    data: [computed.auth.SPF.fail, computed.auth.DKIM.fail, computed.auth.DMARC.fail],
                    backgroundColor: '#dc2626',
                  },
                  {
                    label: 'Unavailable / None',
                    data: [computed.auth.SPF.unavailable, computed.auth.DKIM.unavailable, computed.auth.DMARC.unavailable],
                    backgroundColor: '#64748b',
                  },
                ]}
              />
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Most Frequently Detected Techniques</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Top rule matches observed in this session</p>
            {computed.topTech.length === 0 ? (
              <p className="mt-6 text-xs text-slate-500 dark:text-slate-400">No threat techniques triggered in current filter.</p>
            ) : (
              <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {computed.topTech.map(([name, count]) => (
                  <div key={name} className="flex items-center justify-between py-2.5">
                    <span className="text-slate-800 dark:text-slate-200 pr-4">{name}</span>
                    <span className="font-mono font-semibold tabular-nums text-blue-600 dark:text-blue-400">
                      {count}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
