import React, { useState } from 'react';
import { Globe, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { IndicatorLookupResult, ThreatIntelCatalog } from '../types/security';
import { formatTimestamp } from '../utils/securityHelpers';

interface ThreatIntelligencePageProps {
  catalog: ThreatIntelCatalog | null;
  onLookupIndicator: (indicator: string) => Promise<IndicatorLookupResult>;
}

export const ThreatIntelligencePage: React.FC<ThreatIntelligencePageProps> = ({
  catalog,
  onLookupIndicator,
}) => {
  const [query, setQuery] = useState('');
  const [lookupResult, setLookupResult] = useState<IndicatorLookupResult | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [isLookingUp, setIsLookingUp] = useState(false);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setLookupError(null);
    if (query.trim().length < 3) {
      setLookupError('Enter a domain name or URL indicator (e.g., paypa1-security-alert.xyz).');
      return;
    }
    setIsLookingUp(true);
    try {
      const res = await onLookupIndicator(query.trim());
      setLookupResult(res);
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'Indicator lookup failed.');
    } finally {
      setIsLookingUp(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          Threat Intelligence
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Reputable feed attribution, indicator-only domain verification, and session-extracted threat indicators.
        </p>
      </div>

      {/* Privacy Disclosure */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] px-5 py-3.5 text-xs text-slate-600 dark:text-slate-400">
        <strong className="text-slate-900 dark:text-slate-100">Indicator-Only Privacy Policy:</strong>{' '}
        {catalog?.privacy_disclosure ||
          'Private email bodies, subjects, and attachments are never transmitted to external threat-intelligence providers. Unknown domains are never automatically classified as safe.'}
      </div>

      {/* Indicator Lookup Tool */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Check Domain or URL Indicator
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Verify a public domain or defanged link against local threat feeds and brand lookalike heuristics without opening the link.
        </p>

        <form onSubmit={handleLookup} className="mt-4 flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" aria-hidden="true" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter domain or URL (e.g. paypal-verify.xyz)..."
              aria-label="Domain or URL indicator to check"
              className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] pl-9 pr-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <button
            type="submit"
            disabled={isLookingUp}
            className="rounded-lg bg-blue-600 px-5 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            {isLookingUp ? 'Checking...' : 'Check Indicator'}
          </button>
        </form>

        {lookupError && (
          <p role="alert" className="mt-3 text-xs font-medium text-red-600 dark:text-red-400">
            {lookupError}
          </p>
        )}

        {lookupResult && (
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                {lookupResult.defanged || lookupResult.indicator}
              </span>
              <span
                className={`inline-flex items-center gap-1.5 font-semibold ${
                  lookupResult.matched
                    ? 'text-red-700 dark:text-red-400'
                    : lookupResult.verdict.includes('Lookalike')
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-slate-600 dark:text-slate-300'
                }`}
              >
                {lookupResult.matched ? (
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                )}
                {lookupResult.verdict}
              </span>
            </div>
            <p className="text-slate-600 dark:text-slate-400">
              Category: <strong className="text-slate-800 dark:text-slate-200">{lookupResult.threat_category}</strong> · Source:{' '}
              {lookupResult.source} · Confidence: {lookupResult.confidence} · Checked:{' '}
              <span className="font-mono tabular-nums">{formatTimestamp(lookupResult.checked_at)}</span>
            </p>
            {lookupResult.note && <p className="text-slate-500 dark:text-slate-400">{lookupResult.note}</p>}
          </div>
        )}
      </section>

      {/* Threat Feed Status Grid */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Configured Threat-Intelligence Feeds
            </h2>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            Updated: {formatTimestamp(catalog?.last_updated)}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 font-semibold text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-5 py-3">Source Attribution</th>
                <th className="px-5 py-3">Threat Category</th>
                <th className="px-5 py-3">Privacy Mode</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Last Checked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {(catalog?.feeds || []).map((f) => (
                <tr key={f.id}>
                  <td className="px-5 py-3 font-semibold text-slate-900 dark:text-slate-100">{f.name}</td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-400">{f.category}</td>
                  <td className="px-5 py-3 text-slate-600 dark:text-slate-400">{f.privacy_mode}</td>
                  <td className="px-5 py-3 font-medium text-emerald-700 dark:text-emerald-400">{f.status}</td>
                  <td className="px-5 py-3 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {formatTimestamp(f.last_checked)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Session-Extracted Indicators (Strictly from Current User Session) */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Suspicious Indicators Observed in This Session ({catalog?.session_indicators?.length ?? 0})
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Extracted strictly from emails scanned in your current RAM session. Cleared automatically when session ends.
          </p>
        </div>

        {(catalog?.session_indicators || []).length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No suspicious URLs, lookalike domains, or impersonation indicators have been extracted in this session yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 font-semibold text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3">Indicator (Defanged)</th>
                  <th className="px-5 py-3">Type</th>
                  <th className="px-5 py-3">Reputation Status</th>
                  <th className="px-5 py-3">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {(catalog?.session_indicators || []).map((ind, i) => (
                  <tr key={`${ind.report_id}-${i}`}>
                    <td className="px-5 py-3 font-mono text-slate-900 dark:text-slate-100 break-all">
                      {ind.defanged}
                    </td>
                    <td className="px-5 py-3 text-slate-600 dark:text-slate-400">{ind.type}</td>
                    <td className="px-5 py-3 font-medium text-red-700 dark:text-red-400">{ind.status}</td>
                    <td className="px-5 py-3 text-slate-500 dark:text-slate-400">{ind.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
