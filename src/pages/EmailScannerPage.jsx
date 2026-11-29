import React, { useMemo, useState } from 'react';
import {
  FileText,
  Mail,
  MailPlus,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { filterReports, formatTimestamp, getRiskMeta } from '../utils/securityHelpers.js';

export function EmailScannerPage({
  gmailConnected,
  reports,
  gmailEmails,
  gmailNextPageToken,
  isLoadingGmail,
  scanningMessageId,
  batchProgress,
  fullScanProgress,
  folders,
  onLoadGmailEmails,
  onScanGmailEmail,
  onScanBatch,
  onScanAllEmails,
  onStopFullScan,
  onScanRawEmail,
  onSelectReport,
  onRequestClearSession,
  onNavigate,
}) {
  const [activeTab, setActiveTab] = useState(gmailConnected ? 'gmail' : 'session');
  const [gmailQuery, setGmailQuery] = useState('');
  const [gmailFolder, setGmailFolder] = useState(folders);
  const [selectedIds, setSelectedIds] = useState([]);

  // Session result filters
  const [searchQuery, setSearchQuery] = useState('');
  const [senderFilter, setSenderFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [dateFrom, setDateFrom] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 10;

  // Raw EML scanner state
  const [rawEml, setRawEml] = useState('');
  const [rawError, setRawError] = useState(null);
  const [isScanningRaw, setIsScanningRaw] = useState(false);

  const filteredReports = useMemo(
    () =>
      filterReports(reports, {
        query: searchQuery,
        sender: senderFilter,
        risk: riskFilter,
        category: categoryFilter,
        dateFrom,
      }),
    [reports, searchQuery, senderFilter, riskFilter, categoryFilter, dateFrom]
  );

  const totalPages = Math.max(1, Math.ceil(filteredReports.length / pageSize));
  const pagedReports = filteredReports.slice((page - 1) * pageSize, page * pageSize);

  const handleToggleSelect = (mid) => {
    setSelectedIds((prev) => (prev.includes(mid) ? prev.filter((id) => id !== mid) : [...prev, mid]));
  };

  const handleRawSubmit = async (e) => {
    e.preventDefault();
    setRawError(null);
    if (rawEml.trim().length < 10) {
      setRawError('Paste a raw email message including headers or body text (minimum 10 characters).');
      return;
    }
    setIsScanningRaw(true);
    try {
      await onScanRawEmail(rawEml);
      setRawEml('');
    } catch (err) {
      setRawError(err instanceof Error ? err.message : 'Raw email scan failed.');
    } finally {
      setIsScanningRaw(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Email Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Scan messages from your connected Gmail mailbox or inspect raw RFC-2822 EML headers and content in RAM.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-[#111827] border border-slate-200 dark:border-slate-800 p-1">
            <button
              type="button"
              onClick={() => setActiveTab('session')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'session'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Session Results ({reports.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('gmail')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'gmail'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Gmail Mailbox
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('raw')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'raw'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Raw Email / EML
            </button>
          </div>

          {reports.length > 0 && (
            <button
              type="button"
              onClick={onRequestClearSession}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Clear Session
            </button>
          )}
        </div>
      </div>

      {/* TAB 1: GMAIL MAILBOX BROWSER */}
      {activeTab === 'gmail' && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
          {!gmailConnected ? (
            <div className="p-10 text-center">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                <Mail className="h-5 w-5" aria-hidden="true" />
              </div>
              <h2 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
                Connect Your Gmail ID to Browse &amp; Scan Mail
              </h2>
              <p className="mt-1.5 max-w-md mx-auto text-xs text-slate-500 dark:text-slate-400">
                Once connected with read-only permissions, you can search your Inbox or Spam folder and scan selected emails on demand.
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
                  onClick={() => setActiveTab('raw')}
                  className="rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                >
                  Paste Raw Email Instead
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-3 p-4 border-b border-slate-200 dark:border-slate-800">
                <div className="relative flex-1 min-w-[220px]">
                  <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" aria-hidden="true" />
                  <input
                    type="text"
                    value={gmailQuery}
                    onChange={(e) => setGmailQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onLoadGmailEmails({ q: gmailQuery, folder: gmailFolder, pageToken: null });
                    }}
                    placeholder="Search Gmail (e.g. from:paypal, has:attachment, invoice)..."
                    aria-label="Search connected Gmail mailbox"
                    className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] pl-9 pr-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>

                <select
                  aria-label="Select Gmail folder"
                  value={gmailFolder}
                  onChange={(e) => {
                    const nextFolder = e.target.value;
                    setGmailFolder(nextFolder);
                    onLoadGmailEmails({ q: gmailQuery, folder: nextFolder, pageToken: null });
                  }}
                  className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                >
                  <option value="inbox">Inbox</option>
                  <option value="spam">Spam</option>
                  <option value="all">All Accessible Mail</option>
                </select>

                <button
                  type="button"
                  onClick={() => onLoadGmailEmails({ q: gmailQuery, folder: gmailFolder, pageToken: null })}
                  disabled={isLoadingGmail}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  <RefreshCw className={`h-4 w-4 ${isLoadingGmail ? 'animate-spin' : ''}`} aria-hidden="true" />
                  Fetch Emails
                </button>

                {fullScanProgress ? (
                  <button
                    type="button"
                    onClick={onStopFullScan}
                    className="inline-flex items-center gap-2 rounded-lg bg-amber-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-amber-700 transition-colors whitespace-nowrap"
                  >
                    Stop Full Scan
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => onScanAllEmails({ folder: gmailFolder, q: gmailQuery })}
                    disabled={Boolean(batchProgress)}
                    className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-blue-700 transition-colors disabled:opacity-50 whitespace-nowrap"
                  >
                    <Play className="h-4 w-4" aria-hidden="true" />
                    Scan All Mail
                  </button>
                )}

                {selectedIds.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      onScanBatch(selectedIds);
                      setSelectedIds([]);
                    }}
                    disabled={Boolean(batchProgress) || Boolean(fullScanProgress)}
                    className="inline-flex items-center gap-2 rounded-lg border border-blue-600 px-3.5 py-2 text-sm font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 transition-colors whitespace-nowrap"
                  >
                    <Play className="h-4 w-4" aria-hidden="true" />
                    Scan Selected ({selectedIds.length})
                  </button>
                )}
              </div>

              {batchProgress && (
                <div className="px-4 py-2.5 bg-blue-50 dark:bg-blue-950/30 border-b border-blue-200 dark:border-blue-900/50 text-xs text-blue-800 dark:text-blue-300 flex items-center justify-between">
                  <span>Analyzing batch with Python Security Agent in RAM...</span>
                  <span className="font-mono tabular-nums">
                    {batchProgress.current} / {batchProgress.total}
                  </span>
                </div>
              )}

              {gmailEmails.length === 0 ? (
                <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
                  {isLoadingGmail
                    ? 'Fetching email metadata from Gmail...'
                    : 'Click "Fetch Emails" to load recent messages from your connected Gmail mailbox.'}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="px-4 py-3 w-10">
                          <span className="sr-only">Select</span>
                        </th>
                        <th className="px-4 py-3">Sender</th>
                        <th className="px-4 py-3">Subject</th>
                        <th className="px-4 py-3">Received</th>
                        <th className="px-4 py-3 text-right">Status / Score</th>
                        <th className="px-4 py-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {gmailEmails.map((em) => {
                        const checked = selectedIds.includes(em.message_id);
                        const matchingReport = reports.find((r) => r.message_id === em.message_id);
                        const meta = matchingReport ? getRiskMeta(matchingReport.risk_score) : null;
                        return (
                          <tr key={em.message_id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                            <td className="px-4 py-3">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => handleToggleSelect(em.message_id)}
                                aria-label={`Select email ${em.subject}`}
                                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                              />
                            </td>
                            <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 max-w-[200px] truncate">
                              {em.sender}
                            </td>
                            <td className="px-4 py-3 text-slate-900 dark:text-slate-100 max-w-[300px] truncate">
                              {em.subject}
                            </td>
                            <td className="px-4 py-3 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                              {formatTimestamp(em.received_at)}
                            </td>
                            <td className="px-4 py-3 text-right whitespace-nowrap">
                              {matchingReport && meta ? (
                                <span className={`font-mono text-xs font-semibold tabular-nums ${meta.textClass}`}>
                                  {matchingReport.risk_score}/100 · {matchingReport.classification}
                                </span>
                              ) : (
                                <span className="text-xs text-slate-500 dark:text-slate-400">Not scanned</span>
                              )}
                            </td>
                            <td className="px-4 py-3 text-right whitespace-nowrap">
                              {matchingReport ? (
                                <button
                                  type="button"
                                  onClick={() => onSelectReport(matchingReport)}
                                  className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                                >
                                  Investigate
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => onScanGmailEmail(em.message_id)}
                                  disabled={scanningMessageId === em.message_id}
                                  className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50 transition-colors"
                                >
                                  {scanningMessageId === em.message_id ? 'Scanning...' : 'Scan Email'}
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {gmailNextPageToken && (
                <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex justify-end">
                  <button
                    type="button"
                    onClick={() => onLoadGmailEmails({ q: gmailQuery, folder: gmailFolder, pageToken: gmailNextPageToken })}
                    disabled={isLoadingGmail}
                    className="rounded-lg border border-slate-200 dark:border-slate-700 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Load Next Page
                  </button>
                </div>
              )}
            </>
          )}
        </section>
      )}

      {/* TAB 2: RAW EMAIL / EML INSPECTOR */}
      {activeTab === 'raw' && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
            <FileText className="h-5 w-5 text-blue-600 dark:text-blue-400 mt-0.5 shrink-0" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Analyze Raw Email / RFC-2822 EML
              </h2>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Paste raw headers and email content from Gmail (&ldquo;Show original&rdquo;) to run all 11 Python Security Agent modules strictly in RAM without connecting an account.
              </p>
            </div>
          </div>

          <form onSubmit={handleRawSubmit} className="mt-4 space-y-4">
            <div>
              <label htmlFor="raw-eml-input" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                Raw Email Source (Headers + Body)
              </label>
              <textarea
                id="raw-eml-input"
                rows={10}
                value={rawEml}
                onChange={(e) => setRawEml(e.target.value)}
                placeholder={'From: Security Team <alerts@example.org>\nReply-To: verify@other-domain.xyz\nSubject: Urgent Account Verification Required\nAuthentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\n\nPaste email body here...'}
                className="mt-1.5 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] p-3 font-mono text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            {rawError && (
              <p role="alert" className="text-xs font-medium text-red-600 dark:text-red-400">
                {rawError}
              </p>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Processed strictly in volatile memory. Links are never opened and attachments are never executed.
              </p>
              <button
                type="submit"
                disabled={isScanningRaw}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50 transition-colors whitespace-nowrap"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {isScanningRaw ? 'Running Python Security Agent...' : 'Run Forensic Scan'}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* TAB 3: SESSION SCAN RESULTS WITH FULL FILTERS */}
      {activeTab === 'session' && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
          <div className="grid grid-cols-1 gap-3 p-4 border-b border-slate-200 dark:border-slate-800 md:grid-cols-5">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search subject or reason..."
              aria-label="Search scanned emails"
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={senderFilter}
              onChange={(e) => {
                setSenderFilter(e.target.value);
                setPage(1);
              }}
              placeholder="Filter by sender..."
              aria-label="Filter by sender"
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
            <select
              aria-label="Filter by risk classification"
              value={riskFilter}
              onChange={(e) => {
                setRiskFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="all">All Risk Levels</option>
              <option value="High Risk">High Risk (70–100)</option>
              <option value="Suspicious">Suspicious (40–69)</option>
              <option value="Caution">Caution (20–39)</option>
              <option value="Low Risk">Low Risk (0–19)</option>
            </select>
            <select
              aria-label="Filter by detection category"
              value={categoryFilter}
              onChange={(e) => {
                setCategoryFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="all">All Detection Categories</option>
              <option value="sender_domain">Sender &amp; Domain</option>
              <option value="url_destination">URL &amp; Destination</option>
              <option value="auth_headers">Auth &amp; Headers</option>
              <option value="social_engineering">Social Engineering</option>
              <option value="brand_impersonation">Brand Impersonation</option>
              <option value="attachments_qr">Attachments &amp; QR</option>
            </select>
            <input
              type="date"
              aria-label="Filter from date"
              value={dateFrom}
              onChange={(e) => {
                setDateFrom(e.target.value);
                setPage(1);
              }}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
          </div>

          {pagedReports.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {reports.length === 0
                  ? 'No scanned emails in this session yet'
                  : 'No scanned emails match your active filters'}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {reports.length === 0
                  ? 'Connect your Gmail mailbox or switch to Raw Email / EML to run a forensic scan.'
                  : 'Try clearing one or more filter controls above.'}
              </p>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-500 dark:text-slate-400">
                    <tr>
                      <th className="px-5 py-3">Sender</th>
                      <th className="px-5 py-3">Subject</th>
                      <th className="px-5 py-3">Received</th>
                      <th className="px-5 py-3 text-right">Risk Score</th>
                      <th className="px-5 py-3">Classification</th>
                      <th className="px-5 py-3">Main Detection Reason</th>
                      <th className="px-5 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {pagedReports.map((r) => {
                      const meta = getRiskMeta(r.risk_score);
                      return (
                        <tr key={r.report_id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors">
                          <td className="px-5 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 max-w-[190px] truncate">
                            {r.email_overview.sender}
                          </td>
                          <td className="px-5 py-3 text-slate-900 dark:text-slate-100 max-w-[240px] truncate">
                            {r.email_overview.subject}
                          </td>
                          <td className="px-5 py-3 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {formatTimestamp(r.email_overview.received_at)}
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
                          <td className="px-5 py-3 text-xs text-slate-600 dark:text-slate-400 max-w-[240px] truncate">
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

              <div className="flex items-center justify-between px-5 py-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <span className="tabular-nums">
                  Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, filteredReports.length)} of {filteredReports.length}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <span className="font-mono tabular-nums">
                    {page} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}
