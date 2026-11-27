import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  FileSearch,
  Globe,
  Layers,
  LayoutDashboard,
  Lock,
  MailPlus,
  Menu,
  Moon,
  Search,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { ConfirmDialog } from './components/ConfirmDialog';
import { CampaignAnalysisPage } from './pages/CampaignAnalysisPage';
import { ConnectMailboxPage } from './pages/ConnectMailboxPage';
import { EmailInvestigationPage } from './pages/EmailInvestigationPage';
import { EmailScannerPage } from './pages/EmailScannerPage';
import { LiveMonitoringPage } from './pages/LiveMonitoringPage';
import { OverviewPage } from './pages/OverviewPage';
import { PrivacyCentrePage } from './pages/PrivacyCentrePage';
import { SecurityAnalyticsPage } from './pages/SecurityAnalyticsPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import * as api from './services/api';
import {
  connectGmailWithGoogle,
  disconnectGmailAuth,
  initGmailAuth,
} from './services/gmailAuth';
import type {
  GmailEmailSummary,
  GmailProfileInfo,
  InterfaceMode,
  MonitorFolderScope,
  MonitorStatusInfo,
  PageId,
  SecurityReport,
  SensitivityLevel,
  SessionAnalytics,
  ThemeMode,
  ThreatIntelCatalog,
} from './types/security';

interface NavItem {
  id: PageId;
  label: string;
  icon: React.FC<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'connect-mailbox', label: 'Connect Mailbox', icon: MailPlus },
  { id: 'live-monitoring', label: 'Live Monitoring', icon: Activity },
  { id: 'email-scanner', label: 'Email Scanner', icon: Search },
  { id: 'email-investigation', label: 'Email Investigation', icon: FileSearch },
  { id: 'threat-intelligence', label: 'Threat Intelligence', icon: Globe },
  { id: 'campaign-analysis', label: 'Campaign Analysis', icon: Layers },
  { id: 'security-analytics', label: 'Security Analytics', icon: BarChart3 },
  { id: 'privacy-centre', label: 'Privacy Centre', icon: Lock },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const PAGE_TITLES: Record<PageId, string> = {
  overview: 'Overview',
  'connect-mailbox': 'Connect Mailbox',
  'live-monitoring': 'Live Monitoring',
  'email-scanner': 'Email Scanner',
  'email-investigation': 'Email Investigation',
  'threat-intelligence': 'Threat Intelligence',
  'campaign-analysis': 'Campaign Analysis',
  'security-analytics': 'Security Analytics',
  'privacy-centre': 'Privacy Centre',
  settings: 'Settings',
};

export default function App() {
  // Strictly React RAM state — ZERO localStorage / sessionStorage / IndexedDB usage.
  const [activePage, setActivePage] = useState<PageId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>('dark');
  const [interfaceMode, setInterfaceMode] = useState<InterfaceMode>('beginner');

  // Gmail & Monitoring state (starts cleanly disconnected with 0 user data)
  const [gmailConnected, setGmailConnected] = useState(false);
  const [gmailProfile, setGmailProfile] = useState<GmailProfileInfo | null>(null);
  const [monitorStatus, setMonitorStatus] = useState<MonitorStatusInfo | null>(null);
  const [isConnecting, setIsConnecting] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  // Preferences (in RAM)
  const [folders, setFolders] = useState<MonitorFolderScope>('inbox');
  const [sensitivity, setSensitivity] = useState<SensitivityLevel>('balanced');
  const [autoScan, setAutoScan] = useState(true);
  const [ttlMinutes, setTtlMinutes] = useState(30);
  const [notificationsEnabled, setNotificationsEnabled] = useState(true);
  const [threatIntelIndicatorLookup, setThreatIntelIndicatorLookup] = useState(true);

  // Session-only scan results & analytics
  const [analytics, setAnalytics] = useState<SessionAnalytics | null>(null);
  const [selectedReport, setSelectedReport] = useState<SecurityReport | null>(null);
  const [threatCatalog, setThreatCatalog] = useState<ThreatIntelCatalog | null>(null);

  // Gmail Scanner state
  const [gmailEmails, setGmailEmails] = useState<GmailEmailSummary[]>([]);
  const [gmailNextPageToken, setGmailNextPageToken] = useState<string | null>(null);
  const [isLoadingGmail, setIsLoadingGmail] = useState(false);
  const [scanningMessageId, setScanningMessageId] = useState<string | null>(null);
  const [batchProgress, setBatchProgress] = useState<{ current: number; total: number } | null>(null);

  // Dialogs & Toast notifications
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [confirmDisconnectOpen, setConfirmDisconnectOpen] = useState(false);
  const [toast, setToast] = useState<{ type: 'info' | 'success' | 'error'; message: string } | null>(null);

  const showToast = useCallback((message: string, type: 'info' | 'success' | 'error' = 'info') => {
    setToast({ message, type });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4500);
    return () => clearTimeout(t);
  }, [toast]);

  // Sync Tailwind v4 `.dark` class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  const refreshSessionData = useCallback(async () => {
    try {
      const [an, mon, ti] = await Promise.all([
        api.fetchSessionAnalytics(),
        api.fetchMonitorStatus(),
        api.fetchThreatIntelCatalog(),
      ]);
      setAnalytics(an);
      setMonitorStatus(mon);
      setThreatCatalog(ti);
    } catch {
      // Non-fatal background refresh failure
    }
  }, []);

  // Initial load: fetch clean empty RAM session & threat catalog (zero user data loaded)
  useEffect(() => {
    refreshSessionData();
    const unsub = initGmailAuth(
      undefined,
      () => {
        setGmailConnected(false);
        setGmailProfile(null);
      }
    );
    return () => unsub();
  }, [refreshSessionData]);

  // Periodic automatic monitoring sync when Gmail is connected and monitoring is active
  useEffect(() => {
    if (!gmailConnected || !monitorStatus?.monitoring_active || !autoScan) return;
    const interval = setInterval(async () => {
      try {
        const res = await api.syncMonitoring(false);
        if (res.new_reports.length > 0 && notificationsEnabled) {
          showToast(
            `${res.new_reports.length} new email(s) scanned in RAM (highest score: ${Math.max(
              ...res.new_reports.map((r) => r.risk_score)
            )}/100).`,
            'info'
          );
        }
        await refreshSessionData();
      } catch {
        // Silent recovery on transient network/quota errors
      }
    }, 30_000);
    return () => clearInterval(interval);
  }, [gmailConnected, monitorStatus?.monitoring_active, autoScan, notificationsEnabled, refreshSessionData, showToast]);

  const handleConnectGmail = async () => {
    setAuthError(null);
    setIsConnecting(true);
    try {
      const { accessToken } = await connectGmailWithGoogle();
      const profile = await api.fetchGmailProfile(accessToken);
      setGmailProfile(profile);
      setGmailConnected(true);
      if (autoScan) {
        await api.startMonitoring(folders, sensitivity, accessToken);
      }
      await refreshSessionData();
      showToast(`Connected Gmail (${profile.email_address}) with Read-Only access.`, 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Google OAuth sign-in failed or was canceled.';
      setAuthError(msg);
      showToast(msg, 'error');
    } finally {
      setIsConnecting(false);
    }
  };

  const handleStartMonitoring = async () => {
    try {
      await api.startMonitoring(folders, sensitivity);
      await refreshSessionData();
      showToast('Live email monitoring started.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not start monitoring.', 'error');
    }
  };

  const handleStopMonitoring = async () => {
    try {
      await api.stopMonitoring();
      await refreshSessionData();
      showToast('Live monitoring paused.', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not pause monitoring.', 'error');
    }
  };

  const handleSyncNow = async () => {
    setIsSyncing(true);
    try {
      const res = await api.syncMonitoring(true);
      await refreshSessionData();
      if (res.new_reports.length > 0) {
        showToast(`Scanned ${res.new_reports.length} email(s) from your mailbox.`, 'success');
      } else {
        showToast('Mailbox synchronized — no new unscanned emails detected.', 'info');
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Mailbox sync failed.', 'error');
    } finally {
      setIsSyncing(false);
    }
  };

  const handleLoadGmailEmails = async (opts?: { q?: string; folder?: MonitorFolderScope; pageToken?: string | null }) => {
    setIsLoadingGmail(true);
    try {
      const res = await api.fetchGmailEmails({
        q: opts?.q,
        folder: opts?.folder || folders,
        pageToken: opts?.pageToken,
        maxResults: 15,
      });
      setGmailEmails(opts?.pageToken ? [...gmailEmails, ...res.emails] : res.emails);
      setGmailNextPageToken(res.next_page_token);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to load Gmail emails.', 'error');
    } finally {
      setIsLoadingGmail(false);
    }
  };

  const handleScanGmailEmail = async (messageId: string) => {
    setScanningMessageId(messageId);
    try {
      const res = await api.scanGmailEmail(messageId, sensitivity);
      await refreshSessionData();
      setSelectedReport(res.report);
      showToast(`Email scanned: ${res.report.risk_score}/100 (${res.report.classification}).`, 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Email scan failed.', 'error');
    } finally {
      setScanningMessageId(null);
    }
  };

  const handleScanBatch = async (messageIds: string[]) => {
    setBatchProgress({ current: 0, total: messageIds.length });
    try {
      const res = await api.scanBatchEmails(messageIds, sensitivity);
      setBatchProgress({ current: res.reports.length, total: messageIds.length });
      await refreshSessionData();
      showToast(`Batch scan completed: ${res.reports.length} email(s) analyzed in RAM.`, 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Batch scan failed.', 'error');
    } finally {
      setBatchProgress(null);
    }
  };

  const handleScanRawEmail = async (rawEml: string) => {
    const res = await api.scanRawEmail(rawEml, sensitivity);
    await refreshSessionData();
    setSelectedReport(res.report);
    setActivePage('email-investigation');
    showToast(`Raw email analyzed: ${res.report.risk_score}/100 (${res.report.classification}).`, 'success');
  };

  const handleSelectReport = (report: SecurityReport) => {
    setSelectedReport(report);
    setActivePage('email-investigation');
  };

  const handleConfirmClearSession = async () => {
    setConfirmClearOpen(false);
    try {
      await api.clearSessionData();
      setSelectedReport(null);
      await refreshSessionData();
      showToast('All temporary scan results, statistics, and campaigns cleared from RAM.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to clear session data.', 'error');
    }
  };

  const handleConfirmDisconnect = async () => {
    setConfirmDisconnectOpen(false);
    try {
      await api.disconnectAccount();
      await disconnectGmailAuth();
      setGmailConnected(false);
      setGmailProfile(null);
      setGmailEmails([]);
      setGmailNextPageToken(null);
      setSelectedReport(null);
      await refreshSessionData();
      showToast('Gmail disconnected and volatile session memory purged.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Error disconnecting Gmail.', 'error');
    }
  };

  const handleSettingsUpdate = async (patch: {
    sensitivity?: SensitivityLevel;
    folders?: MonitorFolderScope;
    auto_scan?: boolean;
    ttl_minutes?: number;
  }) => {
    if (patch.sensitivity) setSensitivity(patch.sensitivity);
    if (patch.folders) setFolders(patch.folders);
    if (typeof patch.auto_scan === 'boolean') setAutoScan(patch.auto_scan);
    if (typeof patch.ttl_minutes === 'number') setTtlMinutes(patch.ttl_minutes);
    try {
      await api.updateSessionSettings(patch);
      await refreshSessionData();
    } catch {
      // Non-fatal
    }
  };

  const navigateTo = (page: PageId) => {
    setActivePage(page);
    setMobileNavOpen(false);
  };

  const reports = analytics?.reports || [];
  const campaigns = analytics?.campaigns || [];

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900 dark:bg-[#0B0F17] dark:text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-950/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar Navigation (260px) */}
      <aside
        aria-label="Primary navigation"
        className={`fixed inset-y-0 left-0 z-50 w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col transition-transform duration-150 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between px-5 border-b border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => navigateTo('overview')}
            className="flex items-center gap-2.5 text-left focus-visible:outline-2 focus-visible:outline-blue-600 rounded"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600 text-white">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <span className="block font-display text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100 leading-none">
                Scam Detector
              </span>
              <span className="mt-0.5 block font-mono text-[11px] text-slate-500 dark:text-slate-400 leading-none">
                V3.0
              </span>
            </div>
          </button>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation menu"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center justify-between gap-2.5 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                  active
                    ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/50 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'campaign-analysis' && campaigns.length > 0 && (
                  <span className="font-mono text-xs tabular-nums text-red-600 dark:text-red-400">
                    {campaigns.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 space-y-1">
          <p className="font-medium text-slate-700 dark:text-slate-300">Intelligent Email Security.</p>
          <p>Complete Privacy · RAM-Only</p>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Navigation Header */}
        <header className="sticky top-0 z-30 h-16 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#111827]/95 backdrop-blur-xs px-4 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline text-slate-400 dark:text-slate-500 whitespace-nowrap">
                Scam Detector V3.0
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {PAGE_TITLES[activePage]}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Connection & Monitoring Status Text (Zero Static Pills) */}
            <div className="hidden xl:flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              <span
                className={
                  gmailConnected
                    ? 'font-medium text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }
              >
                {gmailConnected ? `Gmail: ${gmailProfile?.email_address}` : 'Gmail: Disconnected'}
              </span>
              <span aria-hidden="true">·</span>
              <span
                className={
                  monitorStatus?.monitoring_active
                    ? 'font-medium text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }
              >
                Monitoring: {monitorStatus?.monitoring_active ? 'Active' : 'Idle'}
              </span>
            </div>

            {/* Beginner / Technical Mode Segmented Toggle */}
            <div
              role="group"
              aria-label="Interface detail mode"
              className="hidden md:inline-flex items-center rounded-lg bg-slate-100 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 p-0.5"
            >
              <button
                type="button"
                onClick={() => setInterfaceMode('beginner')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  interfaceMode === 'beginner'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Beginner
              </button>
              <button
                type="button"
                onClick={() => setInterfaceMode('technical')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  interfaceMode === 'technical'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Technical
              </button>
            </div>

            {/* Theme Switcher */}
            <button
              type="button"
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="rounded-lg border border-slate-200 dark:border-slate-700 p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {/* Primary Connect / Account Button */}
            <button
              type="button"
              onClick={() => navigateTo('connect-mailbox')}
              className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                gmailConnected
                  ? 'border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                  : 'bg-blue-600 text-white hover:bg-blue-700'
              }`}
            >
              {gmailConnected ? 'Mailbox Connected' : 'Connect Gmail'}
            </button>
          </div>
        </header>

        {/* Unobtrusive Notification Toast */}
        {toast && (
          <div
            role="status"
            aria-live="polite"
            className={`mx-4 mt-4 lg:mx-8 rounded-lg border px-4 py-3 text-xs font-medium flex items-center justify-between gap-3 ${
              toast.type === 'error'
                ? 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300'
                : toast.type === 'success'
                ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
                : 'border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300'
            }`}
          >
            <span>{toast.message}</span>
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss notification"
              className="p-0.5 opacity-70 hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Main Viewport */}
        <main className="flex-1 p-4 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activePage === 'overview' && (
            <OverviewPage
              analytics={analytics}
              monitorStatus={monitorStatus}
              theme={theme}
              onNavigate={navigateTo}
              onSelectReport={handleSelectReport}
            />
          )}

          {activePage === 'connect-mailbox' && (
            <ConnectMailboxPage
              gmailConnected={gmailConnected}
              gmailProfile={gmailProfile}
              monitorStatus={monitorStatus}
              isConnecting={isConnecting}
              isSyncing={isSyncing}
              folders={folders}
              sensitivity={sensitivity}
              autoScan={autoScan}
              ttlMinutes={ttlMinutes}
              authError={authError}
              onConnectGmail={handleConnectGmail}
              onStartMonitoring={handleStartMonitoring}
              onStopMonitoring={handleStopMonitoring}
              onSyncNow={handleSyncNow}
              onDisconnect={() => setConfirmDisconnectOpen(true)}
              onChangeFolders={(f) => handleSettingsUpdate({ folders: f })}
              onChangeSensitivity={(s) => handleSettingsUpdate({ sensitivity: s })}
              onChangeAutoScan={(enabled) => handleSettingsUpdate({ auto_scan: enabled })}
              onChangeTtl={(m) => handleSettingsUpdate({ ttl_minutes: m })}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'live-monitoring' && (
            <LiveMonitoringPage
              monitorStatus={monitorStatus}
              reports={reports}
              isSyncing={isSyncing}
              onStartMonitoring={handleStartMonitoring}
              onStopMonitoring={handleStopMonitoring}
              onSyncNow={handleSyncNow}
              onSelectReport={handleSelectReport}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'email-scanner' && (
            <EmailScannerPage
              gmailConnected={gmailConnected}
              reports={reports}
              gmailEmails={gmailEmails}
              gmailNextPageToken={gmailNextPageToken}
              isLoadingGmail={isLoadingGmail}
              scanningMessageId={scanningMessageId}
              batchProgress={batchProgress}
              sensitivity={sensitivity}
              folders={folders}
              onLoadGmailEmails={handleLoadGmailEmails}
              onScanGmailEmail={handleScanGmailEmail}
              onScanBatch={handleScanBatch}
              onScanRawEmail={handleScanRawEmail}
              onSelectReport={handleSelectReport}
              onRequestClearSession={() => setConfirmClearOpen(true)}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'email-investigation' && (
            <EmailInvestigationPage
              report={selectedReport}
              allReports={reports}
              interfaceMode={interfaceMode}
              onSelectReport={setSelectedReport}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'threat-intelligence' && (
            <ThreatIntelligencePage
              catalog={threatCatalog}
              onLookupIndicator={api.lookupThreatIndicator}
            />
          )}

          {activePage === 'campaign-analysis' && (
            <CampaignAnalysisPage
              campaigns={campaigns}
              reports={reports}
              onSelectReport={handleSelectReport}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'security-analytics' && (
            <SecurityAnalyticsPage
              analytics={analytics}
              theme={theme}
              onNavigate={navigateTo}
            />
          )}

          {activePage === 'privacy-centre' && (
            <PrivacyCentrePage
              analytics={analytics}
              gmailConnected={gmailConnected}
              onRequestClearSession={() => setConfirmClearOpen(true)}
            />
          )}

          {activePage === 'settings' && (
            <SettingsPage
              gmailConnected={gmailConnected}
              gmailEmail={gmailProfile?.email_address || monitorStatus?.gmail_email || null}
              theme={theme}
              interfaceMode={interfaceMode}
              folders={folders}
              autoScan={autoScan}
              notificationsEnabled={notificationsEnabled}
              sensitivity={sensitivity}
              ttlMinutes={ttlMinutes}
              threatIntelIndicatorLookup={threatIntelIndicatorLookup}
              onChangeTheme={setTheme}
              onChangeInterfaceMode={setInterfaceMode}
              onChangeFolders={(f) => handleSettingsUpdate({ folders: f })}
              onChangeAutoScan={(enabled) => handleSettingsUpdate({ auto_scan: enabled })}
              onChangeNotifications={setNotificationsEnabled}
              onChangeSensitivity={(s) => handleSettingsUpdate({ sensitivity: s })}
              onChangeTtl={(m) => handleSettingsUpdate({ ttl_minutes: m })}
              onChangeThreatIntelLookup={setThreatIntelIndicatorLookup}
              onRequestDisconnect={() => setConfirmDisconnectOpen(true)}
              onRequestClearSession={() => setConfirmClearOpen(true)}
              onNavigate={navigateTo}
            />
          )}
        </main>
      </div>

      {/* Confirmation Dialogs */}
      <ConfirmDialog
        open={confirmClearOpen}
        title="Clear Temporary Session Data?"
        description="This removes all scanned email reports, session statistics, and RAM campaign clusters from your current session. Your Gmail messages will NOT be modified or deleted."
        confirmLabel="Clear Session Data"
        danger
        onConfirm={handleConfirmClearSession}
        onCancel={() => setConfirmClearOpen(false)}
      />

      <ConfirmDialog
        open={confirmDisconnectOpen}
        title="Disconnect Gmail Account?"
        description="This stops live email monitoring, revokes this session's in-memory access token, and clears all temporary scan results from RAM."
        confirmLabel="Disconnect & Purge RAM"
        danger
        onConfirm={handleConfirmDisconnect}
        onCancel={() => setConfirmDisconnectOpen(false)}
      />
    </div>
  );
}
