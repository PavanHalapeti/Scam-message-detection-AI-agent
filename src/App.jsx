import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { ConfirmDialog } from './components/ConfirmDialog.jsx';
import { CampaignAnalysisPage } from './pages/CampaignAnalysisPage.jsx';
import { ConnectMailboxPage } from './pages/ConnectMailboxPage.jsx';
import { EmailInvestigationPage } from './pages/EmailInvestigationPage.jsx';
import { EmailScannerPage } from './pages/EmailScannerPage.jsx';
import { LiveMonitoringPage } from './pages/LiveMonitoringPage.jsx';
import { OverviewPage } from './pages/OverviewPage.jsx';
import { PrivacyCentrePage } from './pages/PrivacyCentrePage.jsx';
import { SecurityAnalyticsPage } from './pages/SecurityAnalyticsPage.jsx';
import { SettingsPage } from './pages/SettingsPage.jsx';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage.jsx';
import * as api from './services/api.js';
import {
  clearExpiredGmailToken,
  connectGmailWithGoogle,
  disconnectGmailAuth,
  initGmailAuth,
  updateStoredMonitoringState,
} from './services/gmailAuth.js';
import {
  computeSessionAnalytics,
  extractSessionIndicators,
  mergeSessionReports,
} from './utils/sessionAnalytics.js';
import {
  chunkArray,
  computeScanPercent,
  dedupeUnscannedIds,
} from './utils/batchScanHelpers.js';

const NAV_ITEMS = [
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

const PAGE_TITLES = {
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
  const [activePage, setActivePage] = useState('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [theme, setTheme] = useState('dark');
  const [interfaceMode, setInterfaceMode] = useState('beginner');

  // Gmail & Monitoring state (starts cleanly disconnected with 0 user data)
  const [gmailConnected, setGmailConnected] = useState(false);
  const [gmailProfile, setGmailProfile] = useState(null);
  const [monitorStatus, setMonitorStatus] = useState(null);
  const [isConnecting, setIsConnecting] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [authError, setAuthError] = useState(null);

  // Preferences (in RAM)
  const [folders, setFolders] = useState('inbox');
  const [sensitivity, setSensitivity] = useState('balanced');
  const [autoScan, setAutoScan] = useState(true);
  const [ttlMinutes, setTtlMinutes] = useState(30);
  const [notificationsEnabled, setNotificationsEnabled] = useState(true);
  const [threatIntelIndicatorLookup, setThreatIntelIndicatorLookup] = useState(true);

  // Session-only scan results & analytics (strictly volatile React RAM)
  const [serverAnalyticsMeta, setServerAnalyticsMeta] = useState(null);
  const [sessionReports, setSessionReports] = useState([]);
  const [sessionCampaigns, setSessionCampaigns] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);
  const [threatCatalog, setThreatCatalog] = useState(null);
  const [gmailHistoryId, setGmailHistoryId] = useState(null);
  const sessionReportsRef = useRef([]);
  sessionReportsRef.current = sessionReports;
  const restoredTokenRef = useRef(null);

  // Gmail Scanner state
  const [gmailEmails, setGmailEmails] = useState([]);
  const [gmailNextPageToken, setGmailNextPageToken] = useState(null);
  const [isLoadingGmail, setIsLoadingGmail] = useState(false);
  const [scanningMessageId, setScanningMessageId] = useState(null);
  const [batchProgress, setBatchProgress] = useState(null);
  const [fullScanProgress, setFullScanProgress] = useState(null);
  const fullScanCancelRef = useRef(false);

  // Dialogs & Toast notifications
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [confirmDisconnectOpen, setConfirmDisconnectOpen] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = useCallback((message, type = 'info') => {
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
      setServerAnalyticsMeta(an);
      if (Array.isArray(an?.reports) && an.reports.length > 0) {
        setSessionReports((prev) => mergeSessionReports(prev, an.reports));
      }
      if (Array.isArray(an?.campaigns) && an.campaigns.length > 0) {
        setSessionCampaigns(an.campaigns);
      }
      setMonitorStatus((prev) => ({
        ...mon,
        gmail_connected: Boolean(mon?.gmail_connected || prev?.gmail_connected),
        gmail_email: mon?.gmail_email || prev?.gmail_email || null,
        monitoring_active: Boolean(mon?.monitoring_active || prev?.monitoring_active),
        last_sync_at: mon?.last_sync_at || prev?.last_sync_at || null,
        total_processed: Math.max(Number(mon?.total_processed || 0), sessionReportsRef.current.length),
      }));
      setThreatCatalog(ti);
    } catch {
      // Non-fatal background refresh failure
    }
  }, []);

  // Initial load: fetch clean RAM session & restore active Gmail tab session if refreshed
  useEffect(() => {
    refreshSessionData();
    let cancelled = false;

    const unsub = initGmailAuth(
      async (_user, accessToken, storedSession) => {
        if (!accessToken || restoredTokenRef.current === accessToken) return;
        restoredTokenRef.current = accessToken;
        try {
          const profile = await api.fetchGmailProfile(accessToken);
          if (cancelled) return;
          setGmailProfile(profile);
          setGmailConnected(true);
          if (profile.history_id) setGmailHistoryId(profile.history_id);

          if (storedSession?.monitoringActive) {
            try {
              const started = await api.startMonitoring('inbox', 'balanced', accessToken);
              if (!cancelled) {
                if (started.history_id) setGmailHistoryId(started.history_id);
                setMonitorStatus((prev) => ({
                  ...(prev || {}),
                  gmail_connected: true,
                  gmail_email: profile.email_address,
                  monitoring_active: true,
                  last_sync_at: started.last_sync_at || new Date().toISOString(),
                  health: 'Active (RAM Sync)',
                }));
              }
            } catch {
              // Keep Gmail connected even if monitoring restart fails
            }
          }
          await refreshSessionData();
        } catch {
          if (cancelled) return;
          restoredTokenRef.current = null;
          clearExpiredGmailToken();
          setGmailConnected(false);
          setGmailProfile(null);
        }
      },
      () => {
        restoredTokenRef.current = null;
        setGmailConnected(false);
        setGmailProfile(null);
      }
    );

    return () => {
      cancelled = true;
      unsub();
    };
  }, [refreshSessionData]);

  // Periodic automatic monitoring sync when Gmail is connected and monitoring is active
  useEffect(() => {
    if (!gmailConnected || !monitorStatus?.monitoring_active || !autoScan) return;
    const interval = setInterval(async () => {
      try {
        const processedIds = sessionReportsRef.current
          .map((r) => r.message_id)
          .filter(Boolean);
        const res = await api.syncMonitoring(false, undefined, {
          historyId: gmailHistoryId,
          processedMessageIds: processedIds,
          folders,
          sensitivity,
        });
        if (res.history_id) setGmailHistoryId(res.history_id);
        if (Array.isArray(res.new_reports) && res.new_reports.length > 0) {
          setSessionReports((prev) => mergeSessionReports(prev, res.new_reports));
          if (Array.isArray(res.campaigns)) setSessionCampaigns(res.campaigns);
          if (notificationsEnabled) {
            showToast(
              `${res.new_reports.length} new email(s) scanned in RAM (highest score: ${Math.max(
                ...res.new_reports.map((r) => r.risk_score)
              )}/100).`,
              'info'
            );
          }
        }
        if (res.last_sync_at) {
          setMonitorStatus((prev) => (prev ? { ...prev, last_sync_at: res.last_sync_at } : prev));
        }
        await refreshSessionData();
      } catch {
        // Silent recovery on transient network/quota errors
      }
    }, 30_000);
    return () => clearInterval(interval);
  }, [
    gmailConnected,
    monitorStatus?.monitoring_active,
    autoScan,
    notificationsEnabled,
    gmailHistoryId,
    folders,
    sensitivity,
    refreshSessionData,
    showToast,
  ]);

  const handleConnectGmail = async () => {
    setAuthError(null);
    setIsConnecting(true);
    try {
      const { accessToken } = await connectGmailWithGoogle();
      restoredTokenRef.current = accessToken;
      const profile = await api.fetchGmailProfile(accessToken);
      setGmailProfile(profile);
      setGmailConnected(true);
      if (profile.history_id) setGmailHistoryId(profile.history_id);
      if (autoScan) {
        const started = await api.startMonitoring(folders, sensitivity, accessToken);
        if (started.history_id) setGmailHistoryId(started.history_id);
        updateStoredMonitoringState(true, profile.email_address);
        setMonitorStatus((prev) => ({
          ...(prev || {}),
          gmail_connected: true,
          gmail_email: profile.email_address,
          monitoring_active: true,
          folders,
          sensitivity,
          last_sync_at: started.last_sync_at || new Date().toISOString(),
          health: 'Active (RAM Sync)',
        }));
      } else {
        updateStoredMonitoringState(false, profile.email_address);
      }
      await refreshSessionData();
      showToast(`Connected Gmail (${profile.email_address}) with Read-Only access.`, 'success');
    } catch (err) {
      restoredTokenRef.current = null;
      const msg = err instanceof Error ? err.message : 'Google OAuth sign-in failed or was canceled.';
      setAuthError(msg);
      showToast(msg, 'error');
    } finally {
      setIsConnecting(false);
    }
  };

  const handleStartMonitoring = async () => {
    try {
      const started = await api.startMonitoring(folders, sensitivity);
      if (started.history_id) setGmailHistoryId(started.history_id);
      updateStoredMonitoringState(true, started.gmail_email || gmailProfile?.email_address || null);
      setMonitorStatus((prev) => ({
        ...(prev || {}),
        gmail_connected: true,
        gmail_email: started.gmail_email || gmailProfile?.email_address || prev?.gmail_email || null,
        monitoring_active: true,
        folders,
        sensitivity,
        last_sync_at: started.last_sync_at || new Date().toISOString(),
        health: 'Active (RAM Sync)',
      }));
      await refreshSessionData();
      showToast('Live email monitoring started.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not start monitoring.', 'error');
    }
  };

  const handleStopMonitoring = async () => {
    try {
      await api.stopMonitoring();
      updateStoredMonitoringState(false);
      setMonitorStatus((prev) =>
        prev ? { ...prev, monitoring_active: false, health: 'Idle' } : prev
      );
      await refreshSessionData();
      showToast('Live monitoring paused.', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not pause monitoring.', 'error');
    }
  };

  const handleSyncNow = async () => {
    setIsSyncing(true);
    try {
      const processedIds = sessionReportsRef.current
        .map((r) => r.message_id)
        .filter(Boolean);
      const res = await api.syncMonitoring(true, undefined, {
        historyId: gmailHistoryId,
        processedMessageIds: processedIds,
        folders,
        sensitivity,
      });
      if (res.history_id) setGmailHistoryId(res.history_id);
      if (Array.isArray(res.new_reports) && res.new_reports.length > 0) {
        setSessionReports((prev) => mergeSessionReports(prev, res.new_reports));
      }
      if (Array.isArray(res.campaigns) && res.campaigns.length > 0) {
        setSessionCampaigns(res.campaigns);
      }
      if (res.last_sync_at) {
        setMonitorStatus((prev) => (prev ? { ...prev, last_sync_at: res.last_sync_at } : prev));
      }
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

  const handleLoadGmailEmails = async (opts) => {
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

  const handleScanGmailEmail = async (messageId) => {
    setScanningMessageId(messageId);
    try {
      const res = await api.scanGmailEmail(messageId, sensitivity);
      if (res.report) {
        setSessionReports((prev) => mergeSessionReports(prev, [res.report]));
        setSelectedReport(res.report);
      }
      if (Array.isArray(res.campaigns)) setSessionCampaigns(res.campaigns);
      await refreshSessionData();
      showToast(`Email scanned: ${res.report.risk_score}/100 (${res.report.classification}).`, 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Email scan failed.', 'error');
    } finally {
      setScanningMessageId(null);
    }
  };

  const handleScanBatch = async (messageIds) => {
    const chunks = chunkArray(messageIds, 10);
    setBatchProgress({ current: 0, total: messageIds.length });
    let totalScanned = 0;
    try {
      for (const chunk of chunks) {
        const res = await api.scanBatchEmails(chunk, sensitivity);
        const batchReports = Array.isArray(res.reports) ? res.reports : [];
        totalScanned += batchReports.length;
        setBatchProgress({ current: totalScanned, total: messageIds.length });
        if (batchReports.length > 0) {
          setSessionReports((prev) => mergeSessionReports(prev, batchReports));
        }
        if (Array.isArray(res.campaigns)) setSessionCampaigns(res.campaigns);
      }
      await refreshSessionData();
      showToast(`Batch scan completed: ${totalScanned} email(s) analyzed in RAM.`, 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Batch scan failed.', 'error');
    } finally {
      setBatchProgress(null);
    }
  };

  const handleStopFullScan = () => {
    fullScanCancelRef.current = true;
  };

  const handleScanAllMailboxEmails = async (opts = {}) => {
    if (!gmailConnected) {
      showToast('Connect your Gmail account first to scan all emails.', 'error');
      return;
    }
    if (fullScanProgress) return;

    const targetFolder = opts.folder || 'all';
    const targetQuery = opts.q || '';
    fullScanCancelRef.current = false;

    setFullScanProgress({
      phase: 'listing',
      scanned: 0,
      total: 0,
      failed: 0,
      folder: targetFolder,
    });

    try {
      // Step 1: Collect every message ID in the mailbox via paginated lightweight ID listing
      const collectedIds = [];
      let pageToken = null;
      let pageCount = 0;
      const MAX_PAGES = 20; // Up to 10,000 message IDs

      do {
        if (fullScanCancelRef.current) break;
        const pageRes = await api.fetchGmailMessageIds({
          folder: targetFolder,
          q: targetQuery,
          pageToken,
          maxResults: 500,
        });
        if (Array.isArray(pageRes.message_ids)) {
          collectedIds.push(...pageRes.message_ids);
        }
        pageToken = pageRes.next_page_token || null;
        pageCount += 1;
        setFullScanProgress({
          phase: 'listing',
          scanned: 0,
          total: collectedIds.length,
          failed: 0,
          folder: targetFolder,
        });
      } while (pageToken && pageCount < MAX_PAGES);

      if (fullScanCancelRef.current) {
        showToast('Full mailbox scan stopped.', 'info');
        return;
      }

      const alreadyScannedIds = sessionReportsRef.current
        .map((r) => r.message_id)
        .filter(Boolean);
      const unscannedIds = dedupeUnscannedIds(collectedIds, alreadyScannedIds);

      if (unscannedIds.length === 0) {
        showToast(
          collectedIds.length > 0
            ? `All ${collectedIds.length.toLocaleString()} emails in this mailbox have already been scanned in this RAM session.`
            : 'No emails found in the selected Gmail folder.',
          'info'
        );
        return;
      }

      // Step 2: Scan unscanned IDs in fast serverless-safe chunks of 10
      const chunks = chunkArray(unscannedIds, 10);
      let scannedCount = 0;
      let failedCount = 0;

      setFullScanProgress({
        phase: 'scanning',
        scanned: 0,
        total: unscannedIds.length,
        failed: 0,
        folder: targetFolder,
      });

      for (const chunk of chunks) {
        if (fullScanCancelRef.current) break;
        let res = null;
        try {
          res = await api.scanBatchEmails(chunk, sensitivity);
        } catch (err) {
          const msg = err instanceof Error ? err.message : '';
          if (msg.includes('429') || msg.toLowerCase().includes('rate limit')) {
            await new Promise((resolve) => setTimeout(resolve, 1500));
            if (fullScanCancelRef.current) break;
            try {
              res = await api.scanBatchEmails(chunk, sensitivity);
            } catch {
              failedCount += chunk.length;
            }
          } else if (msg.includes('401') || msg.toLowerCase().includes('expired')) {
            throw err;
          } else {
            failedCount += chunk.length;
          }
        }

        if (res) {
          const batchReports = Array.isArray(res.reports) ? res.reports : [];
          const batchErrors = Array.isArray(res.errors) ? res.errors : [];
          scannedCount += batchReports.length;
          failedCount += batchErrors.length;
          if (batchReports.length > 0) {
            setSessionReports((prev) => mergeSessionReports(prev, batchReports));
          }
          if (Array.isArray(res.campaigns)) {
            setSessionCampaigns(res.campaigns);
          }
        }

        setFullScanProgress({
          phase: 'scanning',
          scanned: scannedCount,
          total: unscannedIds.length,
          failed: failedCount,
          folder: targetFolder,
        });
      }

      await refreshSessionData();
      if (fullScanCancelRef.current) {
        showToast(
          `Full scan paused after analyzing ${scannedCount.toLocaleString()} of ${unscannedIds.length.toLocaleString()} email(s) in RAM.`,
          'info'
        );
      } else {
        showToast(
          `Mailbox scan complete: ${scannedCount.toLocaleString()} email(s) analyzed in RAM${
            failedCount > 0 ? ` (${failedCount} skipped)` : ''
          }.`,
          'success'
        );
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Full mailbox scan failed.', 'error');
    } finally {
      fullScanCancelRef.current = false;
      setFullScanProgress(null);
    }
  };

  const handleScanRawEmail = async (rawEml) => {
    const res = await api.scanRawEmail(rawEml, sensitivity);
    if (res.report) {
      setSessionReports((prev) => mergeSessionReports(prev, [res.report]));
      setSelectedReport(res.report);
    }
    if (Array.isArray(res.campaigns)) setSessionCampaigns(res.campaigns);
    await refreshSessionData();
    setActivePage('email-investigation');
    showToast(`Raw email analyzed: ${res.report.risk_score}/100 (${res.report.classification}).`, 'success');
  };

  const handleSelectReport = (report) => {
    setSelectedReport(report);
    setActivePage('email-investigation');
  };

  const handleConfirmClearSession = async () => {
    setConfirmClearOpen(false);
    fullScanCancelRef.current = true;
    try {
      await api.clearSessionData();
      setSessionReports([]);
      setSessionCampaigns([]);
      setSelectedReport(null);
      setMonitorStatus((prev) => (prev ? { ...prev, total_processed: 0, new_emails_detected: 0 } : prev));
      await refreshSessionData();
      showToast('All temporary scan results, statistics, and campaigns cleared from RAM.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to clear session data.', 'error');
    }
  };

  const handleConfirmDisconnect = async () => {
    setConfirmDisconnectOpen(false);
    fullScanCancelRef.current = true;
    try {
      await api.disconnectAccount();
      await disconnectGmailAuth();
      restoredTokenRef.current = null;
      setGmailConnected(false);
      setGmailProfile(null);
      setGmailHistoryId(null);
      setGmailEmails([]);
      setGmailNextPageToken(null);
      setSessionReports([]);
      setSessionCampaigns([]);
      setSelectedReport(null);
      setMonitorStatus((prev) =>
        prev
          ? {
              ...prev,
              gmail_connected: false,
              gmail_email: null,
              monitoring_active: false,
              total_processed: 0,
              new_emails_detected: 0,
              health: 'Idle',
            }
          : prev
      );
      await refreshSessionData();
      showToast('Gmail disconnected and volatile session memory purged.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Error disconnecting Gmail.', 'error');
    }
  };

  const handleSettingsUpdate = async (patch) => {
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

  const navigateTo = (page) => {
    setActivePage(page);
    setMobileNavOpen(false);
  };

  const analytics = useMemo(
    () =>
      computeSessionAnalytics(sessionReports, {
        session_id: serverAnalyticsMeta?.session_id || null,
        expires_at: serverAnalyticsMeta?.expires_at || null,
        ttl_minutes: ttlMinutes,
        monitoring_active: Boolean(monitorStatus?.monitoring_active),
        gmail_connected: gmailConnected,
        gmail_email: gmailProfile?.email_address || monitorStatus?.gmail_email || null,
        last_sync_at: monitorStatus?.last_sync_at || serverAnalyticsMeta?.last_sync_at || null,
        campaigns: sessionCampaigns,
      }),
    [
      sessionReports,
      serverAnalyticsMeta,
      ttlMinutes,
      monitorStatus,
      gmailConnected,
      gmailProfile,
      sessionCampaigns,
    ]
  );

  const effectiveThreatCatalog = useMemo(() => {
    if (!threatCatalog) return null;
    const localIndicators = extractSessionIndicators(sessionReports);
    return {
      ...threatCatalog,
      session_indicators:
        localIndicators.length > 0 ? localIndicators : threatCatalog.session_indicators || [],
    };
  }, [threatCatalog, sessionReports]);

  const reports = analytics.reports;
  const campaigns = analytics.campaigns;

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

        {/* Global Full-Mailbox Scan Progress Banner */}
        {fullScanProgress && (
          <div
            role="status"
            aria-live="polite"
            className="mx-4 mt-4 lg:mx-8 rounded-xl border border-blue-200 dark:border-blue-900/60 bg-blue-50/90 dark:bg-blue-950/40 px-4 py-3 text-xs text-blue-900 dark:text-blue-200 space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="font-medium">
                {fullScanProgress.phase === 'listing'
                  ? `Indexing mailbox messages (${fullScanProgress.total.toLocaleString()} found so far)...`
                  : `Scanning all mailbox emails in RAM: ${fullScanProgress.scanned.toLocaleString()} / ${fullScanProgress.total.toLocaleString()} (${computeScanPercent(
                      fullScanProgress.scanned,
                      fullScanProgress.total
                    )}%)`}
              </div>
              <button
                type="button"
                onClick={handleStopFullScan}
                className="rounded-md border border-blue-300 dark:border-blue-700 bg-white dark:bg-slate-900 px-3 py-1 text-xs font-semibold text-blue-800 dark:text-blue-200 hover:bg-blue-100 dark:hover:bg-slate-800 transition-colors"
              >
                Stop Scan
              </button>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-blue-200 dark:bg-blue-950">
              <div
                className="h-full bg-blue-600 dark:bg-blue-400 transition-all duration-300"
                style={{
                  width:
                    fullScanProgress.phase === 'listing'
                      ? '15%'
                      : `${computeScanPercent(fullScanProgress.scanned, fullScanProgress.total)}%`,
                }}
              />
            </div>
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
              fullScanProgress={fullScanProgress}
              scannedCount={reports.length}
              folders={folders}
              sensitivity={sensitivity}
              autoScan={autoScan}
              ttlMinutes={ttlMinutes}
              authError={authError}
              onConnectGmail={handleConnectGmail}
              onStartMonitoring={handleStartMonitoring}
              onStopMonitoring={handleStopMonitoring}
              onSyncNow={handleSyncNow}
              onScanAllEmails={() => handleScanAllMailboxEmails({ folder: 'all' })}
              onStopFullScan={handleStopFullScan}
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
              fullScanProgress={fullScanProgress}
              onStartMonitoring={handleStartMonitoring}
              onStopMonitoring={handleStopMonitoring}
              onSyncNow={handleSyncNow}
              onScanAllEmails={() => handleScanAllMailboxEmails({ folder: 'all' })}
              onStopFullScan={handleStopFullScan}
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
              fullScanProgress={fullScanProgress}
              sensitivity={sensitivity}
              folders={folders}
              onLoadGmailEmails={handleLoadGmailEmails}
              onScanGmailEmail={handleScanGmailEmail}
              onScanBatch={handleScanBatch}
              onScanAllEmails={handleScanAllMailboxEmails}
              onStopFullScan={handleStopFullScan}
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
              catalog={effectiveThreatCatalog}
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
