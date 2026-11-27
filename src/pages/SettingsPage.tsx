import React from 'react';
import { MailPlus, Moon, Sun, Unplug } from 'lucide-react';
import type {
  InterfaceMode,
  MonitorFolderScope,
  PageId,
  SensitivityLevel,
  ThemeMode,
} from '../types/security';

interface SettingsPageProps {
  gmailConnected: boolean;
  gmailEmail: string | null;
  theme: ThemeMode;
  interfaceMode: InterfaceMode;
  folders: MonitorFolderScope;
  autoScan: boolean;
  notificationsEnabled: boolean;
  sensitivity: SensitivityLevel;
  ttlMinutes: number;
  threatIntelIndicatorLookup: boolean;
  onChangeTheme: (t: ThemeMode) => void;
  onChangeInterfaceMode: (m: InterfaceMode) => void;
  onChangeFolders: (f: MonitorFolderScope) => void;
  onChangeAutoScan: (enabled: boolean) => void;
  onChangeNotifications: (enabled: boolean) => void;
  onChangeSensitivity: (s: SensitivityLevel) => void;
  onChangeTtl: (minutes: number) => void;
  onChangeThreatIntelLookup: (enabled: boolean) => void;
  onRequestDisconnect: () => void;
  onRequestClearSession: () => void;
  onNavigate: (page: PageId) => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  gmailConnected,
  gmailEmail,
  theme,
  interfaceMode,
  folders,
  autoScan,
  notificationsEnabled,
  sensitivity,
  ttlMinutes,
  threatIntelIndicatorLookup,
  onChangeTheme,
  onChangeInterfaceMode,
  onChangeFolders,
  onChangeAutoScan,
  onChangeNotifications,
  onChangeSensitivity,
  onChangeTtl,
  onChangeThreatIntelLookup,
  onRequestDisconnect,
  onRequestClearSession,
  onNavigate,
}) => {
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">Settings</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Manage Gmail connection preferences, monitoring rules, detection sensitivity, theme, and session expiration. No secrets or tokens are ever displayed here.
        </p>
      </div>

      {/* Gmail Connection Management */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Gmail Account Connection</h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {gmailConnected
                ? `Connected to ${gmailEmail} with Read-Only (gmail.readonly) permission.`
                : 'No Gmail account is currently connected.'}
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('connect-mailbox')}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
            >
              <MailPlus className="h-3.5 w-3.5" aria-hidden="true" />
              {gmailConnected ? 'Manage Mailbox' : 'Connect Gmail ID'}
            </button>
            {gmailConnected && (
              <button
                type="button"
                onClick={onRequestDisconnect}
                className="inline-flex items-center gap-2 rounded-lg border border-red-200 dark:border-red-900/60 px-3.5 py-2 text-xs font-semibold text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors"
              >
                <Unplug className="h-3.5 w-3.5" aria-hidden="true" />
                Disconnect Account
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Monitoring & Detection */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] divide-y divide-slate-200 dark:divide-slate-800">
        <div className="p-6">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Monitoring &amp; Detection Preferences</h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Configure folder scope, automatic scanning, and Python Security Agent sensitivity.
          </p>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <label htmlFor="settings-folders" className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Mail Folder Scope
            </label>
            <p className="text-xs text-slate-500 dark:text-slate-400">Select which Gmail folders are monitored.</p>
          </div>
          <select
            id="settings-folders"
            value={folders}
            onChange={(e) => onChangeFolders(e.target.value as MonitorFolderScope)}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
          >
            <option value="inbox">Inbox Only</option>
            <option value="spam">Spam Only</option>
            <option value="all">All Accessible Mail</option>
          </select>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Scanning Mode</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Automatically scan incoming mail or scan only manually.</p>
          </div>
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#0B0F17] p-1">
            <button
              type="button"
              onClick={() => onChangeAutoScan(true)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                autoScan
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Automatic
            </button>
            <button
              type="button"
              onClick={() => onChangeAutoScan(false)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                !autoScan
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Manual Only
            </button>
          </div>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Detection Sensitivity</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Adjusts rule score weighting (0.85x Low, 1.0x Balanced, 1.15x High).</p>
          </div>
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#0B0F17] p-1">
            {(['low', 'balanced', 'high'] as SensitivityLevel[]).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => onChangeSensitivity(lvl)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium capitalize ${
                  sensitivity === lvl
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Threat Intelligence Indicator Checks</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Match extracted domains/URLs against reputable IOC caches (never transmits private email bodies).
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={threatIntelIndicatorLookup}
            aria-label="Toggle threat intelligence indicator checks"
            onClick={() => onChangeThreatIntelLookup(!threatIntelIndicatorLookup)}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
              threatIntelIndicatorLookup ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                threatIntelIndicatorLookup ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>
      </section>

      {/* Appearance, Notifications & Privacy TTL */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] divide-y divide-slate-200 dark:divide-slate-800">
        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Theme</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Switch between Dark SOC and Light workspace themes.</p>
          </div>
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#0B0F17] p-1">
            <button
              type="button"
              onClick={() => onChangeTheme('dark')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
                theme === 'dark'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <Moon className="h-3.5 w-3.5" aria-hidden="true" />
              Dark
            </button>
            <button
              type="button"
              onClick={() => onChangeTheme('light')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
                theme === 'light'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <Sun className="h-3.5 w-3.5" aria-hidden="true" />
              Light
            </button>
          </div>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Interface Mode</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Beginner mode simplifies explanations; Technical mode expands headers, dedup keys, and module telemetry.
            </p>
          </div>
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#0B0F17] p-1">
            <button
              type="button"
              onClick={() => onChangeInterfaceMode('beginner')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                interfaceMode === 'beginner'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Beginner
            </button>
            <button
              type="button"
              onClick={() => onChangeInterfaceMode('technical')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                interfaceMode === 'technical'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Technical
            </button>
          </div>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Incoming Alert Notifications</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Show unobtrusive in-app banner when new mail is scanned.</p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={notificationsEnabled}
            aria-label="Toggle incoming alert notifications"
            onClick={() => onChangeNotifications(!notificationsEnabled)}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
              notificationsEnabled ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                notificationsEnabled ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <label htmlFor="settings-ttl" className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Session RAM Expiration
            </label>
            <p className="text-xs text-slate-500 dark:text-slate-400">Automatically purge all temporary RAM scan data after inactivity.</p>
          </div>
          <select
            id="settings-ttl"
            value={ttlMinutes}
            onChange={(e) => onChangeTtl(Number(e.target.value))}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
          >
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
            <option value={60}>60 minutes</option>
          </select>
        </div>

        <div className="p-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">Purge Active Session Memory</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Clear all temporary scan results and campaigns from RAM.</p>
          </div>
          <button
            type="button"
            onClick={onRequestClearSession}
            className="rounded-lg border border-red-200 dark:border-red-900/60 px-3.5 py-2 text-xs font-semibold text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors"
          >
            Clear Session Data
          </button>
        </div>
      </section>
    </div>
  );
};
