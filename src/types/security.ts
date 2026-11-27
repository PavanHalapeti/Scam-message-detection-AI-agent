export type PageId =
  | 'overview'
  | 'connect-mailbox'
  | 'live-monitoring'
  | 'email-scanner'
  | 'email-investigation'
  | 'threat-intelligence'
  | 'campaign-analysis'
  | 'security-analytics'
  | 'privacy-centre'
  | 'settings';

export type InterfaceMode = 'beginner' | 'technical';
export type ThemeMode = 'dark' | 'light';
export type SensitivityLevel = 'low' | 'balanced' | 'high';
export type MonitorFolderScope = 'inbox' | 'spam' | 'all';

export interface EvidenceItem {
  id: string;
  dedup_key: string;
  module: string;
  category: string;
  title: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  points: number;
  status: 'detected' | 'failed_check' | 'unavailable' | 'passed';
  beginner_explanation: string;
  technical_detail: string;
  indicator?: string | null;
  corroborated_by: string[];
}

export interface ScoreBreakdownItem {
  category_key: string;
  category_label: string;
  score: number;
  max_score: number;
  raw_uncapped_score: number;
  contributing_evidence: {
    title: string;
    points: number;
    severity: string;
    module: string;
  }[];
}

export interface UrlFinding {
  raw_url: string;
  defanged_url: string;
  display_text: string;
  destination_domain: string;
  scheme: string;
  path_preview: string;
  is_shortener: boolean;
  is_ip_based: boolean;
  is_punycode: boolean;
  is_lookalike: boolean;
  lookalike_target?: string | null;
  anchor_mismatch: boolean;
  obfuscated: boolean;
  redirect_chain_suspected: boolean;
  risk_level: 'Low' | 'Caution' | 'Suspicious' | 'High';
  findings: string[];
  reputation_status: string;
  reputation_source: string;
  reputation_checked_at: string;
}

export interface AttachmentFinding {
  filename: string;
  mime_type: string;
  size_bytes: number;
  extension: string;
  double_extension: boolean;
  mime_mismatch: boolean;
  risk_level: 'Low' | 'Caution' | 'Suspicious' | 'High';
  warnings: string[];
}

export interface QrFinding {
  detected: boolean;
  source_hint: string;
  decoded_payload?: string | null;
  defanged_destination?: string | null;
  risk_level: string;
  explanation: string;
}

export interface AuthCheckResult {
  mechanism: 'SPF' | 'DKIM' | 'DMARC';
  status: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unavailable';
  detail: string;
  beginner_note: string;
}

export interface ModuleStatusItem {
  module_name: string;
  status: 'completed' | 'partial' | 'unavailable' | 'failed';
  duration_ms: number;
  evidence_count: number;
  error_message?: string | null;
}

export interface SecurityReport {
  report_id: string;
  message_id: string;
  source: 'live_gmail' | 'manual_paste';
  analyzed_at: string;
  processing_time_ms: number;
  sensitivity: SensitivityLevel;
  engine_version: string;
  email_overview: {
    sender: string;
    sender_display_name: string;
    recipient: string;
    reply_to: string;
    subject: string;
    received_at: string;
    labels: string[];
    attachment_count: number;
    attachments_summary: string[];
    snippet: string;
  };
  risk_score: number;
  classification: 'Low Risk' | 'Caution' | 'Suspicious' | 'High Risk';
  score_disclaimer: string;
  evidence_strength: string;
  evidence_strength_note: string;
  analysis_coverage_pct: number;
  incomplete_analysis: boolean;
  coverage_summary: {
    total_modules: number;
    completed: number;
    partial: number;
    unavailable: number;
    failed: number;
  };
  duplicates_merged: number;
  corroboration_adjustment?: number;
  corroboration_reason?: string;
  main_detection_reason: string;
  score_breakdown: ScoreBreakdownItem[];
  evidence: EvidenceItem[];
  beginner_summary: string;
  technical_summary: string;
  recommendations: string[];
  urls: UrlFinding[];
  attachments: AttachmentFinding[];
  qr_findings: QrFinding[];
  auth_checks: AuthCheckResult[];
  selected_headers: Record<string, string>;
  threat_intel_matches: {
    domain: string;
    defanged: string;
    source: string;
    threat_category: string;
    confidence: string;
    checked_at: string;
  }[];
  impersonated_brands: {
    brand: string;
    sector: string;
    official_domains: string;
    observed_sender_domain: string;
    match_location: string;
  }[];
  domain_profile?: Record<string, unknown> | null;
  module_statuses: ModuleStatusItem[];
}

export interface CampaignCluster {
  campaign_id: string;
  name: string;
  email_count: number;
  average_risk_score: number;
  peak_risk_score: number;
  combined_threat_assessment: string;
  shared_sender_domains: string[];
  shared_url_domains: string[];
  similar_subjects: string[];
  common_techniques: string[];
  correlation_reasons: string[];
  related_reports: {
    report_id: string;
    message_id: string;
    sender: string;
    subject: string;
    risk_score: number;
    classification: string;
    received_at: string;
  }[];
  storage_notice: string;
}

export interface SessionAnalytics {
  session_id: string;
  expires_at: string;
  ttl_minutes: number;
  total_scanned: number;
  safe_emails: number;
  caution_emails: number;
  suspicious_emails: number;
  high_risk_emails: number;
  threats_detected: number;
  monitoring_active: boolean;
  gmail_connected: boolean;
  gmail_email: string | null;
  last_sync_at: string | null;
  category_distribution: Record<string, number>;
  risk_histogram: number[];
  top_techniques: { name: string; count: number }[];
  suspicious_senders: { sender: string; count: number; maxScore: number }[];
  auth_outcomes: {
    SPF: { pass: number; fail: number; unavailable: number };
    DKIM: { pass: number; fail: number; unavailable: number };
    DMARC: { pass: number; fail: number; unavailable: number };
  };
  timeline: { label: string; score: number; classification: string; subject: string }[];
  campaigns: CampaignCluster[];
  reports: SecurityReport[];
}

export interface GmailEmailSummary {
  message_id: string;
  sender: string;
  subject: string;
  received_at: string;
  labels: string[];
  snippet: string;
  scanned: boolean;
  report_id: string | null;
  risk_score: number | null;
  classification: string | null;
  main_detection_reason: string | null;
}

export interface GmailProfileInfo {
  email_address: string;
  messages_total: number;
  threads_total: number;
  history_id: string | null;
  permission: string;
}

export interface MonitorStatusInfo {
  gmail_connected: boolean;
  gmail_email: string | null;
  monitoring_active: boolean;
  folders: MonitorFolderScope;
  auto_scan: boolean;
  sensitivity: SensitivityLevel;
  last_sync_at: string | null;
  total_processed: number;
  new_emails_detected: number;
  pubsub_configured: boolean;
  watch_expiration_ms: number | null;
  health: string;
  mode_description: string;
}

export interface ThreatIntelCatalog {
  feeds: {
    id: string;
    name: string;
    category: string;
    privacy_mode: string;
    status: string;
    requires_key: boolean;
    attribution: string;
    last_checked: string;
  }[];
  known_malicious_indicators: {
    domain: string;
    defanged: string;
    source: string;
    threat_category: string;
    confidence: string;
    first_seen: string;
    last_checked: string;
  }[];
  session_indicators: {
    report_id: string;
    indicator: string;
    defanged: string;
    type: string;
    source: string;
    status: string;
    checked_at: string;
  }[];
  privacy_disclosure: string;
  last_updated: string;
}

export interface IndicatorLookupResult {
  indicator: string;
  defanged?: string;
  matched: boolean;
  verdict: string;
  threat_category?: string;
  source?: string;
  confidence?: string;
  checked_at: string;
  note?: string;
}
