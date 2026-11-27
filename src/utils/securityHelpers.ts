import type { SecurityReport } from '../types/security';

export interface RiskMeta {
  classification: 'Low Risk' | 'Caution' | 'Suspicious' | 'High Risk';
  textClass: string;
  barClass: string;
  surfaceClass: string;
  shortLabel: string;
}

export function getRiskClassification(score: number): 'Low Risk' | 'Caution' | 'Suspicious' | 'High Risk' {
  if (score >= 70) return 'High Risk';
  if (score >= 40) return 'Suspicious';
  if (score >= 20) return 'Caution';
  return 'Low Risk';
}

export function getRiskMeta(scoreOrClass: number | string): RiskMeta {
  const cls = typeof scoreOrClass === 'number' ? getRiskClassification(scoreOrClass) : scoreOrClass;
  switch (cls) {
    case 'High Risk':
      return {
        classification: 'High Risk',
        textClass: 'text-red-700 dark:text-red-400',
        barClass: 'bg-red-600 dark:bg-red-500',
        surfaceClass: 'bg-red-50 dark:bg-red-950/35 border-red-200 dark:border-red-900/60',
        shortLabel: 'High Risk',
      };
    case 'Suspicious':
      return {
        classification: 'Suspicious',
        textClass: 'text-orange-700 dark:text-orange-400',
        barClass: 'bg-orange-600 dark:bg-orange-500',
        surfaceClass: 'bg-orange-50 dark:bg-orange-950/35 border-orange-200 dark:border-orange-900/60',
        shortLabel: 'Suspicious',
      };
    case 'Caution':
      return {
        classification: 'Caution',
        textClass: 'text-amber-700 dark:text-amber-400',
        barClass: 'bg-amber-600 dark:bg-amber-500',
        surfaceClass: 'bg-amber-50 dark:bg-amber-950/35 border-amber-200 dark:border-amber-900/60',
        shortLabel: 'Caution',
      };
    default:
      return {
        classification: 'Low Risk',
        textClass: 'text-emerald-700 dark:text-emerald-400',
        barClass: 'bg-emerald-600 dark:bg-emerald-500',
        surfaceClass: 'bg-emerald-50 dark:bg-emerald-950/35 border-emerald-200 dark:border-emerald-900/60',
        shortLabel: 'Low Risk',
      };
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTimestamp(iso?: string | null): string {
  if (!iso) return 'Not yet synced';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function filterReports(
  reports: SecurityReport[],
  filters: {
    query?: string;
    sender?: string;
    risk?: string;
    category?: string;
    dateFrom?: string;
  }
): SecurityReport[] {
  const q = (filters.query || '').trim().toLowerCase();
  const senderQ = (filters.sender || '').trim().toLowerCase();
  const risk = filters.risk || 'all';
  const category = filters.category || 'all';
  const dateFromMs = filters.dateFrom ? Date.parse(filters.dateFrom) : NaN;

  return reports.filter((r) => {
    if (risk !== 'all' && r.classification !== risk) return false;
    if (senderQ && !`${r.email_overview.sender} ${r.email_overview.sender_display_name}`.toLowerCase().includes(senderQ)) {
      return false;
    }
    if (q) {
      const hay = `${r.email_overview.subject} ${r.email_overview.sender} ${r.main_detection_reason} ${r.email_overview.snippet}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (category !== 'all') {
      const hit = r.score_breakdown.some((b) => b.category_key === category && b.score > 0);
      if (!hit) return false;
    }
    if (!Number.isNaN(dateFromMs)) {
      const recMs = Date.parse(r.email_overview.received_at || r.analyzed_at);
      if (!Number.isNaN(recMs) && recMs < dateFromMs) return false;
    }
    return true;
  });
}

export function formatReportForClipboard(report: SecurityReport): string {
  const lines: string[] = [
    `SCAM DETECTOR V3.0 — EPHEMERAL FORENSIC REPORT (${report.report_id})`,
    `Note: Session-only export. Not stored by Scam Detector V3.0.`,
    `----------------------------------------------------------------`,
    `Risk Score: ${report.risk_score}/100 (${report.classification})`,
    `Disclaimer: ${report.score_disclaimer}`,
    `Evidence Strength: ${report.evidence_strength}`,
    `Analysis Coverage: ${report.analysis_coverage_pct}%`,
    ``,
    `EMAIL OVERVIEW`,
    `Sender: ${report.email_overview.sender_display_name ? `${report.email_overview.sender_display_name} <${report.email_overview.sender}>` : report.email_overview.sender}`,
    `Reply-To: ${report.email_overview.reply_to || 'None'}`,
    `Subject: ${report.email_overview.subject}`,
    `Received: ${report.email_overview.received_at}`,
    ``,
    `WEIGHTED SCORE BREAKDOWN`,
    ...report.score_breakdown.map((b) => `- ${b.category_label}: ${b.score}/${b.max_score}`),
    ``,
    `DETECTED EVIDENCE`,
    ...(report.evidence.length > 0
      ? report.evidence.map((e) => `- [${e.severity.toUpperCase()} | +${e.points}] ${e.title}: ${e.beginner_explanation}`)
      : ['- No suspicious evidence detected.']),
    ``,
    `RECOMMENDED ACTIONS`,
    ...report.recommendations.map((rec) => `- ${rec}`),
  ];
  return lines.join('\n');
}
