import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPdfFilename,
  createForensicReportPdf,
  defangInlineUrls,
  sanitizePdfText,
} from './pdfReportExporter.js';

const SAMPLE_HIGH_RISK_REPORT = {
  report_id: 'RPT-2026-PHISH-001',
  source: 'manual_eml',
  processing_time_ms: 42,
  risk_score: 88,
  classification: 'High Risk',
  score_disclaimer: 'Rule-based forensic risk assessment. Verify independently before taking irreversible action.',
  evidence_strength: 'Strong',
  evidence_strength_note: 'Multiple independent modules corroborated high-risk phishing indicators.',
  analysis_coverage_pct: 100,
  coverage_summary: { completed: 11, total_modules: 11, unavailable: 0, failed: 0 },
  incomplete_analysis: false,
  duplicates_merged: 2,
  corroboration_adjustment: true,
  corroboration_reason: 'Boosted confidence due to simultaneous SPF fail + spoofed domain link.',
  email_overview: {
    subject: 'URGENT: Verify Your Corporate Payroll Account Immediately',
    sender: 'security@payr0ll-alerts.example',
    sender_display_name: 'HR Payroll Security',
    reply_to: 'harvest@evil-drop.example',
    recipient: 'employee@company.example',
    received_at: '2026-03-14T10:15:00Z',
  },
  score_breakdown: [
    { category_key: 'auth', category_label: 'Header & Authentication', score: 22, max_score: 25 },
    { category_key: 'urls', category_label: 'Link & Domain Risk', score: 25, max_score: 25 },
    { category_key: 'social', category_label: 'Social Engineering', score: 18, max_score: 20 },
    { category_key: 'attachments', category_label: 'Attachments & Payloads', score: 15, max_score: 15 },
    { category_key: 'impersonation', category_label: 'Sender Impersonation', score: 8, max_score: 10 },
    { category_key: 'qr', category_label: 'QR & Visual Tricks', score: 0, max_score: 5 },
  ],
  beginner_summary: 'This email shows strong signs of a credential phishing attempt.',
  technical_summary: 'SPF hardfail combined with Reply-To mismatch and lookalike credential harvesting URL.',
  evidence: [
    {
      id: 'ev-1',
      title: 'SPF Authentication Failed',
      severity: 'high',
      points: 20,
      beginner_explanation: 'The sending server is not authorized to send mail for this domain.',
      technical_detail: 'Authentication-Results indicated spf=fail for payr0ll-alerts.example.',
      module: 'header_auth_inspector',
      dedup_key: 'auth_spf_fail',
      corroborated_by: ['header_auth_inspector', 'sender_impersonation_detector'],
    },
    {
      id: 'ev-2',
      title: 'Lookalike Login Link',
      severity: 'critical',
      points: 25,
      beginner_explanation: 'The link pretends to be your payroll portal but points to an unrelated domain.',
      technical_detail: 'Anchor display text mismatches destination host payr0ll-login[.]example.',
      module: 'url_risk_analyzer',
      dedup_key: 'url_mismatch',
      corroborated_by: ['url_risk_analyzer'],
    },
  ],
  recommendations: [
    'Do not click any links or download attachments.',
    'Report this email to your security team.',
  ],
  auth_checks: [
    { mechanism: 'SPF', status: 'fail', beginner_note: 'Sender IP not authorized.', detail: 'spf=fail (client-ip=198.51.100.4)' },
    { mechanism: 'DKIM', status: 'none', beginner_note: 'No cryptographic signature found.', detail: 'dkim=none' },
    { mechanism: 'DMARC', status: 'fail', beginner_note: 'Domain policy check failed.', detail: 'dmarc=fail p=reject' },
  ],
  urls: [
    {
      raw_url: 'https://payr0ll-login.example/verify',
      defanged_url: 'hxxps://payr0ll-login[.]example/verify',
      display_text: 'Verify Payroll Account',
      destination_domain: 'payr0ll-login.example',
      reputation_status: 'Suspicious',
      reputation_source: 'Heuristic Lookalike Engine',
      findings: ['Brand typosquatting detected.'],
      risk_level: 'High',
    },
  ],
  attachments: [
    {
      filename: 'Payroll_Update.html',
      mime_type: 'text/html',
      size_bytes: 18432,
      extension: '.html',
      risk_level: 'High',
      warnings: ['HTML attachment commonly used for credential harvesting forms.'],
    },
  ],
  qr_findings: [
    {
      source_hint: 'inline-image-1.png',
      risk_level: 'High',
      explanation: 'QR code encodes an external login redirect.',
      defanged_destination: 'hxxps://qr-phish[.]example/auth',
    },
  ],
  selected_headers: {
    'Return-Path': '<bounce@evil-drop.example>',
    'Authentication-Results': 'mx.example; spf=fail; dmarc=fail',
  },
  module_statuses: [
    { module_name: 'header_auth_inspector', status: 'completed', duration_ms: 4 },
    { module_name: 'url_risk_analyzer', status: 'completed', duration_ms: 12 },
  ],
};

test('buildPdfFilename sanitizes report_id and produces a .pdf filename', () => {
  assert.equal(
    buildPdfFilename({ report_id: 'RPT-2026/001 Unsafe Name!' }),
    'scam-detector-report-rpt-2026-001-unsafe-name.pdf'
  );
  assert.equal(buildPdfFilename({}), 'scam-detector-report-forensic-report.pdf');
  assert.equal(buildPdfFilename(null), 'scam-detector-report-forensic-report.pdf');
});

test('sanitizePdfText normalizes smart punctuation into WinAnsi-safe ASCII', () => {
  assert.equal(sanitizePdfText('“Quishing” — Alert · Test…'), '"Quishing" - Alert | Test...');
});

test('defangInlineUrls neutralizes inline http/https URLs so PDF viewers cannot auto-linkify them', () => {
  assert.equal(
    defangInlineUrls('Visit https://payr0ll-login.example/verify now'),
    'Visit hxxps://payr0ll-login[.]example/verify now'
  );
  assert.equal(defangInlineUrls('Verify Payroll Account'), 'Verify Payroll Account');
});

test('createForensicReportPdf generates valid PDF bytes in beginner and technical modes', () => {
  for (const mode of ['beginner', 'technical']) {
    const doc = createForensicReportPdf(SAMPLE_HIGH_RISK_REPORT, mode);
    const buffer = Buffer.from(doc.output('arraybuffer'));
    assert.ok(buffer.length > 1500, `Expected non-trivial PDF size in ${mode} mode, got ${buffer.length}`);
    assert.equal(buffer.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.ok(doc.getNumberOfPages() >= 1);
  }
});

test('createForensicReportPdf handles minimal low-risk report cleanly without throwing', () => {
  const minimalReport = {
    report_id: 'RPT-LOW-01',
    risk_score: 4,
    classification: 'Low Risk',
    email_overview: { subject: 'Weekly Team Sync', sender: 'colleague@company.example' },
    score_breakdown: [],
    evidence: [],
    recommendations: [],
    auth_checks: [],
    urls: [],
    attachments: [],
    qr_findings: [],
  };

  const doc = createForensicReportPdf(minimalReport, 'beginner');
  const buffer = Buffer.from(doc.output('arraybuffer'));
  assert.equal(buffer.subarray(0, 5).toString('ascii'), '%PDF-');
});
