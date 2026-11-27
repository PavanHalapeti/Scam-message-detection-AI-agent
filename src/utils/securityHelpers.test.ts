import test from 'node:test';
import assert from 'node:assert/strict';
import {
  filterReports,
  formatBytes,
  formatReportForClipboard,
  getRiskClassification,
  getRiskMeta,
} from './securityHelpers';
import type { SecurityReport } from '../types/security';

function makeStubReport(overrides: Partial<SecurityReport> = {}): SecurityReport {
  return {
    report_id: 'RPT-TEST1',
    message_id: 'msg-1',
    source: 'manual_paste',
    analyzed_at: '2026-11-27T10:00:00Z',
    processing_time_ms: 14,
    sensitivity: 'balanced',
    engine_version: 'Scam Detector V3.0',
    email_overview: {
      sender: 'alerts@paypa1-security-alert.xyz',
      sender_display_name: 'PayPal Security',
      recipient: 'user@example.com',
      reply_to: 'collect@gmail.com',
      subject: 'Account Suspended Immediately',
      received_at: '2026-11-27T09:55:00Z',
      labels: ['INBOX'],
      attachment_count: 0,
      attachments_summary: [],
      snippet: 'Verify your account within 24 hours.',
    },
    risk_score: 84,
    classification: 'High Risk',
    score_disclaimer: 'Heuristic estimate, not a calibrated probability.',
    evidence_strength: 'Strong',
    evidence_strength_note: 'Corroborated across 4 categories.',
    analysis_coverage_pct: 100,
    incomplete_analysis: false,
    coverage_summary: { total_modules: 11, completed: 11, partial: 0, unavailable: 0, failed: 0 },
    duplicates_merged: 1,
    main_detection_reason: 'Sender domain resembles trusted brand (PayPal)',
    score_breakdown: [
      { category_key: 'sender_domain', category_label: 'Sender & Domain Authenticity', score: 20, max_score: 20, raw_uncapped_score: 24, contributing_evidence: [] },
      { category_key: 'url_destination', category_label: 'URL & Destination Analysis', score: 25, max_score: 25, raw_uncapped_score: 25, contributing_evidence: [] },
    ],
    evidence: [],
    beginner_summary: 'High risk phishing indicators detected.',
    technical_summary: 'Multi-layer spoofing.',
    recommendations: ['Avoid interacting with links.'],
    urls: [],
    attachments: [],
    qr_findings: [],
    auth_checks: [],
    selected_headers: {},
    threat_intel_matches: [],
    impersonated_brands: [],
    module_statuses: [],
    ...overrides,
  };
}

test('risk classification thresholds match specification (0-19, 20-39, 40-69, 70-100)', () => {
  assert.equal(getRiskClassification(0), 'Low Risk');
  assert.equal(getRiskClassification(19), 'Low Risk');
  assert.equal(getRiskClassification(20), 'Caution');
  assert.equal(getRiskClassification(39), 'Caution');
  assert.equal(getRiskClassification(40), 'Suspicious');
  assert.equal(getRiskClassification(69), 'Suspicious');
  assert.equal(getRiskClassification(70), 'High Risk');
  assert.equal(getRiskClassification(100), 'High Risk');
  assert.equal(getRiskMeta(85).shortLabel, 'High Risk');
});

test('filterReports filters accurately by risk, sender, query, and category', () => {
  const high = makeStubReport({ report_id: 'R1', risk_score: 84, classification: 'High Risk' });
  const low = makeStubReport({
    report_id: 'R2',
    risk_score: 5,
    classification: 'Low Risk',
    email_overview: {
      ...high.email_overview,
      sender: 'team@github.com',
      subject: 'Weekly digest',
    },
    score_breakdown: [
      { category_key: 'sender_domain', category_label: 'Sender & Domain Authenticity', score: 0, max_score: 20, raw_uncapped_score: 0, contributing_evidence: [] },
    ],
  });

  assert.equal(filterReports([high, low], { risk: 'High Risk' }).length, 1);
  assert.equal(filterReports([high, low], { sender: 'github.com' })[0].report_id, 'R2');
  assert.equal(filterReports([high, low], { category: 'url_destination' })[0].report_id, 'R1');
  assert.equal(filterReports([high, low], { query: 'suspended' })[0].report_id, 'R1');
});

test('formatBytes and clipboard export include privacy notice and risk score', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  const text = formatReportForClipboard(makeStubReport());
  assert.match(text, /Risk Score: 84\/100 \(High Risk\)/);
  assert.match(text, /Session-only export/);
});
