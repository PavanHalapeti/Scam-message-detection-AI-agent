import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeSessionAnalytics,
  extractSessionIndicators,
  mergeSessionReports,
} from './sessionAnalytics.js';

const sampleHighRisk = {
  report_id: 'rep-1',
  risk_score: 86,
  classification: 'High Risk',
  analyzed_at: '2026-11-28T23:00:10Z',
  email_overview: {
    sender: 'alerts@paypa1-verify.xyz',
    subject: 'Urgent: Account Suspended',
  },
  score_breakdown: [
    { category_key: 'sender_domain', score: 18 },
    { category_key: 'url_destination', score: 24 },
  ],
  evidence: [
    { status: 'detected', title: 'Lookalike Domain' },
    { status: 'failed_check', title: 'SPF Authentication Failed' },
  ],
  auth_checks: [
    { mechanism: 'SPF', status: 'fail' },
    { mechanism: 'DKIM', status: 'unavailable' },
    { mechanism: 'DMARC', status: 'fail' },
  ],
  urls: [
    {
      destination_domain: 'paypa1-verify.xyz',
      defanged_url: 'hxxps://paypa1-verify[.]xyz/login',
      risk_level: 'High',
      is_lookalike: true,
      reputation_source: 'Local Brand Intelligence',
      reputation_status: 'Lookalike',
      reputation_checked_at: '2026-11-28T23:00:10Z',
    },
  ],
};

const sampleLowRisk = {
  report_id: 'rep-2',
  risk_score: 8,
  classification: 'Low Risk',
  analyzed_at: '2026-11-28T23:01:15Z',
  email_overview: {
    sender: 'team@github.com',
    subject: 'Weekly Digest',
  },
  score_breakdown: [{ category_key: 'sender_domain', score: 0 }],
  evidence: [],
  auth_checks: [
    { mechanism: 'SPF', status: 'pass' },
    { mechanism: 'DKIM', status: 'pass' },
    { mechanism: 'DMARC', status: 'pass' },
  ],
  urls: [],
};

test('mergeSessionReports deduplicates by report_id and keeps newest first', () => {
  const merged = mergeSessionReports([sampleLowRisk], [sampleHighRisk, sampleLowRisk]);
  assert.equal(merged.length, 2);
  assert.equal(merged[0].report_id, 'rep-1');
  assert.equal(merged[1].report_id, 'rep-2');
});

test('computeSessionAnalytics aggregates counts, histograms, auth outcomes, and techniques', () => {
  const analytics = computeSessionAnalytics([sampleHighRisk, sampleLowRisk], {
    session_id: 'sess-test',
    ttl_minutes: 30,
    gmail_connected: true,
    gmail_email: 'user@gmail.com',
  });
  assert.equal(analytics.total_scanned, 2);
  assert.equal(analytics.high_risk_emails, 1);
  assert.equal(analytics.safe_emails, 1);
  assert.equal(analytics.threats_detected, 1);
  assert.deepEqual(analytics.risk_histogram, [1, 0, 0, 0, 1]);
  assert.equal(analytics.auth_outcomes.SPF.pass, 1);
  assert.equal(analytics.auth_outcomes.SPF.fail, 1);
  assert.equal(analytics.auth_outcomes.DKIM.unavailable, 1);
  assert.equal(analytics.category_distribution['URL & Destination'], 1);
  assert.equal(analytics.suspicious_senders.length, 1);
  assert.equal(analytics.top_techniques.length, 2);
});

test('extractSessionIndicators extracts suspicious and lookalike URLs only', () => {
  const indicators = extractSessionIndicators([sampleHighRisk, sampleLowRisk]);
  assert.equal(indicators.length, 1);
  assert.equal(indicators[0].indicator, 'paypa1-verify.xyz');
  assert.equal(indicators[0].type, 'Lookalike Domain');
});
