/**
 * Pure volatile RAM session analytics helpers.
 * Keeps dashboard KPIs, charts, and indicator tables consistent in React memory
 * even when deployed on stateless serverless platforms (e.g. Vercel Functions)
 * without ever using a database, localStorage, sessionStorage, or IndexedDB.
 */

const CATEGORY_KEY_MAP = {
  sender_domain: 'Sender & Domain',
  url_destination: 'URL & Destination',
  auth_headers: 'Auth & Headers',
  social_engineering: 'Social Engineering',
  brand_impersonation: 'Brand Impersonation',
  attachments_qr: 'Attachments & QR',
};

/**
 * Merge newly scanned reports into an existing list (newest first, deduplicated by report_id).
 */
export function mergeSessionReports(existingReports = [], incomingReports = []) {
  const byId = new Map();
  const orderedIds = [];

  for (const rep of incomingReports || []) {
    if (!rep || !rep.report_id) continue;
    const id = String(rep.report_id);
    if (!byId.has(id)) orderedIds.push(id);
    byId.set(id, rep);
  }

  for (const rep of existingReports || []) {
    if (!rep || !rep.report_id) continue;
    const id = String(rep.report_id);
    if (!byId.has(id)) {
      orderedIds.push(id);
      byId.set(id, rep);
    }
  }

  return orderedIds.map((id) => byId.get(id));
}

/**
 * Extract suspicious/lookalike URL indicators from session reports strictly in RAM.
 */
export function extractSessionIndicators(reports = []) {
  const indicators = [];
  for (const rep of reports || []) {
    for (const u of rep.urls || []) {
      if (u.risk_level === 'High' || u.risk_level === 'Suspicious' || u.is_lookalike) {
        indicators.push({
          report_id: rep.report_id,
          indicator: u.destination_domain,
          defanged: u.defanged_url,
          type: u.is_lookalike ? 'Lookalike Domain' : 'Suspicious URL Indicator',
          source: u.reputation_source,
          status: u.reputation_status,
          checked_at: u.reputation_checked_at,
        });
      }
    }
  }
  return indicators;
}

/**
 * Build full analytics payload from in-memory session reports and optional server metadata.
 */
export function computeSessionAnalytics(reports = [], meta = {}) {
  let safeEmails = 0;
  let cautionEmails = 0;
  let suspiciousEmails = 0;
  let highRiskEmails = 0;

  const categoryCounts = {
    'Sender & Domain': 0,
    'URL & Destination': 0,
    'Auth & Headers': 0,
    'Social Engineering': 0,
    'Brand Impersonation': 0,
    'Attachments & QR': 0,
  };

  const techniqueCounts = new Map();
  const senderRiskMap = new Map();
  const authOutcomes = {
    SPF: { pass: 0, fail: 0, unavailable: 0 },
    DKIM: { pass: 0, fail: 0, unavailable: 0 },
    DMARC: { pass: 0, fail: 0, unavailable: 0 },
  };
  const riskHistogram = [0, 0, 0, 0, 0];
  const timeline = [];

  for (const r of reports || []) {
    const score = Number(r.risk_score || 0);
    const cls = String(r.classification || 'Low Risk');
    if (cls === 'High Risk') highRiskEmails += 1;
    else if (cls === 'Suspicious') suspiciousEmails += 1;
    else if (cls === 'Caution') cautionEmails += 1;
    else safeEmails += 1;

    const bucketIdx = Math.min(4, Math.max(0, Math.floor(score / 20)));
    riskHistogram[bucketIdx] += 1;

    const overview = r.email_overview || {};
    const sender = String(overview.sender || 'unknown');
    const prevSender = senderRiskMap.get(sender);
    if (!prevSender) {
      senderRiskMap.set(sender, { sender, count: 1, maxScore: score });
    } else {
      prevSender.count += 1;
      prevSender.maxScore = Math.max(prevSender.maxScore, score);
    }

    for (const b of r.score_breakdown || []) {
      const key = String(b.category_key || '');
      if (Number(b.score || 0) > 0 && CATEGORY_KEY_MAP[key]) {
        categoryCounts[CATEGORY_KEY_MAP[key]] += 1;
      }
    }

    for (const ev of r.evidence || []) {
      if (ev.status === 'detected' || ev.status === 'failed_check') {
        const title = String(ev.title || '');
        if (title) {
          techniqueCounts.set(title, (techniqueCounts.get(title) || 0) + 1);
        }
      }
    }

    for (const chk of r.auth_checks || []) {
      const mech = String(chk.mechanism || '');
      const st = String(chk.status || 'unavailable');
      if (authOutcomes[mech]) {
        if (st === 'pass') authOutcomes[mech].pass += 1;
        else if (st === 'fail' || st === 'softfail') authOutcomes[mech].fail += 1;
        else authOutcomes[mech].unavailable += 1;
      }
    }

    const ts = String(r.analyzed_at || '');
    const timeLabel = ts.length >= 19 ? ts.slice(11, 19) : '--:--';
    timeline.push({
      label: timeLabel,
      score,
      classification: cls,
      subject: String(overview.subject || '(No Subject)').slice(0, 42),
    });
  }

  const topTechniques = [...techniqueCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, count]) => ({ name, count }));

  const suspiciousSenders = [...senderRiskMap.values()]
    .filter((s) => s.maxScore >= 20)
    .sort((a, b) => b.maxScore - a.maxScore || b.count - a.count)
    .slice(0, 8);

  return {
    session_id: meta.session_id || null,
    expires_at: meta.expires_at || null,
    ttl_minutes: meta.ttl_minutes ?? 30,
    total_scanned: reports.length,
    safe_emails: safeEmails,
    caution_emails: cautionEmails,
    suspicious_emails: suspiciousEmails,
    high_risk_emails: highRiskEmails,
    threats_detected: suspiciousEmails + highRiskEmails,
    monitoring_active: Boolean(meta.monitoring_active),
    gmail_connected: Boolean(meta.gmail_connected),
    gmail_email: meta.gmail_email || null,
    last_sync_at: meta.last_sync_at || null,
    category_distribution: categoryCounts,
    risk_histogram: riskHistogram,
    top_techniques: topTechniques,
    suspicious_senders: suspiciousSenders,
    auth_outcomes: authOutcomes,
    timeline: timeline.reverse(),
    campaigns: meta.campaigns || [],
    reports,
  };
}
