import { jsPDF } from 'jspdf';
import { formatBytes, formatTimestamp } from './securityHelpers.js';

const PAGE_MARGIN = 15;
const HEADER_BAR_HEIGHT = 24;
const FOOTER_HEIGHT = 12;

const RISK_RGB = {
  'High Risk': [185, 28, 28],
  Suspicious: [194, 65, 12],
  Caution: [180, 83, 9],
  'Low Risk': [4, 120, 87],
};

/**
 * Normalizes characters outside WinAnsi Latin-1 so standard PDF built-in fonts
 * render cleanly without garbled glyphs.
 */
export function sanitizePdfText(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/\u2022/g, '-')
    .replace(/\u00B7/g, '|')
    .replace(/\u2026/g, '...')
    .replace(/[^\x09\x0A\x0D\x20-\xFF]/g, '?');
}

/**
 * Defangs any inline http(s) URLs so PDF viewers cannot auto-linkify phishing links.
 */
export function defangInlineUrls(value) {
  if (!value) return '';
  return String(value).replace(/\bhttps?:\/\/([^\s]+)/gi, (match) =>
    match.replace(/^http/i, (p) => (p[0] === 'H' ? 'Hxxp' : 'hxxp')).replace(/\./g, '[.]')
  );
}

/**
 * Produces a safe, deterministic `.pdf` filename for a forensic report.
 */
export function buildPdfFilename(report) {
  const rawId = report?.report_id || 'forensic-report';
  const cleanId = String(rawId)
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);

  return `scam-detector-report-${cleanId || 'session'}.pdf`;
}

/**
 * Builds a structured jsPDF document for the active forensic investigation report.
 * Generated strictly in client RAM with defanged URLs only.
 */
export function createForensicReportPdf(report, interfaceMode = 'beginner') {
  if (!report || typeof report !== 'object') {
    throw new Error('A valid forensic report object is required to export a PDF.');
  }

  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const contentWidth = pageWidth - PAGE_MARGIN * 2;
  const maxY = pageHeight - FOOTER_HEIGHT - 6;
  const isTechnical = interfaceMode === 'technical';

  let y = PAGE_MARGIN;

  const ensureSpace = (neededHeight) => {
    if (y + neededHeight > maxY) {
      doc.addPage();
      y = PAGE_MARGIN + 2;
    }
  };

  const drawSectionHeading = (title) => {
    ensureSpace(12);
    y += 3;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(sanitizePdfText(title), PAGE_MARGIN, y);
    y += 2;
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.3);
    doc.line(PAGE_MARGIN, y, pageWidth - PAGE_MARGIN, y);
    y += 5;
  };

  const writeWrappedText = (text, options = {}) => {
    const {
      x = PAGE_MARGIN,
      width = contentWidth,
      font = 'helvetica',
      style = 'normal',
      size = 9,
      color = [51, 65, 85],
      lineHeight = 4.3,
      spacingAfter = 2,
    } = options;

    doc.setFont(font, style);
    doc.setFontSize(size);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(sanitizePdfText(text), width);
    for (const line of lines) {
      ensureSpace(lineHeight + 1);
      doc.text(line, x, y);
      y += lineHeight;
    }
    y += spacingAfter;
  };

  // --- Top Banner ---
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, HEADER_BAR_HEIGHT, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(255, 255, 255);
  doc.text('SCAM DETECTOR V3.0 - EMAIL FORENSIC REPORT', PAGE_MARGIN, 11);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(203, 213, 225);
  const sourceLabel = report.source === 'live_gmail' ? 'Live Gmail Scan' : 'Manual Raw EML Scan';
  const viewLabel = isTechnical ? 'Technical Forensic View' : 'Beginner View';
  const reportId = sanitizePdfText(report.report_id || 'SESSION-REPORT');
  const timing = Number.isFinite(report.processing_time_ms) ? `${report.processing_time_ms} ms` : 'N/A';
  doc.text(
    sanitizePdfText(`Report ID: ${reportId}  |  ${sourceLabel}  |  ${viewLabel}  |  ${timing}`),
    PAGE_MARGIN,
    18
  );

  y = HEADER_BAR_HEIGHT + 7;

  // --- Ephemeral Privacy Notice ---
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(226, 232, 240);
  doc.roundedRect(PAGE_MARGIN, y, contentWidth, 9, 1.5, 1.5, 'FD');
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    sanitizePdfText(
      `Generated in volatile browser memory (${new Date().toLocaleString()}). Not stored by Scam Detector V3.0.`
    ),
    PAGE_MARGIN + 3,
    y + 5.7
  );
  y += 13;

  // --- Risk Assessment Summary Card ---
  const classification = report.classification || 'Low Risk';
  const riskRgb = RISK_RGB[classification] || RISK_RGB['Low Risk'];
  const score = Number.isFinite(report.risk_score) ? report.risk_score : 0;
  const coveragePct = Number.isFinite(report.analysis_coverage_pct) ? report.analysis_coverage_pct : 100;
  const completedMods = report.coverage_summary?.completed ?? 0;
  const totalMods = report.coverage_summary?.total_modules ?? 11;

  ensureSpace(34);
  doc.setFillColor(255, 255, 255);
  doc.setDrawColor(203, 213, 225);
  doc.roundedRect(PAGE_MARGIN, y, contentWidth, 30, 2, 2, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.setTextColor(...riskRgb);
  doc.text(`${score} / 100`, PAGE_MARGIN + 5, y + 12);

  doc.setFontSize(11);
  doc.text(sanitizePdfText(classification.toUpperCase()), PAGE_MARGIN + 52, y + 10.5);

  // Risk bar
  const barX = PAGE_MARGIN + 5;
  const barY = y + 16;
  const barW = contentWidth - 10;
  doc.setFillColor(226, 232, 240);
  doc.roundedRect(barX, barY, barW, 2.8, 1, 1, 'F');
  doc.setFillColor(...riskRgb);
  doc.roundedRect(barX, barY, Math.max(3, (barW * Math.min(100, Math.max(0, score))) / 100), 2.8, 1, 1, 'F');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(71, 85, 105);
  doc.text(
    sanitizePdfText(
      `Evidence Strength: ${report.evidence_strength || 'N/A'}   |   Analysis Coverage: ${coveragePct}% (${completedMods}/${totalMods} modules)`
    ),
    PAGE_MARGIN + 5,
    y + 25
  );
  y += 35;

  if (report.score_disclaimer) {
    writeWrappedText(report.score_disclaimer, {
      size: 8,
      color: [100, 116, 139],
      lineHeight: 3.8,
      spacingAfter: 3,
    });
  }

  // --- Email Overview ---
  const overview = report.email_overview || {};
  const senderDisplay = overview.sender_display_name
    ? `${overview.sender_display_name} <${overview.sender || 'Unknown'}>`
    : overview.sender || 'Unknown';

  drawSectionHeading('Email Overview');
  const metaRows = [
    ['Subject', overview.subject || '(No Subject)'],
    ['Sender', senderDisplay],
    ['Reply-To', overview.reply_to || 'Same as sender / Not specified'],
    ['Recipient', overview.recipient || 'Not specified'],
    ['Received', formatTimestamp(overview.received_at)],
  ];

  for (const [label, value] of metaRows) {
    const valLines = doc.splitTextToSize(sanitizePdfText(value), contentWidth - 28);
    ensureSpace(valLines.length * 4.2 + 1.5);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(71, 85, 105);
    doc.text(`${label}:`, PAGE_MARGIN, y);

    doc.setFont('courier', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    for (let i = 0; i < valLines.length; i += 1) {
      doc.text(valLines[i], PAGE_MARGIN + 26, y + i * 4.1);
    }
    y += Math.max(4.5, valLines.length * 4.1) + 1;
  }

  // --- Weighted Score Breakdown ---
  const breakdown = Array.isArray(report.score_breakdown) ? report.score_breakdown : [];
  drawSectionHeading('Weighted Score Breakdown (100 pts)');
  if (breakdown.length === 0) {
    writeWrappedText('No score breakdown categories recorded.', { size: 8.5 });
  } else {
    for (const cat of breakdown) {
      ensureSpace(9);
      const catScore = Number.isFinite(cat.score) ? cat.score : 0;
      const maxScore = Math.max(1, Number.isFinite(cat.max_score) ? cat.max_score : 1);
      const pct = Math.min(100, Math.round((catScore / maxScore) * 100));

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(30, 41, 59);
      doc.text(sanitizePdfText(cat.category_label || cat.category_key), PAGE_MARGIN, y);

      doc.setFont('courier', 'bold');
      doc.text(`${catScore} / ${maxScore}`, pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 2;

      doc.setFillColor(226, 232, 240);
      doc.rect(PAGE_MARGIN, y, contentWidth, 2, 'F');
      const fillRgb = pct >= 70 ? [220, 38, 38] : pct >= 35 ? [217, 119, 6] : [37, 99, 235];
      doc.setFillColor(...fillRgb);
      if (pct > 0) {
        doc.rect(PAGE_MARGIN, y, (contentWidth * pct) / 100, 2, 'F');
      }
      y += 5;
    }

    if (report.corroboration_adjustment && report.corroboration_reason) {
      writeWrappedText(`Corroboration Note: ${report.corroboration_reason}`, {
        size: 8,
        color: [180, 83, 9],
        spacingAfter: 2,
      });
    }
  }

  // --- Explanation Engine ---
  drawSectionHeading(
    isTechnical ? 'Explanation Engine (Technical Assessment)' : 'Explanation Engine (Plain-Language Summary)'
  );
  const summaryText = isTechnical
    ? report.technical_summary || report.beginner_summary || 'No summary available.'
    : report.beginner_summary || report.technical_summary || 'No summary available.';
  writeWrappedText(summaryText, { size: 9, color: [30, 41, 59], spacingAfter: 3 });

  // --- Detected Evidence ---
  const evidence = Array.isArray(report.evidence) ? report.evidence : [];
  drawSectionHeading(`Detected Evidence (${evidence.length})`);
  if (evidence.length === 0) {
    writeWrappedText('No suspicious signatures or failed checks were detected in the inspected fields.', {
      size: 8.5,
      color: [4, 120, 87],
    });
  } else {
    for (const ev of evidence) {
      ensureSpace(13);
      const sevLabel = String(ev.severity || 'info').toUpperCase();
      const ptsLabel = `+${ev.points ?? 0} pts`;
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.setTextColor(15, 23, 42);
      const titleLines = doc.splitTextToSize(sanitizePdfText(ev.title || 'Finding'), contentWidth - 36);
      doc.text(titleLines[0], PAGE_MARGIN, y);

      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.setTextColor((ev.points ?? 0) > 0 ? 185 : 100, (ev.points ?? 0) > 0 ? 28 : 116, (ev.points ?? 0) > 0 ? 28 : 139);
      doc.text(sanitizePdfText(`${sevLabel} | ${ptsLabel}`), pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 4.2;

      for (let i = 1; i < titleLines.length; i += 1) {
        ensureSpace(4.2);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(9);
        doc.setTextColor(15, 23, 42);
        doc.text(titleLines[i], PAGE_MARGIN, y);
        y += 4.2;
      }

      const detailText = isTechnical
        ? ev.technical_detail || ev.beginner_explanation || ''
        : ev.beginner_explanation || ev.technical_detail || '';
      if (detailText) {
        writeWrappedText(detailText, { size: 8.3, color: [71, 85, 105], lineHeight: 3.9, spacingAfter: 1 });
      }

      if (isTechnical) {
        const corrob = Array.isArray(ev.corroborated_by) && ev.corroborated_by.length > 1
          ? ` | Corroborated by: ${ev.corroborated_by.join(', ')}`
          : '';
        writeWrappedText(`Module: ${ev.module || 'unknown'} | Key: ${ev.dedup_key || 'n/a'}${corrob}`, {
          font: 'courier',
          size: 7.5,
          color: [100, 116, 139],
          lineHeight: 3.6,
          spacingAfter: 2,
        });
      } else {
        y += 1.5;
      }
    }
  }

  // --- Recommended Actions ---
  const recommendations = Array.isArray(report.recommendations) ? report.recommendations : [];
  drawSectionHeading('Recommended Actions');
  if (recommendations.length === 0) {
    writeWrappedText('No specific actions listed.', { size: 8.5 });
  } else {
    for (const rec of recommendations) {
      writeWrappedText(`- ${rec}`, { size: 8.8, color: [30, 41, 59], lineHeight: 4.1, spacingAfter: 1.5 });
    }
  }

  // --- Email Authentication (SPF / DKIM / DMARC) ---
  const authChecks = Array.isArray(report.auth_checks) ? report.auth_checks : [];
  drawSectionHeading('Email Authentication (SPF, DKIM, DMARC)');
  if (authChecks.length === 0) {
    writeWrappedText('No authentication header results available.', { size: 8.5 });
  } else {
    for (const chk of authChecks) {
      ensureSpace(10);
      const status = String(chk.status || 'none').toUpperCase();
      doc.setFont('courier', 'bold');
      doc.setFontSize(8.8);
      doc.setTextColor(15, 23, 42);
      doc.text(sanitizePdfText(chk.mechanism || 'AUTH'), PAGE_MARGIN, y);

      const statusRgb =
        status === 'PASS'
          ? [4, 120, 87]
          : status === 'FAIL' || status === 'SOFTFAIL'
          ? [185, 28, 28]
          : [100, 116, 139];
      doc.setTextColor(...statusRgb);
      doc.text(sanitizePdfText(status), pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 4;

      const note = isTechnical ? chk.detail || chk.beginner_note : chk.beginner_note || chk.detail;
      if (note) {
        writeWrappedText(note, { size: 8.2, color: [71, 85, 105], lineHeight: 3.8, spacingAfter: 2 });
      }
    }
  }

  // --- URL Investigation (Always Defanged) ---
  const urls = Array.isArray(report.urls) ? report.urls : [];
  drawSectionHeading(`URL Investigation (${urls.length}) - Safe Defanged Preview Only`);
  if (urls.length === 0) {
    writeWrappedText('No external HTTP/HTTPS links were extracted from this email.', { size: 8.5 });
  } else {
    for (const u of urls) {
      ensureSpace(16);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(15, 23, 42);
      doc.text(sanitizePdfText(u.destination_domain || 'Unknown domain'), PAGE_MARGIN, y);

      const uRisk = u.risk_level || 'Low';
      const uRgb =
        uRisk === 'High'
          ? [185, 28, 28]
          : uRisk === 'Suspicious'
          ? [194, 65, 12]
          : uRisk === 'Caution'
          ? [180, 83, 9]
          : [4, 120, 87];
      doc.setTextColor(...uRgb);
      doc.text(sanitizePdfText(`Risk: ${uRisk}`), pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 4;

      writeWrappedText(`Defanged URL: ${u.defanged_url || '(defanged unavailable)'}`, {
        font: 'courier',
        size: 7.8,
        color: [51, 65, 85],
        lineHeight: 3.7,
        spacingAfter: 0.8,
      });
      writeWrappedText(
        `Displayed Text: ${defangInlineUrls(u.display_text) || '(none)'} | Reputation: ${u.reputation_status || 'Unknown'} (${u.reputation_source || 'local'})`,
        { size: 8, color: [71, 85, 105], lineHeight: 3.7, spacingAfter: 0.8 }
      );
      if (Array.isArray(u.findings) && u.findings.length > 0) {
        writeWrappedText(`Findings: ${u.findings.join(' ')}`, {
          size: 8,
          color: [185, 28, 28],
          lineHeight: 3.7,
          spacingAfter: 2.2,
        });
      } else {
        y += 1.5;
      }
    }
  }

  // --- Attachment Metadata Analysis ---
  const attachments = Array.isArray(report.attachments) ? report.attachments : [];
  drawSectionHeading(`Attachment Metadata Analysis (${attachments.length}) - Never Executed`);
  if (attachments.length === 0) {
    writeWrappedText('No attachments present on this email.', { size: 8.5 });
  } else {
    for (const att of attachments) {
      ensureSpace(12);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(15, 23, 42);
      doc.text(sanitizePdfText(att.filename || 'unnamed'), PAGE_MARGIN, y);
      doc.text(sanitizePdfText(att.risk_level || 'Low'), pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 4;

      writeWrappedText(
        `Type: ${att.mime_type || 'unknown'} | Size: ${formatBytes(att.size_bytes)} | Ext: ${att.extension || 'none'}`,
        { font: 'courier', size: 7.8, color: [71, 85, 105], lineHeight: 3.7, spacingAfter: 0.8 }
      );
      if (Array.isArray(att.warnings) && att.warnings.length > 0) {
        writeWrappedText(`Warnings: ${att.warnings.join(' ')}`, {
          size: 8,
          color: [185, 28, 28],
          lineHeight: 3.7,
          spacingAfter: 2,
        });
      } else {
        y += 1.5;
      }
    }
  }

  // --- QR Phishing Findings ---
  const qrFindings = Array.isArray(report.qr_findings) ? report.qr_findings : [];
  if (qrFindings.length > 0) {
    drawSectionHeading(`QR Phishing ("Quishing") Findings (${qrFindings.length})`);
    for (const q of qrFindings) {
      ensureSpace(12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(15, 23, 42);
      doc.text(sanitizePdfText(q.source_hint || 'Embedded QR'), PAGE_MARGIN, y);
      doc.setTextColor(185, 28, 28);
      doc.text(sanitizePdfText(q.risk_level || 'Suspicious'), pageWidth - PAGE_MARGIN, y, { align: 'right' });
      y += 4;

      if (q.explanation) {
        writeWrappedText(q.explanation, { size: 8.2, color: [71, 85, 105], lineHeight: 3.8, spacingAfter: 0.8 });
      }
      if (q.defanged_destination) {
        writeWrappedText(`Defanged Destination: ${q.defanged_destination}`, {
          font: 'courier',
          size: 7.8,
          color: [30, 41, 59],
          lineHeight: 3.7,
          spacingAfter: 2,
        });
      }
    }
  }

  // --- Technical Mode Sections: Selected Headers & Module Execution ---
  if (isTechnical) {
    const headerEntries = Object.entries(report.selected_headers || {});
    if (headerEntries.length > 0) {
      drawSectionHeading('Selected Technical Email Headers');
      for (const [k, v] of headerEntries) {
        writeWrappedText(`${k}: ${v}`, {
          font: 'courier',
          size: 7.6,
          color: [30, 41, 59],
          lineHeight: 3.6,
          spacingAfter: 1,
        });
      }
    }

    const moduleStatuses = Array.isArray(report.module_statuses) ? report.module_statuses : [];
    if (moduleStatuses.length > 0) {
      drawSectionHeading(`Security Agent Module Execution (${moduleStatuses.length})`);
      for (const m of moduleStatuses) {
        ensureSpace(6);
        doc.setFont('courier', 'normal');
        doc.setFontSize(8);
        doc.setTextColor(15, 23, 42);
        doc.text(sanitizePdfText(m.module_name || 'module'), PAGE_MARGIN, y);
        doc.setTextColor(71, 85, 105);
        doc.text(
          sanitizePdfText(`${m.status || 'completed'} | ${m.duration_ms ?? 0}ms`),
          pageWidth - PAGE_MARGIN,
          y,
          { align: 'right' }
        );
        y += 4.2;
        if (m.error_message) {
          writeWrappedText(`Error: ${m.error_message}`, {
            size: 7.6,
            color: [185, 28, 28],
            lineHeight: 3.5,
            spacingAfter: 1,
          });
        }
      }
    }
  }

  // --- Page Footers ---
  const totalPages = doc.getNumberOfPages();
  for (let pageNum = 1; pageNum <= totalPages; pageNum += 1) {
    doc.setPage(pageNum);
    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.25);
    doc.line(PAGE_MARGIN, pageHeight - FOOTER_HEIGHT, pageWidth - PAGE_MARGIN, pageHeight - FOOTER_HEIGHT);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'Scam Detector V3.0 - Ephemeral Forensic Export (All URLs Defanged)',
      PAGE_MARGIN,
      pageHeight - 6.5
    );
    doc.text(`Page ${pageNum} of ${totalPages}`, pageWidth - PAGE_MARGIN, pageHeight - 6.5, {
      align: 'right',
    });
  }

  return doc;
}

/**
 * Generates and downloads the forensic report as a `.pdf` file in the browser.
 * Returns the downloaded filename.
 */
export function exportForensicReportPdf(report, interfaceMode = 'beginner') {
  const filename = buildPdfFilename(report);
  const doc = createForensicReportPdf(report, interfaceMode);
  doc.save(filename);
  return filename;
}
