/**
 * Pure helpers for chunked full-mailbox scanning without hitting serverless timeouts
 * or re-scanning emails already analyzed in the current RAM session.
 */

export function dedupeUnscannedIds(allMessageIds = [], alreadyScannedIds = []) {
  const scannedSet = new Set(alreadyScannedIds.map((id) => String(id)));
  const seen = new Set();
  const unscanned = [];

  for (const rawId of allMessageIds || []) {
    const id = String(rawId || '').trim();
    if (!id || seen.has(id) || scannedSet.has(id)) continue;
    seen.add(id);
    unscanned.push(id);
  }
  return unscanned;
}

export function chunkArray(items = [], chunkSize = 10) {
  const size = Math.max(1, Math.floor(Number(chunkSize) || 10));
  const chunks = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

export function computeScanPercent(scanned, total) {
  if (!total || total <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((scanned / total) * 100)));
}
