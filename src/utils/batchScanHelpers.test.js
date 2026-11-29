import test from 'node:test';
import assert from 'node:assert/strict';
import {
  chunkArray,
  computeScanPercent,
  dedupeUnscannedIds,
} from './batchScanHelpers.js';

test('dedupeUnscannedIds removes duplicates and already scanned message IDs', () => {
  const result = dedupeUnscannedIds(
    ['m1', 'm2', 'm3', 'm2', 'm4', ''],
    ['m1', 'm4']
  );
  assert.deepEqual(result, ['m2', 'm3']);
});

test('chunkArray splits 277 IDs into clean chunks of 10 without dropping any items', () => {
  const ids = Array.from({ length: 277 }, (_, idx) => `msg_${idx + 1}`);
  const chunks = chunkArray(ids, 10);
  assert.equal(chunks.length, 28);
  assert.equal(chunks[0].length, 10);
  assert.equal(chunks[27].length, 7);
  assert.equal(chunks.flat().length, 277);
});

test('computeScanPercent clamps safely between 0 and 100', () => {
  assert.equal(computeScanPercent(0, 0), 0);
  assert.equal(computeScanPercent(139, 277), 50);
  assert.equal(computeScanPercent(277, 277), 100);
  assert.equal(computeScanPercent(300, 277), 100);
});
