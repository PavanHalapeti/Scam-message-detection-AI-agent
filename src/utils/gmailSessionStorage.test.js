import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearApiSessionId,
  clearGmailTabSession,
  patchGmailTabSession,
  readApiSessionId,
  readGmailTabSession,
  writeApiSessionId,
  writeGmailTabSession,
} from './gmailSessionStorage.js';

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
  };
}

test('writeGmailTabSession and readGmailTabSession preserve non-expired token across refresh', () => {
  const storage = createMemoryStorage();
  const now = 1_700_000_000_000;
  writeGmailTabSession(
    { accessToken: 'ya29.test_access_token_123456', email: 'user@gmail.com', monitoringActive: true },
    storage,
    now
  );

  const restored = readGmailTabSession(storage, now + 60_000);
  assert.ok(restored);
  assert.equal(restored.accessToken, 'ya29.test_access_token_123456');
  assert.equal(restored.email, 'user@gmail.com');
  assert.equal(restored.monitoringActive, true);
});

test('readGmailTabSession purges expired token automatically', () => {
  const storage = createMemoryStorage();
  const now = 1_700_000_000_000;
  writeGmailTabSession(
    { accessToken: 'ya29.test_access_token_123456', expiresAt: now + 1000 },
    storage,
    now
  );

  const expired = readGmailTabSession(storage, now + 5000);
  assert.equal(expired, null);
  assert.equal(readGmailTabSession(storage, now), null);
});

test('patchGmailTabSession updates monitoringActive and clearGmailTabSession wipes state', () => {
  const storage = createMemoryStorage();
  const now = 1_700_000_000_000;
  writeGmailTabSession({ accessToken: 'ya29.test_access_token_abcdef', monitoringActive: false }, storage, now);
  const patched = patchGmailTabSession({ monitoringActive: true }, storage, now + 500);
  assert.equal(patched.monitoringActive, true);
  assert.equal(patched.accessToken, 'ya29.test_access_token_abcdef');

  clearGmailTabSession(storage);
  assert.equal(readGmailTabSession(storage, now + 500), null);
});

test('API session ID helpers read, write, and clear cleanly', () => {
  const storage = createMemoryStorage();
  const sid = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6';
  writeApiSessionId(sid, storage);
  assert.equal(readApiSessionId(storage), sid);
  clearApiSessionId(storage);
  assert.equal(readApiSessionId(storage), null);
});
