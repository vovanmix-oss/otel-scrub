import test from 'node:test';
import assert from 'node:assert/strict';
import { ScrubVault } from '../src/index.js';

test('rejects wrong key length, truncated GCM IV, and truncated auth tag in importEncrypted', () => {
  const v = new ScrubVault();
  v.scrubText('user@example.com');
  const env = v.exportEncrypted();

  assert.throws(() => ScrubVault.importEncrypted(env, Buffer.alloc(16)), /32 bytes/);
  assert.throws(() => ScrubVault.importEncrypted({ ...env, iv: Buffer.alloc(8).toString('base64') }, v.getKey()), /IV length/);
  assert.throws(() => ScrubVault.importEncrypted({ ...env, tag: Buffer.alloc(8).toString('base64') }, v.getKey()), /auth tag length/);
});

test('scrubs newer Anthropic sk-ant-oat01, Google AIza, and Slack xoxb tokens and rehydrates via 1-byte streaming deltas', () => {
  const v = new ScrubVault();
  const raw = 'keys: sk-ant-oat01-AAAAAAAAAAAAAAAAAAAAAAAA and AIzaSyD1234567890abcdef1234567890abcde1 and xoxb-1234567890-abcdef';
  const scrubbed = v.scrubText(raw);
  assert.ok(!scrubbed.includes('sk-ant-'));
  assert.ok(!scrubbed.includes('AIza'));
  assert.ok(!scrubbed.includes('xoxb-'));

  const rehydrator = v.createStreamingRehydrator();
  let restored = '';
  for (const ch of scrubbed) {
    restored += rehydrator.push(ch);
  }
  restored += rehydrator.flush();
  assert.equal(restored, raw);
});
