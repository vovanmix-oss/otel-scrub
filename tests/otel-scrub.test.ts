import assert from 'node:assert/strict';
import test from 'node:test';
import { ScrubVault, isValidLuhn, isValidUsSsn } from '../src/index.js';

test('deterministic co-reference scrubbing, Luhn/SSN false-positive rejection, AES-256-GCM vault roundtrip, and 1-char SSE streaming rehydration', () => {
  assert.equal(isValidLuhn('4532 0151 1283 0366'), true);
  assert.equal(isValidLuhn('1234 5678 1234 5678'), false); // Non-Luhn 16-digit ID must NOT false-trigger!
  assert.equal(isValidUsSsn('123-45-6789'), true);
  assert.equal(isValidUsSsn('666-45-6789'), false);

  const vault = new ScrubVault();
  const span = {
    'gen_ai.system': 'anthropic',
    'gen_ai.prompt':
      'Charge card 4532-0151-1283-0366 (not order 1234-5678-1234-5678) for alice@example.com using sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345 and confirm to alice@example.com.',
  };

  const scrubbed = vault.scrubValue(span);
  assert.equal(scrubbed['gen_ai.prompt'].includes('alice@example.com'), false);
  assert.equal(scrubbed['gen_ai.prompt'].includes('4532-0151-1283-0366'), false);
  assert.equal(scrubbed['gen_ai.prompt'].includes('sk-ant-api03-'), false);
  // Non-Luhn order ID preserved intact!
  assert.equal(scrubbed['gen_ai.prompt'].includes('1234-5678-1234-5678'), true);
  // Co-reference: both occurrences of alice@example.com map to <<PII:EMAIL_1>>
  assert.equal(scrubbed['gen_ai.prompt'].split('<<PII:EMAIL_1>>').length - 1, 2);

  // Export encrypted AES-256-GCM envelope and restore into fresh instance (plus cross-check tamper rejection!)
  const env = vault.exportEncrypted();
  const restored = ScrubVault.importEncrypted(env, vault.getKey());
  assert.deepEqual(restored.rehydrateValue(scrubbed), span);

  const tampered = { ...env, tag: Buffer.alloc(16, 7).toString('base64') };
  assert.throws(() => ScrubVault.importEncrypted(tampered, vault.getKey()));

  // Stream LLM response character-by-character across token boundaries
  const llmReply = 'Receipt sent to <<PII:EMAIL_1>> for card <<PII:CARD_1>> (<3 thanks)!';
  const stream = restored.createStreamingRehydrator();
  let output = '';
  for (const ch of llmReply) {
    output += stream.push(ch);
  }
  output += stream.flush();
  assert.equal(output, 'Receipt sent to alice@example.com for card 4532-0151-1283-0366 (<3 thanks)!');
});
