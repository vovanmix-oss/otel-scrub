import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { ScrubVault, OtelScrubSpanProcessor, OtelScrubLogRecordProcessor } from '../src/index.js';

describe('otel-scrub v0.3 hardening', () => {
  it('scrubs Basic auth credentials and preserves idempotence & round-trip', () => {
    const v = new ScrubVault();
    const input = 'Authorization: Basic dXNlcjpzZWNyZXRwYXNzMTIz';
    const out = v.scrubText(input);
    assert.notEqual(out, input);
    assert.ok(!out.includes('dXNlcjpzZWNyZXRwYXNzMTIz'));
    assert.equal(v.scrubText(out), out);
    assert.equal(v.rehydrateText(out), input);
  });

  it('rejects malformed base64 and invalid envelope structures in importEncrypted', () => {
    const key = randomBytes(32);
    assert.throws(() => ScrubVault.importEncrypted({ v: 1, alg: 'AES-256-GCM', iv: '!!!', tag: '!!!', ciphertext: '!!!' }, key), /base64/i);
    assert.throws(() => ScrubVault.importEncrypted({ v: 2 as unknown as 1, alg: 'AES-256-GCM', iv: '', tag: '', ciphertext: '' }, key), /Unsupported/);
    assert.throws(() => ScrubVault.importEncrypted({ v: 1, alg: 'AES-256-GCM', iv: '', tag: '', ciphertext: '' }, Buffer.alloc(16)), /32 bytes/);
    assert.throws(() => ScrubVault.importEncrypted({ v: 1, alg: 'AES-256-GCM', iv: Buffer.alloc(4).toString('base64'), tag: Buffer.alloc(16).toString('base64'), ciphertext: '' }, key), /IV length/);
    assert.throws(() => ScrubVault.importEncrypted({ v: 1, alg: 'AES-256-GCM', iv: Buffer.alloc(12).toString('base64'), tag: Buffer.alloc(4).toString('base64'), ciphertext: '' }, key), /auth tag length/);
  });

  it('handles CLI --json error output on missing file with exit code 2', () => {
    const cp = spawnSync(process.execPath, ['dist/cli.js', 'scan', '/nonexistent-otel-scrub-file.txt', '--json'], { encoding: 'utf8' });
    assert.equal(cp.status, 2);
    const parsed = JSON.parse(cp.stdout) as { error: string; exitCode: number };
    assert.equal(parsed.exitCode, 2);
    assert.ok(parsed.error.length > 0);
  });

  it('handles circular structures, Dates, RegExps, URLs, Buffers, and Errors in scrubValue/rehydrateValue', () => {
    const v = new ScrubVault();
    const obj: Record<string, unknown> = {
      email: 'alice@example.com',
      d: new Date('2026-01-01T00:00:00.000Z'),
      r: /foo/gi,
      u: new URL('https://example.com/?user=alice@example.com'),
      b: Buffer.from('abc'),
      e: new Error('boom alice@example.com'),
      arr: ['alice@example.com'],
    };
    obj.self = obj;
    const scrubbed = v.scrubValue(obj);
    assert.equal(scrubbed.self, scrubbed);
    assert.ok(!String(scrubbed.email).includes('alice@example.com'));
    assert.ok(!(scrubbed.e as Error).message.includes('alice@example.com'));
    const restored = v.rehydrateValue(scrubbed);
    assert.equal(restored.email, 'alice@example.com');
  });

  it('delegates shutdown and forceFlush in span and log processors', async () => {
    const v = new ScrubVault();
    const calls: string[] = [];
    const sp = new OtelScrubSpanProcessor(v, {
      onStart: () => calls.push('s-start'),
      onEnd: () => calls.push('s-end'),
      shutdown: async () => { calls.push('s-shut'); },
      forceFlush: async () => { calls.push('s-flush'); },
    });
    sp.onStart({ name: 'alice@example.com' });
    sp.onEnd({ name: 'alice@example.com' });
    await sp.forceFlush();
    await sp.shutdown();

    const lp = new OtelScrubLogRecordProcessor(v, {
      onEmit: () => calls.push('l-emit'),
      shutdown: async () => { calls.push('l-shut'); },
      forceFlush: async () => { calls.push('l-flush'); },
    });
    lp.onEmit({ body: 'alice@example.com', attributes: { a: 'bob@example.com' } });
    await lp.forceFlush();
    await lp.shutdown();
    assert.deepEqual(calls, ['s-start', 's-end', 's-flush', 's-shut', 'l-emit', 'l-flush', 'l-shut']);
  });
});
