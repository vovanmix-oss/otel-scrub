import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import test from 'node:test';
import { OtelScrubSpanProcessor, ScrubVault } from '../src/index.js';

test('scrubValue handles circular references without RangeError and preserves Error/Date/URL/Buffer', () => {
  const vault = new ScrubVault();
  const root: Record<string, unknown> = {
    email: 'alice@local.test',
    created: new Date('2026-01-01T00:00:00Z'),
    endpoint: new URL('http://localhost:8080/u/alice@local.test'),
    raw: Buffer.from('hello'),
    err: new Error('Auth failed for alice@local.test'),
  };
  root.self = root;

  const scrubbed = vault.scrubValue(root);
  assert.equal(scrubbed.self, scrubbed);
  assert.ok(scrubbed.created instanceof Date);
  assert.equal((scrubbed.created as Date).toISOString(), '2026-01-01T00:00:00.000Z');
  assert.ok(Buffer.isBuffer(scrubbed.raw));
  assert.ok(scrubbed.err instanceof Error);
  assert.ok(!(scrubbed.err as Error).message.includes('alice@local.test'));
  assert.match((scrubbed.err as Error).message, /<<PII:EMAIL_1>>/);

  const rehydrated = vault.rehydrateValue(scrubbed);
  assert.equal(rehydrated.self, rehydrated);
  assert.equal((rehydrated.err as Error).message, 'Auth failed for alice@local.test');
});

test('CARD regex runs in linear time on adversarial long digit strings (ReDoS guard)', () => {
  const vault = new ScrubVault();
  const input = '9'.repeat(50_000);
  const start = performance.now();
  const out = vault.scrubText(input);
  const elapsedMs = performance.now() - start;
  assert.equal(out.length, 50_000);
  assert.ok(elapsedMs < 250, `Expected <250ms, took ${elapsedMs.toFixed(1)}ms`);
});

test('OtelScrubSpanProcessor scrubs span.name, span.status.message, and event.name in place', () => {
  const vault = new ScrubVault();
  const proc = new OtelScrubSpanProcessor(vault);
  const span = {
    name: 'GET /users/alice@local.test',
    status: { code: 2, message: 'Failed for alice@local.test' },
    attributes: { 'user.email': 'alice@local.test' },
    events: [{ name: 'notify alice@local.test', attributes: { note: 'contact alice@local.test' } }],
  };
  proc.onEnd(span);
  assert.ok(!span.name.includes('alice@local.test'));
  assert.ok(!span.status.message.includes('alice@local.test'));
  assert.ok(!span.events[0]!.name.includes('alice@local.test'));
});

test('otel-scrub CLI check exits 1 on leak with JSON output and 0 on clean text', () => {
  const cliPath = resolve('dist/cli.js');
  const cleanOut = execFileSync(process.execPath, [cliPath, 'check', '--json'], {
    input: 'hello world clean log',
    encoding: 'utf8',
  });
  assert.equal(JSON.parse(cleanOut).clean, true);

  let exitCode = 0;
  let stdout = '';
  try {
    execFileSync(process.execPath, [cliPath, 'check', '--json'], {
      input: 'contact bob@local.test immediately',
      encoding: 'utf8',
    });
  } catch (err: unknown) {
    const e = err as { status?: number; stdout?: string };
    exitCode = e.status ?? 0;
    stdout = String(e.stdout ?? '');
  }
  assert.equal(exitCode, 1);
  const parsed = JSON.parse(stdout) as { clean: boolean; leakCount: number };
  assert.equal(parsed.clean, false);
  assert.equal(parsed.leakCount, 1);
});
