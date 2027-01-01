
import test from 'node:test';
import assert from 'node:assert/strict';
import { OtelScrubLogRecordProcessor, OtelScrubSpanProcessor, ScrubVault } from '../src/index.js';

test('OtelScrubSpanProcessor and OtelScrubLogRecordProcessor scrub gen_ai.* attributes in-place', () => {
  const vault = new ScrubVault({ includeIpAddresses: true });
  const span = {
    attributes: { 'gen_ai.prompt': 'Email alice@example.com from 10.20.30.40' },
    events: [{ name: 'tool', attributes: { secret: 'Bearer supersecrettoken1234567890' } }],
  };
  let exportedSpan: any = null;
  const proc = new OtelScrubSpanProcessor(vault, {
    onEnd: (s) => { exportedSpan = s; },
    shutdown: async () => {},
    forceFlush: async () => {},
  });
  proc.onEnd(span);
  assert.equal(String(exportedSpan.attributes['gen_ai.prompt']).includes('alice@example.com'), false);
  assert.equal(String(exportedSpan.attributes['gen_ai.prompt']).includes('10.20.30.40'), false);

  const logRec = { body: 'SSN 123-45-6789', attributes: { user: 'bob@example.com' } };
  new OtelScrubLogRecordProcessor(vault).onEmit(logRec);
  assert.equal(String(logRec.body).includes('123-45-6789'), false);
});
