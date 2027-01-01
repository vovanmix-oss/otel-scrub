import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { ScrubVault, OtelScrubSpanProcessor } from '../dist/index.js';

const vault = new ScrubVault();
const proc = new OtelScrubSpanProcessor(vault);
const t0 = performance.now();

const N = 1000;
for (let i = 0; i < N; i += 1) {
  const span = {
    name: `gen_ai.chat user-${i}@corp.test`,
    attributes: {
      'gen_ai.prompt': `Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abcdefghijklmnop1234567890 key=AIzaSyD1234567890abcdef1234567890abcde1`,
    },
  };
  proc.onEnd(span);
  assert.ok(!span.name.includes('@corp.test'));
  assert.ok(!String(span.attributes['gen_ai.prompt']).includes('AIza'));
}

const env = vault.exportEncrypted();
const restored = ScrubVault.importEncrypted(env, vault.getKey());
assert.equal(restored.size(), vault.size());
console.log(`otel-scrub verify:real OK — ${N} OTel spans scrubbed + AES-256-GCM vault round-trip (${vault.size()} unique entities) in ${(performance.now() - t0).toFixed(2)} ms`);
