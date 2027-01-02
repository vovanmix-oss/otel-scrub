import assert from 'node:assert/strict';
import { ScrubVault, OtelScrubSpanProcessor, OtelScrubLogRecordProcessor, isValidLuhn, isValidUsSsn } from '../dist/index.js';

const cases = [
  ['empty', '', false],
  ['plain-prose', 'Hello world, nothing sensitive here.', false],
  ['email-basic', 'Contact alice@example.com for details', true],
  ['email-plus-tag', 'Send to bob+billing@sub.company.co.uk please', true],
  ['email-coref', 'a@b.io and a@b.io again', true],
  ['openai-proj-key', 'key=' + 'sk-proj-' + 'abcdefghijklmnopqrstuvwxyz123456', true],
  ['anthropic-key', 'key=' + 'sk-ant-' + 'api03-abcdefghijklmnopqrstuvwxyz123456', true],
  ['github-pat', 'token=' + 'github_pat_' + '1234567890abcdefghijklmnopqrstuvwxyz', true],
  ['github-ghp', 'token=' + 'ghp_' + '1234567890abcdefghijklmnop', true],
  ['aws-akia', 'AKIA' + 'IOSFODNN7EXAMPLE', true],
  ['google-aiza', 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuv', true],
  ['stripe-live', 'sk_' + 'live_' + '1234567890abcdefghijklmnop', true],
  ['slack-bot', 'xoxb-' + '1234567890-abcdefghij', true],
  ['npm-token', 'npm_' + '1234567890abcdefghijklmnop', true],
  ['pypi-token', 'pypi-' + 'abcdefghijklmnopqrstuvwxyz0123456789', true],
  ['bearer-header', 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9_abcdef12345', true],
  ['basic-auth-header', 'Authorization: Basic dXNlcjpzZWNyZXRwYXNzMTIz', true],
  ['jwt-token', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', true],
  ['pem-rsa', '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----', true],
  ['pem-ec', '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----', true],
  ['pem-openssh', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----', true],
  ['valid-ssn', 'SSN is 123-45-6789.', true],
  ['invalid-ssn-000', 'SSN is 000-45-6789.', false],
  ['invalid-ssn-666', 'SSN is 666-45-6789.', false],
  ['invalid-ssn-900', 'SSN is 900-45-6789.', false],
  ['invalid-ssn-grp0', 'SSN is 123-00-6789.', false],
  ['invalid-ssn-ser0', 'SSN is 123-45-0000.', false],
  ['valid-visa-luhn', 'Card 4532015112830366 charged', true],
  ['valid-visa-spaced', 'Card 4532 0151 1283 0366 charged', true],
  ['valid-amex-dashed', 'Card 3782-822463-10005 charged', true],
  ['invalid-card-luhn', 'Order 4532015112830367 shipped', false],
  ['invalid-card-zeros', 'ID 0000000000000000', false],
  ['phone-us', 'Call (415) 555-0199 now', true],
  ['phone-intl', 'Call +1 415-555-0199 now', true],
  ['ipv4-ignored-default', 'Host 192.168.1.42 ready', false],
  ['mixed-prompt', 'User alice@example.com card 4532015112830366 token sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456', true],
];

let passed = 0;
for (const [name, input, expectScrub] of cases) {
  const v = new ScrubVault();
  const out = v.scrubText(input);
  if (expectScrub) {
    assert.notEqual(out, input, `Expected scrubbing for ${name}`);
    assert.equal(v.rehydrateText(out), input, `Round-trip failed for ${name}`);
    assert.equal(v.scrubText(out), out, `Idempotence failed for ${name}`);
  } else {
    assert.equal(out, input, `Unexpected scrubbing for ${name}`);
  }
  passed += 1;
}

// 37: IPv4 enabled
const ipv = new ScrubVault({ includeIpAddresses: true });
const ipIn = 'Server 10.0.0.1 -> 203.0.113.5';
const ipOut = ipv.scrubText(ipIn);
assert.notEqual(ipOut, ipIn);
assert.equal(ipv.rehydrateText(ipOut), ipIn);
passed += 1;

// 38: 1-char streaming rehydration + span/log processors
const sv = new ScrubVault();
const raw = 'Email alice@example.com and Basic dXNlcjpzZWNyZXRwYXNzMTIz!';
const scrubbed = sv.scrubText(raw);
const r = sv.createStreamingRehydrator();
let rebuilt = '';
for (const ch of scrubbed) rebuilt += r.push(ch);
rebuilt += r.flush();
assert.equal(rebuilt, raw);
const sp = new OtelScrubSpanProcessor(sv);
const span = { name: 'call alice@example.com', status: { message: 'err alice@example.com' }, attributes: { u: 'alice@example.com' }, events: [{ name: 'ev alice@example.com', attributes: { x: raw } }] };
sp.onEnd(span);
assert.ok(!span.name.includes('alice@example.com'));
const lp = new OtelScrubLogRecordProcessor(sv);
const rec = { body: raw, attributes: { auth: 'Basic dXNlcjpzZWNyZXRwYXNzMTIz' } };
lp.onEmit(rec);
assert.ok(!String(rec.body).includes('alice@example.com'));
passed += 1;

assert.equal(isValidLuhn('4532015112830366'), true);
assert.equal(isValidUsSsn('123-45-6789'), true);
console.log(JSON.stringify({ corpus: 'otel-scrub', scenarios: cases.length + 2, passed }, null, 2));
