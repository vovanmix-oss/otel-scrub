#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { ScrubVault } from './index.js';

function printHelp(): void {
  process.stdout.write(
    [
      'otel-scrub — Zero-dependency deterministic PII & secret scrubber CLI',
      '',
      'Usage:',
      '  otel-scrub scrub [file] [--json] [--include-ips]',
      '  otel-scrub scan  [file] [--json] [--include-ips]',
      '  otel-scrub check [file] [--json] [--include-ips]   (exits 1 if leaks found)',
      '',
      'Reads from [file] or stdin when omitted.',
      'Exit codes: 0 = clean/ok, 1 = leaks detected (check mode), 2 = usage/runtime error.',
    ].join('\n') + '\n',
  );
}

function readInput(fileArg?: string): string {
  if (fileArg && fileArg !== '-') {
    return readFileSync(fileArg, 'utf8');
  }
  return readFileSync(0, 'utf8');
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  const cmd = args[0]!;
  if (cmd !== 'scrub' && cmd !== 'scan' && cmd !== 'check') {
    process.stderr.write(`Unknown command: ${cmd}\n`);
    process.exit(2);
  }

  let jsonMode = false;
  let includeIps = false;
  let fileArg: string | undefined;

  for (let i = 1; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === '--json') jsonMode = true;
    else if (a === '--include-ips') includeIps = true;
    else if (!a.startsWith('-') || a === '-') fileArg = a;
    else {
      process.stderr.write(`Unknown option: ${a}\n`);
      process.exit(2);
    }
  }

  const input = readInput(fileArg);
  const vault = new ScrubVault({ includeIpAddresses: includeIps });
  const scrubbed = vault.scrubText(input);
  const findings = vault.scanText(input);

  if (cmd === 'scrub') {
    if (jsonMode) {
      process.stdout.write(JSON.stringify({ scrubbed, findings, count: findings.length }, null, 2) + '\n');
    } else {
      process.stdout.write(scrubbed);
    }
    process.exit(0);
  }

  const result = {
    clean: findings.length === 0,
    leakCount: findings.reduce((acc, f) => acc + f.count, 0),
    uniqueSecretsOrPii: findings.length,
    findings,
  };

  if (jsonMode) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else if (findings.length === 0) {
    process.stdout.write('clean: 0 leaks detected\n');
  } else {
    for (const f of findings) {
      process.stdout.write(`${f.prefix}:${f.category} ${f.placeholder} (x${f.count})\n`);
    }
  }

  if (cmd === 'check' && findings.length > 0) {
    process.exit(1);
  }
  process.exit(0);
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify({ error: message, exitCode: 2 }, null, 2) + '\n');
  } else {
    process.stderr.write(`otel-scrub error: ${message}\n`);
  }
  process.exit(2);
}
