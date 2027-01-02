import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

export type EntityCategory =
  | 'PRIVATE_KEY'
  | 'API_KEY'
  | 'BEARER'
  | 'JWT'
  | 'EMAIL'
  | 'CARD'
  | 'SSN'
  | 'PHONE'
  | 'IPV4';

export interface ScrubVaultOptions {
  key?: Buffer;
  includeIpAddresses?: boolean;
}

export interface EncryptedVaultEnvelope {
  v: 1;
  alg: 'AES-256-GCM';
  iv: string;
  tag: string;
  ciphertext: string;
}

export function isValidLuhn(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject all-same-digit sequences like 0000000000000000
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function isValidUsSsn(raw: string): boolean {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw);
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

interface PatternSpec {
  category: EntityCategory;
  prefix: 'SECRET' | 'PII';
  regex: RegExp;
  validate?: (match: string) => boolean;
}

const PATTERNS: readonly PatternSpec[] = [
  {
    category: 'PRIVATE_KEY',
    prefix: 'SECRET',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    category: 'API_KEY',
    prefix: 'SECRET',
    regex: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{32,})\b/g,
  },
  {
    category: 'JWT',
    prefix: 'SECRET',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    category: 'BEARER',
    prefix: 'SECRET',
    regex: /\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})\b/gi,
  },
  {
    category: 'EMAIL',
    prefix: 'PII',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
  },
  {
    category: 'SSN',
    prefix: 'PII',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: isValidUsSsn,
  },
  {
    category: 'CARD',
    prefix: 'PII',
    regex: /\b\d(?:[ -]?\d){12,18}\b/g,
    validate: (s) => isValidLuhn(s.trim()),
  },
  {
    category: 'PHONE',
    prefix: 'PII',
    regex: /(?:\+\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g,
  },
];

const IPV4_SPEC: PatternSpec = {
  category: 'IPV4',
  prefix: 'PII',
  regex: /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
};

const PLACEHOLDER_RE = /<<(?:PII|SECRET):[A-Z0-9_]+_\d+>>/g;

export class ScrubVault {
  private readonly key: Buffer;
  private readonly includeIps: boolean;
  private readonly hmacToToken = new Map<string, string>();
  private readonly tokenToRaw = new Map<string, string>();
  private readonly counters = new Map<EntityCategory, number>();

  constructor(options: ScrubVaultOptions = {}) {
    if (options.key && options.key.length !== 32) {
      throw new Error('ScrubVault key must be exactly 32 bytes for AES-256-GCM.');
    }
    this.key = options.key ? Buffer.from(options.key) : randomBytes(32);
    this.includeIps = options.includeIpAddresses ?? false;
  }

  getKey(): Buffer {
    return Buffer.from(this.key);
  }

  size(): number {
    return this.tokenToRaw.size;
  }

  private getOrAssignToken(prefix: 'SECRET' | 'PII', category: EntityCategory, rawValue: string): string {
    const digest = createHmac('sha256', this.key).update(`${category}\0${rawValue}`, 'utf8').digest('hex');
    const existing = this.hmacToToken.get(digest);
    if (existing) return existing;

    const nextIdx = (this.counters.get(category) ?? 0) + 1;
    this.counters.set(category, nextIdx);
    const token = `<<${prefix}:${category}_${nextIdx}>>`;
    this.hmacToToken.set(digest, token);
    this.tokenToRaw.set(token, rawValue);
    return token;
  }

  scrubText(input: string): string {
    if (!input) return input;
    const specs = this.includeIps ? [...PATTERNS, IPV4_SPEC] : PATTERNS;
    let out = input;

    for (const spec of specs) {
      spec.regex.lastIndex = 0;
      out = out.replace(spec.regex, (matched) => {
        // Do not double-scrub inside an existing placeholder
        if (matched.startsWith('<<') && matched.endsWith('>>')) return matched;
        if (spec.validate && !spec.validate(matched)) return matched;
        return this.getOrAssignToken(spec.prefix, spec.category, matched);
      });
    }
    return out;
  }

  rehydrateText(scrubbed: string): string {
    if (!scrubbed || !scrubbed.includes('<<')) return scrubbed;
    return scrubbed.replace(PLACEHOLDER_RE, (tok) => this.tokenToRaw.get(tok) ?? tok);
  }

  private transformValue<T>(value: T, mode: 'scrub' | 'rehydrate', seen: WeakMap<object, unknown>): T {
    if (typeof value === 'string') {
      return (mode === 'scrub' ? this.scrubText(value) : this.rehydrateText(value)) as unknown as T;
    }
    if (value === null || typeof value !== 'object') {
      return value;
    }
    if (seen.has(value as object)) {
      return seen.get(value as object) as T;
    }
    if (value instanceof Date) {
      return new Date(value.getTime()) as unknown as T;
    }
    if (value instanceof RegExp) {
      return new RegExp(value.source, value.flags) as unknown as T;
    }
    if (value instanceof URL) {
      const nextUrl = mode === 'scrub' ? this.scrubText(value.toString()) : this.rehydrateText(value.toString());
      try {
        return new URL(nextUrl) as unknown as T;
      } catch {
        return nextUrl as unknown as T;
      }
    }
    if (Buffer.isBuffer(value)) {
      return Buffer.from(value) as unknown as T;
    }
    if (ArrayBuffer.isView(value)) {
      return value;
    }
    if (value instanceof Error) {
      const cloned = new Error(mode === 'scrub' ? this.scrubText(value.message) : this.rehydrateText(value.message));
      cloned.name = value.name;
      if (typeof value.stack === 'string') {
        cloned.stack = mode === 'scrub' ? this.scrubText(value.stack) : this.rehydrateText(value.stack);
      }
      seen.set(value, cloned);
      for (const [k, v] of Object.entries(value as unknown as Record<string, unknown>)) {
        (cloned as unknown as Record<string, unknown>)[k] = this.transformValue(v, mode, seen);
      }
      return cloned as unknown as T;
    }
    if (Array.isArray(value)) {
      const arr: unknown[] = [];
      seen.set(value, arr);
      for (const item of value) {
        arr.push(this.transformValue(item, mode, seen));
      }
      return arr as unknown as T;
    }
    const copy: Record<string, unknown> = {};
    seen.set(value as object, copy);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      copy[k] = this.transformValue(v, mode, seen);
    }
    return copy as T;
  }

  scrubValue<T>(value: T): T {
    return this.transformValue(value, 'scrub', new WeakMap());
  }

  rehydrateValue<T>(value: T): T {
    return this.transformValue(value, 'rehydrate', new WeakMap());
  }

  scanText(input: string): Array<{ category: EntityCategory; prefix: 'SECRET' | 'PII'; placeholder: string; count: number }> {
    const scrubbed = this.scrubText(input);
    const counts = new Map<string, number>();
    PLACEHOLDER_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PLACEHOLDER_RE.exec(scrubbed)) !== null) {
      counts.set(m[0], (counts.get(m[0]) ?? 0) + 1);
    }
    const findings: Array<{ category: EntityCategory; prefix: 'SECRET' | 'PII'; placeholder: string; count: number }> = [];
    for (const [placeholder, count] of counts) {
      const parsed = /^<<(SECRET|PII):([A-Z0-9_]+)_\d+>>$/.exec(placeholder);
      if (parsed) {
        findings.push({
          prefix: parsed[1] as 'SECRET' | 'PII',
          category: parsed[2] as EntityCategory,
          placeholder,
          count,
        });
      }
    }
    return findings;
  }

  exportEncrypted(): EncryptedVaultEnvelope {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const payload = JSON.stringify({
      entries: Array.from(this.tokenToRaw.entries()),
      counters: Array.from(this.counters.entries()),
    });
    const enc = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      v: 1,
      alg: 'AES-256-GCM',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: enc.toString('base64'),
    };
  }

  static importEncrypted(envelope: EncryptedVaultEnvelope, key: Buffer, options?: Omit<ScrubVaultOptions, 'key'>): ScrubVault {
    if (envelope.v !== 1 || envelope.alg !== 'AES-256-GCM') {
      throw new Error('Unsupported vault envelope version or algorithm.');
    }
    if (key.length !== 32) {
      throw new Error('ScrubVault key must be exactly 32 bytes for AES-256-GCM.');
    }
    const b64Re = /^[A-Za-z0-9+/]*={0,2}$/;
    if (
      typeof envelope.iv !== 'string' || !b64Re.test(envelope.iv) ||
      typeof envelope.tag !== 'string' || !b64Re.test(envelope.tag) ||
      typeof envelope.ciphertext !== 'string' || !b64Re.test(envelope.ciphertext)
    ) {
      throw new Error('Invalid base64 encoding in vault envelope.');
    }
    const iv = Buffer.from(envelope.iv, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    if (iv.length !== 12) {
      throw new Error(`Invalid AES-256-GCM IV length: expected 12 bytes, got ${iv.length}.`);
    }
    if (tag.length !== 16) {
      throw new Error(`Invalid AES-256-GCM auth tag length: expected 16 bytes, got ${tag.length}.`);
    }
    const ct = Buffer.from(envelope.ciphertext, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(json) as {
      entries: [string, string][];
      counters: [EntityCategory, number][];
    };
    if (!parsed || !Array.isArray(parsed.entries) || !Array.isArray(parsed.counters)) {
      throw new Error('Invalid decrypted vault payload structure.');
    }

    const vault = new ScrubVault({ ...options, key });
    for (const [cat, cnt] of parsed.counters) {
      vault.counters.set(cat, cnt);
    }
    for (const [tok, raw] of parsed.entries) {
      vault.tokenToRaw.set(tok, raw);
      const m = /^<<(?:PII|SECRET):([A-Z0-9_]+)_\d+>>$/.exec(tok);
      if (m) {
        const digest = createHmac('sha256', key).update(`${m[1]}\0${raw}`, 'utf8').digest('hex');
        vault.hmacToToken.set(digest, tok);
      }
    }
    return vault;
  }

  createStreamingRehydrator(): StreamingRehydrator {
    return new StreamingRehydrator(this);
  }
}

/**
 * Buffers partial `<<...>>` placeholder prefixes across arbitrary LLM SSE token chunks
 * (even 1-character deltas) so rehydrated secrets/PII never split across chunk boundaries.
 */
export class StreamingRehydrator {
  private readonly vault: ScrubVault;
  private buffer = '';
  private static readonly MAX_TOKEN_LEN = 48;

  constructor(vault: ScrubVault) {
    this.vault = vault;
  }

  push(chunk: string): string {
    this.buffer += chunk;
    let emitted = '';

    while (this.buffer.length > 0) {
      const openIdx = this.buffer.indexOf('<');
      if (openIdx === -1) {
        emitted += this.buffer;
        this.buffer = '';
        break;
      }
      if (openIdx > 0) {
        emitted += this.buffer.slice(0, openIdx);
        this.buffer = this.buffer.slice(openIdx);
      }
      // this.buffer starts with '<'
      if (this.buffer.length === 1) {
        // Could become '<<'; hold 1 char until next chunk
        break;
      }
      if (!this.buffer.startsWith('<<')) {
        emitted += '<';
        this.buffer = this.buffer.slice(1);
        continue;
      }
      const closeIdx = this.buffer.indexOf('>>', 2);
      if (closeIdx === -1) {
        if (this.buffer.length > StreamingRehydrator.MAX_TOKEN_LEN) {
          // Not a valid placeholder; flush leading '<<'
          emitted += '<<';
          this.buffer = this.buffer.slice(2);
          continue;
        }
        // Wait for rest of placeholder in future chunks
        break;
      }
      const candidate = this.buffer.slice(0, closeIdx + 2);
      emitted += this.vault.rehydrateText(candidate);
      this.buffer = this.buffer.slice(closeIdx + 2);
    }
    return emitted;
  }

  flush(): string {
    const rem = this.vault.rehydrateText(this.buffer);
    this.buffer = '';
    return rem;
  }
}

export interface MutableOtelSpanLike {
  name?: string;
  status?: { code?: number; message?: string };
  attributes?: Record<string, unknown>;
  events?: Array<{ name?: string; attributes?: Record<string, unknown> }>;
}

export interface OtelSpanProcessorDelegate {
  onStart?: (span: MutableOtelSpanLike, parentContext?: unknown) => void;
  onEnd: (span: MutableOtelSpanLike) => void;
  shutdown: () => Promise<void>;
  forceFlush: () => Promise<void>;
}

export class OtelScrubSpanProcessor {
  private readonly vault: ScrubVault;
  private readonly delegate?: OtelSpanProcessorDelegate;

  constructor(vault: ScrubVault, delegate?: OtelSpanProcessorDelegate) {
    this.vault = vault;
    this.delegate = delegate;
  }

  onStart(span: MutableOtelSpanLike, parentContext?: unknown): void {
    this.scrubSpanInPlace(span);
    this.delegate?.onStart?.(span, parentContext);
  }

  onEnd(span: MutableOtelSpanLike): void {
    this.scrubSpanInPlace(span);
    this.delegate?.onEnd(span);
  }

  private scrubSpanInPlace(span: MutableOtelSpanLike): void {
    if (typeof span.name === 'string') {
      span.name = this.vault.scrubText(span.name);
    }
    if (span.status && typeof span.status.message === 'string') {
      span.status.message = this.vault.scrubText(span.status.message);
    }
    if (span.attributes && typeof span.attributes === 'object') {
      for (const [k, v] of Object.entries(span.attributes)) {
        span.attributes[k] = this.vault.scrubValue(v);
      }
    }
    if (Array.isArray(span.events)) {
      for (const ev of span.events) {
        if (typeof ev.name === 'string') {
          ev.name = this.vault.scrubText(ev.name);
        }
        if (ev.attributes && typeof ev.attributes === 'object') {
          for (const [k, v] of Object.entries(ev.attributes)) {
            ev.attributes[k] = this.vault.scrubValue(v);
          }
        }
      }
    }
  }

  async shutdown(): Promise<void> {
    await this.delegate?.shutdown();
  }

  async forceFlush(): Promise<void> {
    await this.delegate?.forceFlush();
  }
}

export interface MutableOtelLogRecordLike {
  body?: unknown;
  attributes?: Record<string, unknown>;
}

export interface OtelLogProcessorDelegate {
  onEmit: (logRecord: MutableOtelLogRecordLike, context?: unknown) => void;
  shutdown: () => Promise<void>;
  forceFlush: () => Promise<void>;
}

export class OtelScrubLogRecordProcessor {
  private readonly vault: ScrubVault;
  private readonly delegate?: OtelLogProcessorDelegate;

  constructor(vault: ScrubVault, delegate?: OtelLogProcessorDelegate) {
    this.vault = vault;
    this.delegate = delegate;
  }

  onEmit(logRecord: MutableOtelLogRecordLike, context?: unknown): void {
    if (logRecord.body !== undefined) {
      logRecord.body = this.vault.scrubValue(logRecord.body);
    }
    if (logRecord.attributes && typeof logRecord.attributes === 'object') {
      for (const [k, v] of Object.entries(logRecord.attributes)) {
        logRecord.attributes[k] = this.vault.scrubValue(v);
      }
    }
    this.delegate?.onEmit(logRecord, context);
  }

  async shutdown(): Promise<void> {
    await this.delegate?.shutdown();
  }

  async forceFlush(): Promise<void> {
    await this.delegate?.forceFlush();
  }
}
