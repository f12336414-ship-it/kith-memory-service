import { createHash } from 'node:crypto';

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    if (record[key] !== undefined) sorted[key] = canonicalize(record[key]);
  }
  return sorted;
}

export function stableStringify(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

const CJK_RUN_RE = /[\u3400-\u9fff\uf900-\ufaff]+/g;
const ASCII_TOKEN_RE = /[a-z0-9][a-z0-9_-]*/gi;

function extractCjkTokens(run: string, out: Set<string>, includeUnigrams: boolean): void {
  const chars = Array.from(run);
  if (includeUnigrams || chars.length === 1) {
    for (const ch of chars) out.add(ch);
  }
  for (let i = 0; i < chars.length - 1; i += 1) {
    out.add(chars[i] + chars[i + 1]);
  }
}

export function tokenizeForFts(text: string, maxTokens = 4096): string {
  if (!text) return '';
  const tokens = new Set<string>();
  const lower = text.toLowerCase();
  for (const match of lower.matchAll(ASCII_TOKEN_RE)) {
    if (tokens.size >= maxTokens) break;
    tokens.add(match[0]);
  }
  for (const match of lower.matchAll(CJK_RUN_RE)) {
    if (tokens.size >= maxTokens) break;
    extractCjkTokens(match[0], tokens, true);
  }
  return [...tokens].slice(0, maxTokens).join(' ');
}

function quoteFtsToken(token: string): string {
  return `"${token.replace(/"/g, '""')}"`;
}

export function buildFtsMatchQuery(rawQuery: string): string {
  const trimmed = rawQuery.trim();
  if (!trimmed) return '';
  const terms = trimmed.split(/[\s,，、。；;：:?!？！/\\|]+/).filter(Boolean);
  const groups: string[] = [];

  for (const term of terms) {
    const tokens = new Set<string>();
    const lower = term.toLowerCase();
    for (const match of lower.matchAll(ASCII_TOKEN_RE)) {
      tokens.add(match[0]);
    }
    for (const match of lower.matchAll(CJK_RUN_RE)) {
      extractCjkTokens(match[0], tokens, false);
    }
    if (tokens.size > 0) {
      groups.push([...tokens].slice(0, 12).map(quoteFtsToken).join(' AND '));
    }
  }
  return groups.join(' AND ');
}

export function buildFtsOrQuery(rawQuery: string): string {
  const trimmed = rawQuery.trim();
  if (!trimmed) return '';
  const terms = trimmed.split(/[\s,，、。；;：:?!？！/\\|]+/).filter(Boolean);
  const tokens = new Set<string>();
  for (const term of terms) {
    const lower = term.toLowerCase();
    for (const match of lower.matchAll(ASCII_TOKEN_RE)) tokens.add(match[0]);
    for (const match of lower.matchAll(CJK_RUN_RE)) extractCjkTokens(match[0], tokens, false);
  }
  return [...tokens].slice(0, 16).map(quoteFtsToken).join(' OR ');
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function matchesExactQueryTerms(text: string, rawQuery: string): boolean {
  const trimmed = rawQuery.trim();
  if (!trimmed) return true;
  const lowerText = text.toLowerCase();
  const terms = trimmed.split(/[\s,，、。；;：:?!？！/\\|]+/).filter(Boolean);
  for (const term of terms) {
    const lowerTerm = term.toLowerCase();
    for (const match of lowerTerm.matchAll(CJK_RUN_RE)) {
      if (!lowerText.includes(match[0])) return false;
    }
    for (const match of lowerTerm.matchAll(ASCII_TOKEN_RE)) {
      const re = new RegExp(`(?:^|[^a-z0-9_])${escapeRegExp(match[0])}(?:$|[^a-z0-9_])`, 'i');
      if (!re.test(lowerText)) return false;
    }
  }
  return true;
}

const EN_STOP_WORDS = new Set([
  'what', 'which', 'when', 'where', 'why', 'how', 'does', 'did', 'do',
  'is', 'are', 'was', 'were', 'the', 'a', 'an', 'for', 'to', 'of', 'in',
  'on', 'with', 'about', 'my', 'our', 'your', 'please', 'tell', 'me',
  'explain', 'briefly', 'use', 'used', 'and', 'or',
]);

const ZH_STOP_PHRASE_RE = /(?:简要说明原因|简要说明|说明原因|什么要求|有什么|是什么|为什么|怎么|如何|哪些|哪个|哪天|哪里|是否|有没有|告诉我|请告诉|帮我|一下|目前|现在|我们|你们|我的|你的|关于|以及|或者|还有|要求|明确|分别|具体|什么|怎样|怎么样|哪件|多少|提到的|谈到的|讨论的|说的|聊的|问的|写的|讲的|那个|那次|当时|之前)/g;
const ZH_PARTICLE_RE = /[的了呢吗啊吧把被给和与在是有用做我你他它这那个些]/g;

function countCjkChars(raw: string): number {
  return (raw.match(CJK_RUN_RE) ?? []).reduce((sum, r) => sum + Array.from(r).length, 0);
}

export function shouldTryRelaxedFtsFallback(rawQuery: string): boolean {
  if (isNaturalLanguageQuery(rawQuery)) return true;
  const trimmed = rawQuery.trim();
  const origCjk = countCjkChars(trimmed);
  if (origCjk < 3) return false;
  const cleaned = trimmed.toLowerCase().replace(ZH_STOP_PHRASE_RE, ' ').replace(ZH_PARTICLE_RE, ' ');
  return countCjkChars(cleaned) < origCjk && extractRelaxedQueryTokens(trimmed).length > 0;
}

export function isNaturalLanguageQuery(rawQuery: string): boolean {
  const trimmed = rawQuery.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  const cjkRuns = lower.match(CJK_RUN_RE) ?? [];
  const cjkChars = cjkRuns.reduce((sum, r) => sum + Array.from(r).length, 0);
  const asciiTokens = lower.match(ASCII_TOKEN_RE) ?? [];
  const terms = trimmed.split(/[\s,，、。；;：:?!？！/\\|]+/).filter(Boolean);
  if (cjkChars >= 8) return true;
  if (cjkChars + asciiTokens.length * 3 >= 10 && (/[？?，,。！!]/.test(trimmed) || terms.length >= 3 || asciiTokens.length >= 4)) {
    return true;
  }
  return false;
}

export function extractRelaxedQueryTokens(rawQuery: string): string[] {
  const trimmed = rawQuery.trim();
  if (!trimmed) return [];
  const cleaned = trimmed
    .toLowerCase()
    .replace(ZH_STOP_PHRASE_RE, ' ')
    .replace(ZH_PARTICLE_RE, ' ');
  const tokens = new Set<string>();
  const parts = cleaned.split(/[\s,，、。；;：:?!？！/\\|（）()「」『』“”"']+/).filter(Boolean);
  for (const part of parts) {
    for (const match of part.matchAll(ASCII_TOKEN_RE)) {
      const tok = match[0];
      if (tok.length < 2 || EN_STOP_WORDS.has(tok)) continue;
      tokens.add(tok);
    }
    for (const match of part.matchAll(CJK_RUN_RE)) {
      if (Array.from(match[0]).length < 2) continue;
      extractCjkTokens(match[0], tokens, false);
    }
  }
  return [...tokens].slice(0, 24);
}

export function buildFtsRelaxedOrQuery(tokens: readonly string[]): string {
  return tokens.slice(0, 20).map(quoteFtsToken).join(' OR ');
}

export function matchesRelaxedQueryTokens(text: string, tokens: readonly string[], minHits: number): boolean {
  if (tokens.length === 0) return false;
  const lowerText = text.toLowerCase();
  let hits = 0;
  for (const tok of tokens) {
    if (/^[a-z0-9]/.test(tok)) {
      const re = new RegExp(`(?:^|[^a-z0-9_])${escapeRegExp(tok)}(?:$|[^a-z0-9_])`, 'i');
      if (re.test(lowerText)) hits += 1;
    } else if (lowerText.includes(tok)) {
      hits += 1;
    }
    if (hits >= minHits) return true;
  }
  return false;
}
