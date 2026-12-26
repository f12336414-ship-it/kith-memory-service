import fs from 'node:fs';
import { buildSubjectKey, extractTargetObject } from './cognition-classifier.js';
import type { MemoryCandidateKind } from './cognition-types.js';
import { DEFAULT_LOCAL_EGRESS_POLICY, type EngineEgressPolicy, evaluateEgress } from './egress-policy.js';
import {
  normalizeCompartment,
  normalizeSensitivity,
  normalizeSensitivityList,
  parseSensitivityInput,
  type Sensitivity,
} from './sensitivity.js';
import type { MemoryCoreStore } from './store.js';

export interface ActiveKeyHint {
  subjectKey: string;
  kind: string;
  subject: string;
  appliesTo: string;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

const DOMAIN_ALIGN_RULES: ReadonlyArray<{ key: string; re: RegExp }> = [
  { key: 'database', re: /(?:sqlite|postgres(?:ql)?|mysql|mariadb|mongodb|duckdb|clickhouse|redis|milvus|qdrant|数据库|主库|主数据库|业务库|分析库|数仓|缓存)/i },
  { key: 'browser', re: /(?:chrome|chromium|cdp|playwright|browser-use|浏览器)/i },
  { key: 'sandbox', re: /(?:sandbox|docker|wsl|monty|srt|沙箱)/i },
  { key: 'memory_engine', re: /(?:hindsight|mem0|zep|记忆引擎|向量库)/i },
  { key: 'model', re: /(?:claude|gemini|gpt|openai|anthropic|deepseek|模型)/i },
  { key: 'style', re: /(?:语气|风格|格式|简洁|直接|中文|英文|奉承|sycophancy)/i },
];

export function normalizeKeySlug(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[\s\-/.:]+/g, '_')
    .replace(/[^a-z0-9_\u4e00-\u9fff]+/g, '')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  return (cleaned || 'general').slice(0, 48);
}

function stripKeyAffixes(rawKey: string, kind: string, appliesTo: string): string {
  let s = rawKey.trim().toLowerCase();
  const kindPrefix = kind.toLowerCase();
  if (s.startsWith(`${kindPrefix}:`) || s.startsWith(`${kindPrefix}/`) || s.startsWith(`${kindPrefix}.`) || s.startsWith(`${kindPrefix}-`) || s.startsWith(`${kindPrefix}_`)) {
    s = s.slice(kindPrefix.length + 1);
  }
  const scopeSuffix = appliesTo.toLowerCase();
  if (s.endsWith(`:${scopeSuffix}`) || s.endsWith(`/${scopeSuffix}`) || s.endsWith(`.${scopeSuffix}`) || s.endsWith(`-${scopeSuffix}`) || s.endsWith(`_${scopeSuffix}`)) {
    s = s.slice(0, -(scopeSuffix.length + 1));
  }
  return normalizeKeySlug(s);
}

function detectAlignedDecisionKey(
  kind: MemoryCandidateKind,
  subject: string,
  value: string,
  appliesTo: string
): string | null {
  if (kind !== 'decision') return null;
  const combined = `${subject} ${value}`;
  for (const rule of DOMAIN_ALIGN_RULES) {
    if (!rule.re.test(combined)) continue;
    const target = extractTargetObject(combined, rule.key);
    return buildSubjectKey(kind, rule.key, target, appliesTo);
  }
  return null;
}

export function normalizeCognitionSubjectKey(opts: {
  rawKey: string;
  kind: MemoryCandidateKind;
  appliesTo: string;
  subject: string;
  value: string;
  existingKeys?: readonly ActiveKeyHint[];
}): string {
  const rawTrimmed = opts.rawKey.trim();
  const rawSlug = stripKeyAffixes(rawTrimmed, opts.kind, opts.appliesTo);

  if (opts.existingKeys && opts.existingKeys.length > 0) {
    for (const hint of opts.existingKeys) {
      if (hint.kind !== opts.kind || hint.appliesTo !== opts.appliesTo) continue;
      if (hint.subjectKey === rawTrimmed) return hint.subjectKey;
      if (stripKeyAffixes(hint.subjectKey, hint.kind, hint.appliesTo) === rawSlug) return hint.subjectKey;
    }
  }

  const aligned = detectAlignedDecisionKey(opts.kind, opts.subject, opts.value, opts.appliesTo);
  if (aligned) {
    if (opts.existingKeys) {
      const exact = opts.existingKeys.find(
        (h) => h.kind === opts.kind && h.appliesTo === opts.appliesTo && h.subjectKey === aligned
      );
      if (exact) return exact.subjectKey;
    }
    return aligned;
  }

  return `${opts.kind}:${rawSlug}:${opts.appliesTo}`;
}

function memoryEvidencePassesEgress(
  store: MemoryCoreStore,
  ownerId: string,
  sourceEventIdsJson: unknown,
  policy: EngineEgressPolicy,
  scope: string | null,
  enforceScope: boolean
): boolean {
  if (typeof sourceEventIdsJson !== 'string' || !sourceEventIdsJson.trim()) return true;
  let ids: unknown;
  try { ids = JSON.parse(sourceEventIdsJson); } catch { return false; }
  if (!Array.isArray(ids) || ids.length === 0) return true;
  const evStmt = store.db.prepare(
    'SELECT e.deleted_at, e.sensitivity, c.work_id FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.event_id = ?'
  );
  for (const id of ids) {
    if (typeof id !== 'string' || !id) return false;
    const ev = evStmt.get(ownerId, id) as { deleted_at: string | null; sensitivity: string; work_id: string | null } | undefined;
    if (!ev || ev.deleted_at !== null) return false;
    const evSens = normalizeSensitivity(ev.sensitivity);
    const evComp = normalizeCompartment(ev.work_id);
    if (enforceScope && evComp !== null && evComp !== scope) return false;
    if (scope !== null && evComp === null && evSens !== 'public') return false;
    const dec = evaluateEgress(policy, {
      sensitivity: evSens,
      scope: ev.work_id ?? 'global',
      deleted: false,
    });
    if (!dec.allowed) return false;
  }
  return true;
}

export function loadActiveSubjectKeyHints(
  store: MemoryCoreStore,
  ownerId: string,
  appliesTo?: string,
  limit = 30,
  egressPolicy?: EngineEgressPolicy
): ActiveKeyHint[] {
  const cap = Math.max(1, Math.min(100, limit));
  const scanCap = Math.min(300, cap * 4);
  const scope = normalizeCompartment(appliesTo);
  const enforceScope = scope !== null || appliesTo !== undefined || egressPolicy?.trustZone === 'cloud';
  const allowedSens = egressPolicy ? (normalizeSensitivityList(egressPolicy.allowedSensitivities) ?? []) : null;
  if (allowedSens && allowedSens.length === 0) return [];

  const memSensSql = allowedSens ? `AND sensitivity IN (${allowedSens.map(() => '?').join(', ')})` : '';
  const propSensSql = allowedSens ? `AND e.sensitivity IN (${allowedSens.map(() => '?').join(', ')})` : '';
  const sensParams = allowedSens ?? [];

  const memScopeSql = scope
    ? "AND (applies_to = ? OR (applies_to IN ('global', 'main') AND sensitivity = 'public'))"
    : (enforceScope ? "AND applies_to IN ('global', 'main')" : '');
  const scopeParams = scope ? [scope] : [];

  const memRows = store.db.prepare(
    `SELECT subject_key, kind, subject, applies_to, sensitivity, source_event_ids_json FROM memories
     WHERE owner_id = ? AND status = 'active' ${memScopeSql} ${memSensSql}
     ORDER BY seq DESC LIMIT ?`
  ).all(ownerId, ...scopeParams, ...sensParams, scanCap) as Array<Record<string, unknown>>;

  const nullWorkSql = "(c.work_id IS NULL OR c.work_id IN ('', 'main', 'global'))";
  const propScopeSql = scope
    ? `AND (p.applies_to = ? OR (p.applies_to IN ('global', 'main') AND e.sensitivity = 'public')) AND (c.work_id = ? OR (${nullWorkSql} AND e.sensitivity = 'public'))`
    : (enforceScope ? `AND p.applies_to IN ('global', 'main') AND ${nullWorkSql}` : '');
  const propScopeParams = scope ? [scope, scope] : [];

  const propRows = store.db.prepare(
    `SELECT p.subject_key, p.kind, p.subject, p.applies_to, e.sensitivity AS event_sensitivity, c.work_id AS event_work_id
     FROM cognition_proposals p
     JOIN events e ON e.owner_id = p.owner_id AND e.event_id = p.source_event_id
     LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE p.owner_id = ? AND p.status = 'shadow' AND e.deleted_at IS NULL ${propScopeSql} ${propSensSql}
     ORDER BY p.recorded_at DESC LIMIT ?`
  ).all(ownerId, ...propScopeParams, ...sensParams, scanCap) as Array<Record<string, unknown>>;

  const out: ActiveKeyHint[] = [];
  const seen = new Set<string>();
  const push = (row: Record<string, unknown>, sens: Sensitivity) => {
    const applies = String(row.applies_to);
    if (egressPolicy && !evaluateEgress(egressPolicy, { sensitivity: sens, scope: applies, deleted: false }).allowed) {
      return;
    }
    const subjectKey = String(row.subject_key);
    const kind = String(row.kind);
    const dedup = `${kind}|${subjectKey}|${applies}`;
    if (seen.has(dedup)) return;
    seen.add(dedup);
    out.push({ subjectKey, kind, subject: String(row.subject), appliesTo: applies });
  };

  for (const r of memRows) {
    if (out.length >= cap) break;
    const sens = normalizeSensitivity(r.sensitivity);
    if (egressPolicy && !memoryEvidencePassesEgress(store, ownerId, r.source_event_ids_json, egressPolicy, scope, enforceScope)) continue;
    push(r, sens);
  }
  for (const r of propRows) {
    if (out.length >= cap) break;
    const sens = normalizeSensitivity(r.event_sensitivity);
    const evComp = normalizeCompartment(typeof r.event_work_id === 'string' ? r.event_work_id : null);
    if (enforceScope && evComp !== null && evComp !== scope) continue;
    if (scope !== null && evComp === null && sens !== 'public') continue;
    const evScope = typeof r.event_work_id === 'string' && r.event_work_id ? r.event_work_id : String(r.applies_to);
    if (egressPolicy && !evaluateEgress(egressPolicy, { sensitivity: sens, scope: evScope, deleted: false }).allowed) continue;
    push(r, sens);
  }
  return out;
}

export function resolveCognitionEgressPolicy(
  baseUrl: string,
  explicit?: EngineEgressPolicy,
  allowedSensitivities?: ReadonlyArray<Sensitivity | 'work'>
): EngineEgressPolicy {
  if (explicit) {
    return {
      ...explicit,
      allowedSensitivities: normalizeSensitivityList(explicit.allowedSensitivities) ?? [],
    };
  }
  let isLocal = false;
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    isLocal = LOOPBACK_HOSTS.has(host) || host.endsWith('.invalid');
  } catch {
    isLocal = false;
  }
  const custom = normalizeSensitivityList(allowedSensitivities);
  if (isLocal) {
    return custom && custom.length > 0
      ? { trustZone: 'local', allowedSensitivities: custom, denyDeleted: true }
      : { ...DEFAULT_LOCAL_EGRESS_POLICY, allowedSensitivities: [...DEFAULT_LOCAL_EGRESS_POLICY.allowedSensitivities] };
  }
  return {
    trustZone: 'cloud',
    allowedSensitivities: custom && custom.length > 0 ? custom : ['public'],
    denyDeleted: true,
  };
}

export function parseSensitivitiesCsv(raw: string | undefined): Sensitivity[] | undefined {
  if (!raw || !raw.trim()) return undefined;
  const out: Sensitivity[] = [];
  for (const part of raw.split(',')) {
    const clean = part.trim().toLowerCase();
    if (!clean) continue;
    const parsed = parseSensitivityInput(clean);
    if (!parsed.ok || !parsed.value) {
      throw new Error(`Invalid sensitivity "${part.trim()}"; expected one of public, private, sensitive`);
    }
    if (!out.includes(parsed.value)) out.push(parsed.value);
  }
  return out.length > 0 ? out : undefined;
}

export function loadSecretFromEnvFile(filePath: string, key: string): string | undefined {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Secrets file not found: ${filePath}`);
  }
  for (const raw of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0 || line.slice(0, eq).trim() !== key) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      try { val = val.startsWith('"') ? JSON.parse(val) : val.slice(1, -1); }
      catch { val = val.slice(1, -1); }
    }
    return val || undefined;
  }
  return undefined;
}
