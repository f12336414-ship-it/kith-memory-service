import { extractTopicTokens, hasTopicOverlap } from './directives.js';
import {
  canReadEventRecord,
  canReadMemoryRecord,
  getEffectiveSensitivities,
  isPrivilegedReader,
  sameCompartmentOrGlobal,
} from './query-access.js';
import { eventToItem, isPlaybookKind } from './query-helpers.js';
import { normalizeCompartment } from './sensitivity.js';
import { mapEventRow, mapMemoryRow, type MemoryCoreStore } from './store.js';
import { matchesExactQueryTerms } from './tokenizer.js';
import type { AuthContext, EventRecord, MemoryRecord, RecallItem, RecallRequest } from './types.js';

const MAX_FTS_BATCHES = 10;
const MAX_FTS_SCAN_ROWS = 2000;

function buildSensitivityClause(auth: AuthContext, col: string): { sql: string; params: string[] } {
  const allowed = getEffectiveSensitivities(auth);
  if (allowed.length === 0) return { sql: 'AND 0', params: [] };
  const placeholders = allowed.map(() => '?').join(', ');
  return { sql: `AND ${col} IN (${placeholders})`, params: allowed };
}

export function matchesMemoryTemporal(m: MemoryRecord, req: RecallRequest): boolean {
  if (m.status === 'withdrawn' && m.value === '[deleted]') return false;
  if (req.asOf) {
    if (!(m.validFrom <= req.asOf && (!m.validTo || m.validTo > req.asOf))) return false;
    if (req.knownAt) return m.recordedAt <= req.knownAt && (!m.recordedTo || m.recordedTo > req.knownAt);
    return m.recordedTo === null && m.status !== 'withdrawn';
  }
  if (req.knownAt) {
    return m.recordedAt <= req.knownAt && (!m.recordedTo || m.recordedTo > req.knownAt);
  }
  return m.status === 'active' && m.recordedTo === null;
}

function buildMemoryScopeClause(auth: AuthContext, workHint?: string): { sql: string; params: string[] } {
  const hintComp = normalizeCompartment(workHint);
  if (isPrivilegedReader(auth)) {
    if (!workHint) return { sql: '', params: [] };
    if (hintComp === null) return { sql: "AND m.applies_to IN ('global', 'main')", params: [] };
    return { sql: "AND m.applies_to IN ('global', 'main', ?)", params: [hintComp] };
  }
  const authComp = normalizeCompartment(auth.workId);
  const publicGlobal = "(m.applies_to IN ('global', 'main') AND m.sensitivity = 'public')";
  if (authComp && (!workHint || hintComp === authComp)) {
    return { sql: `AND (${publicGlobal} OR m.applies_to = ?)`, params: [authComp] };
  }
  return { sql: `AND ${publicGlobal}`, params: [] };
}

function buildEventScopeClause(auth: AuthContext, workHint?: string): { sql: string; params: string[] } {
  let baseSql = '';
  const baseParams: string[] = [];
  const hintComp = normalizeCompartment(workHint);
  const publicNull = "((c.work_id IS NULL OR c.work_id IN ('', 'main', 'global')) AND e.sensitivity = 'public')";

  if (isPrivilegedReader(auth)) {
    if (workHint) {
      baseSql = hintComp === null ? "(c.work_id IS NULL OR c.work_id IN ('', 'main', 'global'))" : 'c.work_id = ?';
      if (hintComp !== null) baseParams.push(hintComp);
    } else {
      return { sql: '', params: [] };
    }
  } else {
    const authComp = normalizeCompartment(auth.workId);
    if (workHint) {
      if (hintComp === null) {
        baseSql = publicNull;
      } else if (authComp && hintComp === authComp) {
        baseSql = 'c.work_id = ?';
        baseParams.push(authComp);
      } else {
        baseSql = '0';
      }
    } else if (authComp) {
      baseSql = `(${publicNull} OR c.work_id = ?)`;
      baseParams.push(authComp);
    } else {
      baseSql = publicNull;
    }
  }

  const granted = [...new Set((auth.grantedEventIds ?? []).filter((id) => typeof id === 'string' && id.length > 0))];
  if (granted.length === 0) {
    return { sql: `AND (${baseSql})`, params: baseParams };
  }
  const placeholders = granted.map(() => '?').join(', ');
  if (baseSql === '0') {
    return { sql: `AND e.event_id IN (${placeholders})`, params: granted };
  }
  return {
    sql: `AND (${baseSql} OR e.event_id IN (${placeholders}))`,
    params: [...baseParams, ...granted],
  };
}

export function searchAuthorizedFtsMemories(
  store: MemoryCoreStore,
  ownerId: string,
  matchExpr: string,
  req: RecallRequest,
  auth: AuthContext,
  targetCount: number
): MemoryRecord[] {
  if (!matchExpr || auth.restrictedNoPrivate || targetCount <= 0) return [];
  const limit = Math.max(1, Math.min(20, Math.trunc(req.limit ?? 5)));
  const batchSize = Math.max(limit * 10, 50);
  const workHint = req.workHint?.trim() || undefined;

  const clauses: string[] = ['memories_fts MATCH ?', 'm.owner_id = ?'];
  const baseParams: Array<string | number> = [matchExpr, ownerId];

  if (req.asOf) {
    clauses.push('m.valid_from <= ?', '(m.valid_to IS NULL OR m.valid_to > ?)');
    baseParams.push(req.asOf, req.asOf);
    if (req.knownAt) {
      clauses.push('m.recorded_at <= ?', '(m.recorded_to IS NULL OR m.recorded_to > ?)', "NOT (m.status = 'withdrawn' AND m.value = '[deleted]')");
      baseParams.push(req.knownAt, req.knownAt);
    } else {
      clauses.push("m.status != 'withdrawn'", 'm.recorded_to IS NULL');
    }
  } else if (req.knownAt) {
    clauses.push('m.recorded_at <= ?', '(m.recorded_to IS NULL OR m.recorded_to > ?)', "NOT (m.status = 'withdrawn' AND m.value = '[deleted]')");
    baseParams.push(req.knownAt, req.knownAt);
  } else {
    clauses.push("m.status = 'active'", 'm.recorded_to IS NULL');
  }
  const scope = buildMemoryScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'm.sensitivity');
  const sql = `SELECT m.* FROM memories_fts f
    JOIN memories m ON m.memory_id = f.memory_id AND m.revision = f.revision
    WHERE ${clauses.join(' AND ')} ${scope.sql} ${sens.sql}
    ORDER BY bm25(memories_fts) LIMIT ? OFFSET ?`;

  try {
    const stmt = store.db.prepare(sql);
    const dedupByKnownAt = !req.asOf && Boolean(req.knownAt);
    const collected: MemoryRecord[] = [];
    const bestById = new Map<string, MemoryRecord>();
    for (let batch = 0, offset = 0; batch < MAX_FTS_BATCHES && offset < MAX_FTS_SCAN_ROWS; batch += 1, offset += batchSize) {
      const rows = stmt.all(...baseParams, ...scope.params, ...sens.params, batchSize, offset) as Array<Record<string, unknown>>;
      if (rows.length === 0) break;
      for (const row of rows) {
        const m = mapMemoryRow(row);
        if (!matchesMemoryTemporal(m, req) || !canReadMemoryRecord(auth, m) || !sameCompartmentOrGlobal(workHint, m.appliesTo)) continue;
        if (!matchesExactQueryTerms(`${m.subject} ${m.value}`, req.query)) continue;
        if (dedupByKnownAt) {
          const prev = bestById.get(m.memoryId);
          if (!prev || m.revision > prev.revision) bestById.set(m.memoryId, m);
        } else {
          collected.push(m);
          if (collected.length >= targetCount) return collected;
        }
      }
      if (rows.length < batchSize) break;
    }
    return dedupByKnownAt ? [...bestById.values()].slice(0, targetCount) : collected;
  } catch {
    return [];
  }
}

export function searchAuthorizedFtsEvents(
  store: MemoryCoreStore,
  ownerId: string,
  matchExpr: string,
  req: RecallRequest,
  auth: AuthContext,
  allowPlaybooks: boolean,
  targetCount: number
): EventRecord[] {
  if (!matchExpr || auth.restrictedNoPrivate || targetCount <= 0) return [];
  const limit = Math.max(1, Math.min(20, Math.trunc(req.limit ?? 5)));
  const batchSize = Math.max(limit * 10, 50);
  const workHint = req.workHint?.trim() || undefined;
  const hintComp = normalizeCompartment(workHint);

  const clauses: string[] = [
    'events_fts MATCH ?',
    'e.owner_id = ?',
    'e.deleted_at IS NULL',
    'e.body IS NOT NULL',
  ];
  const baseParams: Array<string | number> = [matchExpr, ownerId];

  if (!allowPlaybooks) {
    clauses.push("e.kind NOT LIKE 'playbook\\_%' ESCAPE '\\'", "e.kind NOT LIKE 'playbook.%'");
  }
  if (req.asOf) {
    clauses.push('e.occurred_at <= ?');
    baseParams.push(req.asOf);
  }
  if (req.knownAt) {
    clauses.push('e.recorded_at <= ?');
    baseParams.push(req.knownAt);
  }
  const scope = buildEventScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const sql = `SELECT e.*, c.conversation_id, c.turn_id, c.origin_scope, c.origin_message_id,
      c.work_id, c.task_id, c.parent_task_id, c.mission_id, c.node_id, c.attempt
    FROM events_fts f
    JOIN events e ON e.event_id = f.event_id
    LEFT JOIN event_context c ON c.event_id = e.event_id
    WHERE ${clauses.join(' AND ')} ${scope.sql} ${sens.sql}
    ORDER BY bm25(events_fts) LIMIT ? OFFSET ?`;

  try {
    const stmt = store.db.prepare(sql);
    const collected: EventRecord[] = [];
    for (let batch = 0, offset = 0; batch < MAX_FTS_BATCHES && offset < MAX_FTS_SCAN_ROWS; batch += 1, offset += batchSize) {
      const rows = stmt.all(...baseParams, ...scope.params, ...sens.params, batchSize, offset) as Array<Record<string, unknown>>;
      if (rows.length === 0) break;
      for (const row of rows) {
        const ev = mapEventRow(row);
        if (ev.deletedAt || !ev.body || (!allowPlaybooks && isPlaybookKind(ev.kind))) continue;
        if ((req.asOf && ev.occurredAt > req.asOf) || (req.knownAt && ev.recordedAt > req.knownAt)) continue;
        if (!canReadEventRecord(auth, ev)) continue;
        if (workHint && normalizeCompartment(ev.context?.workId) !== hintComp && !auth.grantedEventIds?.includes(ev.eventId)) continue;
        if (!matchesExactQueryTerms(ev.body, req.query)) continue;
        collected.push(ev);
        if (collected.length >= targetCount) return collected;
      }
      if (rows.length < batchSize) break;
    }
    return collected;
  } catch {
    return [];
  }
}

export function collectUnextractedTailFromStore(
  store: MemoryCoreStore,
  ownerId: string,
  extractedThrough: number,
  committedSeq: number,
  auth: AuthContext,
  workHint?: string,
  temporal?: { asOf?: string; knownAt?: string }
): { recentUnextractedEvents: RecallItem[]; activeDirectives: EventRecord[] } {
  const recentUnextractedEvents: RecallItem[] = [];
  const activeDirectives: EventRecord[] = [];
  if (committedSeq <= extractedThrough || auth.restrictedNoPrivate) return { recentUnextractedEvents, activeDirectives };
  const tempClauses: string[] = [];
  const tempParams: string[] = [];
  if (temporal?.asOf) { tempClauses.push('e.occurred_at <= ?'); tempParams.push(temporal.asOf); }
  if (temporal?.knownAt) { tempClauses.push('e.recorded_at <= ?'); tempParams.push(temporal.knownAt); }
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const tempSql = tempClauses.length > 0 ? ` AND ${tempClauses.join(' AND ')}` : '';
  const baseSql = `SELECT e.*, c.conversation_id, c.turn_id, c.origin_scope, c.origin_message_id, c.work_id, c.task_id, c.parent_task_id, c.mission_id, c.node_id, c.attempt FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.seq > ? AND e.deleted_at IS NULL AND e.body IS NOT NULL${tempSql} ${sens.sql}`;
  const dirRows = store.db.prepare(`${baseSql} AND e.is_directive = 1 ORDER BY e.seq DESC LIMIT 200`).all(ownerId, extractedThrough, ...tempParams, ...sens.params) as Array<Record<string, unknown>>;
  const seenTopicSets: Array<{ scope: string; tokens: Set<string> }> = [];
  for (const row of dirRows) {
    const ev = mapEventRow(row);
    if (!canReadEventRecord(auth, ev)) continue;
    if (workHint && ev.context?.workId && ev.context.workId !== workHint && ev.context.workId !== 'global') continue;
    const scope = ev.context?.workId ?? 'global';
    const tokens = extractTopicTokens(ev.body ?? '');
    if (seenTopicSets.some((s) => (s.scope === scope || s.scope === 'global') && hasTopicOverlap(s.tokens, tokens))) continue;
    if (tokens.size > 0) seenTopicSets.push({ scope, tokens });
    activeDirectives.push(ev);
    if (recentUnextractedEvents.length < 16) recentUnextractedEvents.push(eventToItem(ev, 'unextracted_recency'));
  }
  const chatRows = store.db.prepare(`${baseSql} AND e.is_directive = 0 AND e.kind IN ('user_message', 'chat.user') ORDER BY e.seq DESC LIMIT 8`).all(ownerId, extractedThrough, ...tempParams, ...sens.params) as Array<Record<string, unknown>>;
  let chatAdded = 0;
  for (const row of chatRows) {
    const ev = mapEventRow(row);
    if (!canReadEventRecord(auth, ev)) continue;
    if (workHint && ev.context?.workId && ev.context.workId !== workHint && ev.context.workId !== 'global') continue;
    recentUnextractedEvents.push(eventToItem(ev, 'unextracted_recency'));
    if (++chatAdded >= 4) break;
  }
  return { recentUnextractedEvents, activeDirectives };
}
