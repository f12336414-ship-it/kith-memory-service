import { extractTopicTokens, hasTopicOverlap } from './directives.js';
import {
  buildEventScopeClause,
  buildMemoryScopeClause,
  canReadEventRecord,
  canReadMemoryRecord,
  sameCompartmentOrGlobal,
} from './query-access.js';
import { eventToItem, isPlaybookKind } from './query-helpers.js';
import {
  buildSensitivityClause,
  LATEST_AT_KNOWN_AT_SQL,
  matchesEventTemporal,
  searchAuthorizedWindowEvents,
} from './query-temporal.js';
import { EVENT_CONTEXT_COLS } from './row-mappers.js';
import { normalizeCompartment } from './sensitivity.js';
import { mapEventRow, mapMemoryRow, type MemoryCoreStore } from './store.js';
import {
  buildFtsMatchQuery,
  buildFtsOrQuery,
  buildFtsRelaxedOrQuery,
  extractRelaxedQueryTokens,
  isNaturalLanguageQuery,
  matchesExactQueryTerms,
  matchesRelaxedQueryTokens,
  shouldTryRelaxedFtsFallback,
} from './tokenizer.js';
import type { AuthContext, EventRecord, MemoryRecord, RecallItem, RecallRequest } from './types.js';

export interface RelaxedMatchOpts {
  tokens: readonly string[];
  minHits: number;
}

const MAX_FTS_BATCHES = 10;
const MAX_FTS_SCAN_ROWS = 2000;

export function isNewerMemoryRevision(cand: MemoryRecord, prev: MemoryRecord): boolean {
  const candMs = Date.parse(cand.validFrom);
  const prevMs = Date.parse(prev.validFrom);
  if (Number.isFinite(candMs) && Number.isFinite(prevMs) && candMs !== prevMs) {
    return candMs > prevMs;
  }
  return cand.revision > prev.revision;
}

export function matchesMemoryTemporal(m: MemoryRecord, req: RecallRequest): boolean {
  if (m.status === 'quarantined') return false;
  if (m.status === 'withdrawn' && m.value === '[deleted]') return false;
  if (req.occurredFrom && m.validFrom < req.occurredFrom) return false;
  if (req.occurredTo && m.validFrom > req.occurredTo) return false;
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

export function searchAuthorizedFtsMemories(
  store: MemoryCoreStore,
  ownerId: string,
  matchExpr: string,
  req: RecallRequest,
  auth: AuthContext,
  targetCount: number,
  relaxed?: RelaxedMatchOpts
): MemoryRecord[] {
  if (!matchExpr || auth.restrictedNoPrivate || targetCount <= 0) return [];
  const limit = Math.max(1, Math.min(20, Math.trunc(req.limit ?? 5)));
  const batchSize = Math.max(limit * 10, 50);
  const workHint = req.workHint?.trim() || undefined;

  const clauses: string[] = ['memories_fts MATCH ?', 'm.owner_id = ?', "m.status != 'quarantined'"];
  const baseParams: Array<string | number> = [matchExpr, ownerId];

  if (req.occurredFrom) { clauses.push('m.valid_from >= ?'); baseParams.push(req.occurredFrom); }
  if (req.occurredTo) { clauses.push('m.valid_from <= ?'); baseParams.push(req.occurredTo); }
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
    clauses.push('m.recorded_at <= ?', '(m.recorded_to IS NULL OR m.recorded_to > ?)', "NOT (m.status = 'withdrawn' AND m.value = '[deleted]')", LATEST_AT_KNOWN_AT_SQL);
    baseParams.push(req.knownAt, req.knownAt, req.knownAt, req.knownAt);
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
        const memText = `${m.subject} ${m.value}`;
        if (relaxed ? !matchesRelaxedQueryTokens(memText, relaxed.tokens, relaxed.minHits) : !matchesExactQueryTerms(memText, req.query)) continue;
        if (dedupByKnownAt) {
          const prev = bestById.get(m.memoryId);
          if (!prev || isNewerMemoryRevision(m, prev)) bestById.set(m.memoryId, m);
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
  targetCount: number,
  relaxed?: RelaxedMatchOpts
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
  if (req.occurredFrom) { clauses.push('e.occurred_at >= ?'); baseParams.push(req.occurredFrom); }
  if (req.occurredTo) { clauses.push('e.occurred_at <= ?'); baseParams.push(req.occurredTo); }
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
  const sql = `SELECT e.*, ${EVENT_CONTEXT_COLS}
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
        if (!matchesEventTemporal(ev, req)) continue;
        if (!canReadEventRecord(auth, ev)) continue;
        if (workHint && normalizeCompartment(ev.context?.workId) !== hintComp && !auth.grantedEventIds?.includes(ev.eventId)) continue;
        if (relaxed ? !matchesRelaxedQueryTokens(ev.body, relaxed.tokens, relaxed.minHits) : !matchesExactQueryTerms(ev.body, req.query)) continue;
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
  temporal?: { asOf?: string; knownAt?: string; occurredFrom?: string; occurredTo?: string }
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
  const baseSql = `SELECT e.*, ${EVENT_CONTEXT_COLS} FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.seq > ? AND e.deleted_at IS NULL AND e.body IS NOT NULL${tempSql} ${sens.sql}`;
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
  const winClauses: string[] = [];
  const winParams: string[] = [];
  if (temporal?.occurredFrom) { winClauses.push('e.occurred_at >= ?'); winParams.push(temporal.occurredFrom); }
  if (temporal?.occurredTo) { winClauses.push('e.occurred_at <= ?'); winParams.push(temporal.occurredTo); }
  const winSql = winClauses.length > 0 ? ` AND ${winClauses.join(' AND ')}` : '';
  const chatRows = store.db.prepare(`${baseSql} AND e.is_directive = 0 AND e.kind IN ('user_message', 'chat.user')${winSql} ORDER BY e.seq DESC LIMIT 8`).all(ownerId, extractedThrough, ...tempParams, ...sens.params, ...winParams) as Array<Record<string, unknown>>;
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

export function searchFtsWithFallback(
  store: MemoryCoreStore,
  ownerId: string,
  req: RecallRequest,
  auth: AuthContext,
  allowPlaybooks: boolean,
  targetCount: number
): { memories: MemoryRecord[]; events: EventRecord[] } {
  if (req.query.trim() === '' && (req.occurredFrom || req.occurredTo)) {
    return { memories: [], events: searchAuthorizedWindowEvents(store, ownerId, req, auth, allowPlaybooks, targetCount) };
  }
  const strictExpr = buildFtsMatchQuery(req.query) || buildFtsOrQuery(req.query);
  if (!strictExpr) return { memories: [], events: [] };
  let memories = searchAuthorizedFtsMemories(store, ownerId, strictExpr, req, auth, targetCount);
  let events = searchAuthorizedFtsEvents(store, ownerId, strictExpr, req, auth, allowPlaybooks, targetCount);
  if (memories.length === 0 && events.length === 0 && shouldTryRelaxedFtsFallback(req.query)) {
    const tokens = extractRelaxedQueryTokens(req.query);
    const relaxedExpr = buildFtsRelaxedOrQuery(tokens);
    if (relaxedExpr) {
      const relaxed: RelaxedMatchOpts = { tokens, minHits: tokens.length >= 2 ? 2 : 1 };
      memories = searchAuthorizedFtsMemories(store, ownerId, relaxedExpr, req, auth, targetCount, relaxed);
      events = searchAuthorizedFtsEvents(store, ownerId, relaxedExpr, req, auth, allowPlaybooks, targetCount, relaxed);
    }
  }
  return { memories, events };
}
