import { compareOccurredAt, directiveEventsToPolicyRules, enforcementRank, resolveEffectiveRules } from './constraint-algebra.js';
import { loadCandidateWorks } from './constraint-scopes.js';
import { classifyEnforcement, resolveDirectivePolarity } from './directives.js';
import { buildEventScopeClause, buildMemoryScopeClause, canReadEventRecord, canReadMemoryRecord, sameCompartmentOrGlobal } from './query-access.js';
import { eventToItem, isPlaybookKind } from './query-helpers.js';
import { appendSupplementalUserEventsFts } from './query-recall-balance.js';
import {
  buildSensitivityClause, countWindowEventsBounded, LATEST_AT_KNOWN_AT_SQL, matchesEventTemporal,
  normalizeIsoUtc, parseIsoMs, searchAuthorizedWindowEvents, SQL_TS, TASK_EVENT_PRIORITY_SQL,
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
  const vf = parseIsoMs(m.validFrom), vt = parseIsoMs(m.validTo);
  const ra = parseIsoMs(m.recordedAt), rt = parseIsoMs(m.recordedTo);
  const from = parseIsoMs(req.occurredFrom), to = parseIsoMs(req.occurredTo);
  const asOf = parseIsoMs(req.asOf), knownAt = parseIsoMs(req.knownAt);
  if (from !== null && (vf === null ? m.validFrom < req.occurredFrom! : vf < from)) return false;
  if (to !== null && (vf === null ? m.validFrom > req.occurredTo! : vf > to)) return false;
  if (asOf !== null) {
    if (vf === null ? m.validFrom > req.asOf! : vf > asOf) return false;
    if (m.validTo && (vt === null ? m.validTo <= req.asOf! : vt <= asOf)) return false;
    if (knownAt !== null) {
      if (ra === null ? m.recordedAt > req.knownAt! : ra > knownAt) return false;
      return !m.recordedTo || (rt === null ? m.recordedTo > req.knownAt! : rt > knownAt);
    }
    return m.recordedTo === null && m.status !== 'withdrawn';
  }
  if (knownAt !== null) {
    if (ra === null ? m.recordedAt > req.knownAt! : ra > knownAt) return false;
    return !m.recordedTo || (rt === null ? m.recordedTo > req.knownAt! : rt > knownAt);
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

  if (req.occurredFrom) { clauses.push(`${SQL_TS('m.valid_from')} >= ?`); baseParams.push(normalizeIsoUtc(req.occurredFrom)!); }
  if (req.occurredTo) { clauses.push(`${SQL_TS('m.valid_from')} <= ?`); baseParams.push(normalizeIsoUtc(req.occurredTo)!); }
  if (req.asOf) {
    const a = normalizeIsoUtc(req.asOf)!;
    clauses.push(`${SQL_TS('m.valid_from')} <= ?`, `(m.valid_to IS NULL OR ${SQL_TS('m.valid_to')} > ?)`);
    baseParams.push(a, a);
    if (req.knownAt) {
      const k = normalizeIsoUtc(req.knownAt)!;
      clauses.push(`${SQL_TS('m.recorded_at')} <= ?`, `(m.recorded_to IS NULL OR ${SQL_TS('m.recorded_to')} > ?)`, "NOT (m.status = 'withdrawn' AND m.value = '[deleted]')");
      baseParams.push(k, k);
    } else {
      clauses.push("m.status != 'withdrawn'", 'm.recorded_to IS NULL');
    }
  } else if (req.knownAt) {
    const k = normalizeIsoUtc(req.knownAt)!;
    clauses.push(`${SQL_TS('m.recorded_at')} <= ?`, `(m.recorded_to IS NULL OR ${SQL_TS('m.recorded_to')} > ?)`, "NOT (m.status = 'withdrawn' AND m.value = '[deleted]')", LATEST_AT_KNOWN_AT_SQL);
    baseParams.push(k, k, k, k);
  } else {
    clauses.push("m.status = 'active'", 'm.recorded_to IS NULL');
  }
  const scope = buildMemoryScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'm.sensitivity');
  const sql = `SELECT m.* FROM memories_fts f
    CROSS JOIN memories m ON m.memory_id = f.memory_id AND m.revision = f.revision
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
  if (req.occurredFrom && req.occurredTo) {
    const fromNorm = normalizeIsoUtc(req.occurredFrom)!, toNorm = normalizeIsoUtc(req.occurredTo)!;
    if (countWindowEventsBounded(store, ownerId, fromNorm, toNorm, 4000) <= 4000) {
      return searchAuthorizedWindowEvents(store, ownerId, req, auth, allowPlaybooks, targetCount, {
        textPredicate: (body) => relaxed ? matchesRelaxedQueryTokens(body, relaxed.tokens, relaxed.minHits) : matchesExactQueryTerms(body, req.query),
        maxScanRows: 4000,
      });
    }
  }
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
  if (req.occurredFrom) { clauses.push(`${SQL_TS('e.occurred_at')} >= ?`); baseParams.push(normalizeIsoUtc(req.occurredFrom)!); }
  if (req.occurredTo) { clauses.push(`${SQL_TS('e.occurred_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.occurredTo)!); }
  if (req.asOf) { clauses.push(`${SQL_TS('e.occurred_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.asOf)!); }
  if (req.knownAt) { clauses.push(`${SQL_TS('e.recorded_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.knownAt)!); }
  const scope = buildEventScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const sql = `SELECT e.*, ${EVENT_CONTEXT_COLS}
    FROM events_fts f
    CROSS JOIN events e ON e.event_id = f.event_id
    LEFT JOIN event_context c ON c.event_id = e.event_id
    WHERE ${clauses.join(' AND ')} ${scope.sql} ${sens.sql}
    ORDER BY ${req.preferTaskEvents ? `${TASK_EVENT_PRIORITY_SQL}, ` : ''}bm25(events_fts) LIMIT ? OFFSET ?`;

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
        if (collected.length >= targetCount) break;
      }
      if (collected.length >= targetCount || rows.length < batchSize) break;
    }
    if (!req.preferTaskEvents && collected.length >= targetCount) {
      const matchesBody = (body: string) => relaxed ? matchesRelaxedQueryTokens(body, relaxed.tokens, relaxed.minHits) : matchesExactQueryTerms(body, req.query);
      appendSupplementalUserEventsFts({ store, req, auth, clauses, baseParams, scope, sens, allowPlaybooks, workHint, hintComp, collected, matchesBody });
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
  temporal?: { asOf?: string; knownAt?: string; occurredFrom?: string; occurredTo?: string; preferTaskEvents?: boolean }
): { recentUnextractedEvents: RecallItem[]; activeDirectives: EventRecord[] } {
  const recentUnextractedEvents: RecallItem[] = [];
  const activeDirectives: EventRecord[] = [];
  if (committedSeq <= extractedThrough || auth.restrictedNoPrivate) return { recentUnextractedEvents, activeDirectives };
  const tempClauses: string[] = [];
  const tempParams: string[] = [];
  if (temporal?.asOf) { tempClauses.push(`${SQL_TS('e.occurred_at')} <= ?`); tempParams.push(normalizeIsoUtc(temporal.asOf)!); }
  if (temporal?.knownAt) { tempClauses.push(`${SQL_TS('e.recorded_at')} <= ?`); tempParams.push(normalizeIsoUtc(temporal.knownAt)!); }
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const tempSql = tempClauses.length > 0 ? ` AND ${tempClauses.join(' AND ')}` : '';
  const baseSql = `SELECT e.*, ${EVENT_CONTEXT_COLS} FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.seq > ? AND e.deleted_at IS NULL AND e.body IS NOT NULL${tempSql} ${sens.sql}`;
  const dirRows = (store.db.prepare(`${baseSql} AND e.is_directive = 1 ORDER BY ${SQL_TS('e.occurred_at')} DESC, e.seq DESC LIMIT 200`).all(ownerId, extractedThrough, ...tempParams, ...sens.params) as Array<Record<string, unknown>>).map(mapEventRow);
  const dirRank = (ev: EventRecord) => { const p = resolveDirectivePolarity(ev.body ?? ''); return p ? enforcementRank(classifyEnforcement(ev.body ?? '', p), p) : 0; };
  dirRows.sort((a, b) => compareOccurredAt(b.occurredAt, a.occurredAt) || dirRank(b) - dirRank(a) || b.seq - a.seq);
  const readableDirs = dirRows.filter((ev) =>
    canReadEventRecord(auth, ev)
    && (!workHint || !ev.context?.workId || ev.context.workId === workHint || ev.context.workId === 'global')
  );
  if (readableDirs.length > 0) {
    const cachedWorks = loadCandidateWorks(store.db, ownerId);
    const dirRules = directiveEventsToPolicyRules(store.db, ownerId, readableDirs, cachedWorks);
    const ruledIds = new Set(dirRules.map((r) => r.id.split(':')[1]));
    const targetScope = auth.role === 'work-scoped-reader' ? auth.workId : workHint;
    const effective = resolveEffectiveRules(dirRules, { targetScope, asOf: temporal?.asOf, knownAt: temporal?.knownAt });
    const survivingIds = new Set(effective.map((r) => r.id.split(':')[1]));
    for (const ev of readableDirs) {
      if (ruledIds.has(ev.eventId) && !survivingIds.has(ev.eventId)) continue;
      activeDirectives.push(ev);
      if (recentUnextractedEvents.length < 16) recentUnextractedEvents.push(eventToItem(ev, 'unextracted_recency'));
    }
  }
  if (temporal?.preferTaskEvents) return { recentUnextractedEvents, activeDirectives };
  const winClauses: string[] = [];
  const winParams: string[] = [];
  if (temporal?.occurredFrom) { winClauses.push(`${SQL_TS('e.occurred_at')} >= ?`); winParams.push(normalizeIsoUtc(temporal.occurredFrom)!); }
  if (temporal?.occurredTo) { winClauses.push(`${SQL_TS('e.occurred_at')} <= ?`); winParams.push(normalizeIsoUtc(temporal.occurredTo)!); }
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
