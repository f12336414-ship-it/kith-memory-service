import {
  buildEventScopeClause,
  canReadEventRecord,
  getEffectiveSensitivities,
} from './query-access.js';
import { isPlaybookKind } from './query-helpers.js';
import { EVENT_CONTEXT_COLS } from './row-mappers.js';
import { normalizeCompartment } from './sensitivity.js';
import { mapEventRow, type MemoryCoreStore } from './store.js';
import type { AuthContext, EventRecord, MemoryRecord, RecallItem, RecallRequest } from './types.js';

export const SQL_TS = (col: string): string => `strftime('%Y-%m-%dT%H:%M:%fZ', ${col})`;

export const TASK_EVENT_PRIORITY_SQL =
  `CASE WHEN e.kind IN ('task.receipt', 'task.status', 'mission.status', 'mission.node_status', 'goal.run.accepted') THEN 0`
  + ` WHEN e.kind LIKE 'task.%' OR e.kind LIKE 'mission.%' OR e.kind LIKE 'goal.%' OR (e.kind = 'chat.system' AND e.body LIKE '[后台任务回执 %') THEN 1`
  + ` ELSE 2 END ASC`;

export function taskEventPriority(item: { kind?: string; text?: string }): number {
  const k = item.kind ?? '';
  if (k === 'task.receipt' || k === 'task.status' || k === 'mission.status' || k === 'mission.node_status' || k === 'goal.run.accepted') return 0;
  if (k.startsWith('task.') || k.startsWith('mission.') || k.startsWith('goal.') || (k === 'chat.system' && (item.text ?? '').startsWith('[后台任务回执 '))) return 1;
  return 2;
}

export function parseIsoMs(raw?: string | null): number | null {
  if (!raw || typeof raw !== 'string') return null;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : null;
}

export function normalizeIsoUtc(raw?: string): string | undefined {
  if (!raw) return undefined;
  const ms = parseIsoMs(raw);
  return ms !== null ? new Date(ms).toISOString() : raw;
}

export const LATEST_AT_KNOWN_AT_SQL =
  `NOT EXISTS (SELECT 1 FROM memories m2 WHERE m2.owner_id = m.owner_id AND m2.memory_id = m.memory_id`
  + ` AND m2.status != 'withdrawn' AND m2.status != 'quarantined'`
  + ` AND ${SQL_TS('m2.recorded_at')} <= ? AND (m2.recorded_to IS NULL OR ${SQL_TS('m2.recorded_to')} > ?)`
  + ` AND (${SQL_TS('m2.valid_from')} > ${SQL_TS('m.valid_from')} OR (${SQL_TS('m2.valid_from')} = ${SQL_TS('m.valid_from')} AND m2.revision > m.revision)))`;

const MAX_WINDOW_BATCHES = 10;
const MAX_WINDOW_SCAN_ROWS = 2000;

export function buildSensitivityClause(auth: AuthContext, col: string): { sql: string; params: string[] } {
  const allowed = getEffectiveSensitivities(auth);
  if (allowed.length === 0) return { sql: 'AND 0', params: [] };
  const placeholders = allowed.map(() => '?').join(', ');
  return { sql: `AND ${col} IN (${placeholders})`, params: allowed };
}

export function matchesEventTemporal(ev: EventRecord, req: RecallRequest): boolean {
  const occ = parseIsoMs(ev.occurredAt), rec = parseIsoMs(ev.recordedAt);
  const asOf = parseIsoMs(req.asOf), knownAt = parseIsoMs(req.knownAt);
  const from = parseIsoMs(req.occurredFrom), to = parseIsoMs(req.occurredTo);
  if (asOf !== null && (occ === null ? ev.occurredAt > req.asOf! : occ > asOf)) return false;
  if (knownAt !== null && (rec === null ? ev.recordedAt > req.knownAt! : rec > knownAt)) return false;
  if (from !== null && (occ === null ? ev.occurredAt < req.occurredFrom! : occ < from)) return false;
  if (to !== null && (occ === null ? ev.occurredAt > req.occurredTo! : occ > to)) return false;
  return true;
}

export function isLatestMemoryAtKnownAt(
  store: MemoryCoreStore,
  ownerId: string,
  m: MemoryRecord,
  knownAt: string
): boolean {
  const k = normalizeIsoUtc(knownAt) ?? knownAt;
  const row = store.db.prepare(
    `SELECT 1 FROM memories m WHERE m.owner_id = ? AND m.memory_id = ? AND m.revision = ? AND ${LATEST_AT_KNOWN_AT_SQL} LIMIT 1`
  ).get(ownerId, m.memoryId, m.revision, k, k);
  return Boolean(row);
}

export function filterHistoricalSourceEventIds(
  store: MemoryCoreStore,
  ownerId: string,
  items: RecallItem[],
  req: RecallRequest
): RecallItem[] {
  if (!req.knownAt && !req.asOf) return items;
  const allIds = new Set<string>();
  for (const item of items) {
    if (item.targetKind !== 'memory') continue;
    for (const eid of item.sourceEventIds) allIds.add(eid);
  }
  if (allIds.size === 0) return items;
  const ids = [...allIds];
  const placeholders = ids.map(() => '?').join(', ');
  const rows = store.db.prepare(
    `SELECT event_id, occurred_at, recorded_at FROM events WHERE owner_id = ? AND event_id IN (${placeholders})`
  ).all(ownerId, ...ids) as Array<{ event_id: string; occurred_at: string; recorded_at: string }>;
  const tsById = new Map(rows.map((r) => [r.event_id, { occMs: parseIsoMs(r.occurred_at), recMs: parseIsoMs(r.recorded_at), occurredAt: r.occurred_at, recordedAt: r.recorded_at }]));
  const knownAtMs = parseIsoMs(req.knownAt);
  const asOfMs = parseIsoMs(req.asOf);
  return items.map((item) => {
    if (item.targetKind !== 'memory' || item.sourceEventIds.length === 0) return item;
    const filtered = item.sourceEventIds.filter((eid) => {
      const meta = tsById.get(eid);
      if (!meta) return false;
      if (req.knownAt && (knownAtMs !== null && meta.recMs !== null ? meta.recMs > knownAtMs : meta.recordedAt > req.knownAt)) return false;
      if (req.asOf && (asOfMs !== null && meta.occMs !== null ? meta.occMs > asOfMs : meta.occurredAt > req.asOf)) return false;
      return true;
    });
    return filtered.length === item.sourceEventIds.length ? item : { ...item, sourceEventIds: filtered };
  });
}

export function batchLoadEventStamps(
  store: MemoryCoreStore,
  ownerId: string,
  memories: readonly MemoryRecord[],
): Map<string, { seq: number; occurredAt: string }> {
  const ids = new Set<string>();
  for (const m of memories) {
    for (const eid of m.sourceEventIds) ids.add(eid);
  }
  const map = new Map<string, { seq: number; occurredAt: string }>();
  if (ids.size === 0) return map;
  const list = [...ids];
  for (let i = 0; i < list.length; i += 200) {
    const chunk = list.slice(i, i + 200);
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = store.db.prepare(
      `SELECT event_id, seq, occurred_at FROM events WHERE owner_id = ? AND event_id IN (${placeholders})`
    ).all(ownerId, ...chunk) as Array<{ event_id: string; seq: number; occurred_at: string }>;
    for (const r of rows) {
      map.set(String(r.event_id), { seq: Number(r.seq), occurredAt: String(r.occurred_at) });
    }
  }
  return map;
}

export function resolveMemoryStamp(
  m: MemoryRecord,
  stampMap: ReadonlyMap<string, { seq: number; occurredAt: string }>,
): { seq: number; occurredAt: string } {
  let maxSeq: number | null = null;
  let bestAt = m.validFrom;
  let bestMs = Date.parse(bestAt);
  for (const eid of m.sourceEventIds) {
    const s = stampMap.get(eid);
    if (!s) continue;
    if (maxSeq === null || s.seq > maxSeq) maxSeq = s.seq;
    const ms = Date.parse(s.occurredAt);
    const newer = Number.isFinite(ms) && Number.isFinite(bestMs) ? ms > bestMs : s.occurredAt > bestAt;
    if (newer) { bestAt = s.occurredAt; bestMs = ms; }
  }
  return { seq: maxSeq ?? m.seq, occurredAt: bestAt };
}

export function countWindowEventsBounded(
  store: MemoryCoreStore,
  ownerId: string,
  fromIso: string,
  toIso: string,
  cap = 4000
): number {
  const row = store.db.prepare(
    `SELECT COUNT(*) AS n FROM (SELECT 1 FROM events WHERE owner_id = ? AND ${SQL_TS('occurred_at')} >= ? AND ${SQL_TS('occurred_at')} <= ? LIMIT ?)`
  ).get(ownerId, fromIso, toIso, cap + 1) as { n?: number } | undefined;
  return Number(row?.n ?? 0);
}

export function searchAuthorizedWindowEvents(
  store: MemoryCoreStore,
  ownerId: string,
  req: RecallRequest,
  auth: AuthContext,
  allowPlaybooks: boolean,
  targetCount: number,
  opts?: { textPredicate?: (body: string) => boolean; maxScanRows?: number }
): EventRecord[] {
  if (auth.restrictedNoPrivate || targetCount <= 0) return [];
  const limit = Math.max(1, Math.min(20, Math.trunc(req.limit ?? 5)));
  const hasText = Boolean(opts?.textPredicate);
  const batchSize = hasText ? Math.max(limit * 20, 500) : Math.max(limit * 10, 50);
  const maxScanRows = opts?.maxScanRows ?? (hasText ? 4000 : MAX_WINDOW_SCAN_ROWS);
  const maxBatches = hasText ? Math.ceil(maxScanRows / batchSize) + 1 : MAX_WINDOW_BATCHES;
  const workHint = req.workHint?.trim() || undefined;
  const hintComp = normalizeCompartment(workHint);
  const clauses: string[] = ['e.owner_id = ?', 'e.deleted_at IS NULL', 'e.body IS NOT NULL'];
  const baseParams: Array<string | number> = [ownerId];
  if (!allowPlaybooks) {
    clauses.push("e.kind NOT LIKE 'playbook\\_%' ESCAPE '\\'", "e.kind NOT LIKE 'playbook.%'");
  }
  if (req.occurredFrom) { clauses.push(`${SQL_TS('e.occurred_at')} >= ?`); baseParams.push(normalizeIsoUtc(req.occurredFrom)!); }
  if (req.occurredTo) { clauses.push(`${SQL_TS('e.occurred_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.occurredTo)!); }
  if (req.asOf) { clauses.push(`${SQL_TS('e.occurred_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.asOf)!); }
  if (req.knownAt) { clauses.push(`${SQL_TS('e.recorded_at')} <= ?`); baseParams.push(normalizeIsoUtc(req.knownAt)!); }
  const scope = buildEventScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const orderPrefix = req.preferTaskEvents ? `${TASK_EVENT_PRIORITY_SQL}, ` : '';
  const useInnerWorkJoin = Boolean(hintComp !== null && !auth.grantedEventIds?.length);
  const joinSql = useInnerWorkJoin
    ? 'JOIN event_context c ON c.event_id = e.event_id AND c.owner_id = e.owner_id'
    : 'LEFT JOIN event_context c ON c.event_id = e.event_id';
  const sql = `SELECT e.*, ${EVENT_CONTEXT_COLS}
    FROM events e ${joinSql}
    WHERE ${clauses.join(' AND ')} ${scope.sql} ${sens.sql}
    ORDER BY ${orderPrefix}${SQL_TS('e.occurred_at')} DESC, e.seq DESC LIMIT ? OFFSET ?`;
  const stmt = store.db.prepare(sql);
  const collected: EventRecord[] = [];
  for (let batch = 0, offset = 0; batch < maxBatches && offset < maxScanRows; batch += 1, offset += batchSize) {
    const rows = stmt.all(...baseParams, ...scope.params, ...sens.params, batchSize, offset) as Array<Record<string, unknown>>;
    if (rows.length === 0) break;
    for (const row of rows) {
      const ev = mapEventRow(row);
      if (ev.deletedAt || !ev.body || (!allowPlaybooks && isPlaybookKind(ev.kind))) continue;
      if (!matchesEventTemporal(ev, req) || !canReadEventRecord(auth, ev)) continue;
      if (workHint && normalizeCompartment(ev.context?.workId) !== hintComp && !auth.grantedEventIds?.includes(ev.eventId)) continue;
      if (opts?.textPredicate && !opts.textPredicate(ev.body)) continue;
      collected.push(ev);
      if (collected.length >= targetCount) return collected;
    }
    if (rows.length < batchSize) break;
  }
  return collected;
}

export function queryTimelineBatch(
  store: MemoryCoreStore,
  opts: {
    ownerId: string; snapshotSeq: number; fromNorm: string | null; toNorm: string | null;
    conversationId?: string; anchorAt: string | null; anchorId: string | null;
    order: 'ASC' | 'DESC'; batchSize: number;
  }
): Array<Record<string, unknown>> {
  const cmp = opts.order === 'ASC' ? '>' : '<';
  // Unary + on e.seq stops SQLite from preferring idx_events_owner_seq + temp B-tree over idx_events_owner_occurred_utc.
  const clauses = ['e.owner_id = ?', 'e.deleted_at IS NULL', '+e.seq <= ?'];
  const params: Array<string | number> = [opts.ownerId, opts.snapshotSeq];
  if (opts.fromNorm) { clauses.push(`${SQL_TS('e.occurred_at')} >= ?`); params.push(opts.fromNorm); }
  if (opts.toNorm) { clauses.push(`${SQL_TS('e.occurred_at')} <= ?`); params.push(opts.toNorm); }
  if (opts.conversationId) { clauses.push('c.conversation_id = ?'); params.push(opts.conversationId); }
  if (opts.anchorAt !== null && opts.anchorId !== null) {
    clauses.push(`(${SQL_TS('e.occurred_at')} ${cmp} ? OR (${SQL_TS('e.occurred_at')} = ? AND e.event_id ${cmp} ?))`);
    params.push(opts.anchorAt, opts.anchorAt, opts.anchorId);
  }
  params.push(opts.batchSize);
  return store.db.prepare(
    `SELECT e.*, ${EVENT_CONTEXT_COLS}
     FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE ${clauses.join(' AND ')}
     ORDER BY ${SQL_TS('e.occurred_at')} ${opts.order}, e.event_id ${opts.order} LIMIT ?`
  ).all(...params) as Array<Record<string, unknown>>;
}
