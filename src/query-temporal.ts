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

export const LATEST_AT_KNOWN_AT_SQL =
  `NOT EXISTS (SELECT 1 FROM memories m2 WHERE m2.owner_id = m.owner_id AND m2.memory_id = m.memory_id`
  + ` AND m2.status != 'withdrawn' AND m2.status != 'quarantined'`
  + ` AND m2.recorded_at <= ? AND (m2.recorded_to IS NULL OR m2.recorded_to > ?)`
  + ` AND (m2.valid_from > m.valid_from OR (m2.valid_from = m.valid_from AND m2.revision > m.revision)))`;

const MAX_WINDOW_BATCHES = 10;
const MAX_WINDOW_SCAN_ROWS = 2000;

export function buildSensitivityClause(auth: AuthContext, col: string): { sql: string; params: string[] } {
  const allowed = getEffectiveSensitivities(auth);
  if (allowed.length === 0) return { sql: 'AND 0', params: [] };
  const placeholders = allowed.map(() => '?').join(', ');
  return { sql: `AND ${col} IN (${placeholders})`, params: allowed };
}

export function matchesEventTemporal(ev: EventRecord, req: RecallRequest): boolean {
  if (req.asOf && ev.occurredAt > req.asOf) return false;
  if (req.knownAt && ev.recordedAt > req.knownAt) return false;
  if (req.occurredFrom && ev.occurredAt < req.occurredFrom) return false;
  if (req.occurredTo && ev.occurredAt > req.occurredTo) return false;
  return true;
}

export function isLatestMemoryAtKnownAt(
  store: MemoryCoreStore,
  ownerId: string,
  m: MemoryRecord,
  knownAt: string
): boolean {
  const row = store.db.prepare(
    `SELECT 1 FROM memories m WHERE m.owner_id = ? AND m.memory_id = ? AND m.revision = ? AND ${LATEST_AT_KNOWN_AT_SQL} LIMIT 1`
  ).get(ownerId, m.memoryId, m.revision, knownAt, knownAt);
  return Boolean(row);
}

export function filterHistoricalSourceEventIds(
  store: MemoryCoreStore,
  ownerId: string,
  items: RecallItem[],
  req: RecallRequest
): RecallItem[] {
  if (!req.knownAt) return items;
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
  const tsById = new Map(rows.map((r) => [r.event_id, { occurredAt: r.occurred_at, recordedAt: r.recorded_at }]));
  const knownAt = req.knownAt;
  const asOf = req.asOf;
  return items.map((item) => {
    if (item.targetKind !== 'memory' || item.sourceEventIds.length === 0) return item;
    const filtered = item.sourceEventIds.filter((eid) => {
      const meta = tsById.get(eid);
      if (!meta || meta.recordedAt > knownAt) return false;
      return !asOf || meta.occurredAt <= asOf;
    });
    return filtered.length === item.sourceEventIds.length ? item : { ...item, sourceEventIds: filtered };
  });
}

export function searchAuthorizedWindowEvents(
  store: MemoryCoreStore,
  ownerId: string,
  req: RecallRequest,
  auth: AuthContext,
  allowPlaybooks: boolean,
  targetCount: number
): EventRecord[] {
  if (auth.restrictedNoPrivate || targetCount <= 0) return [];
  const limit = Math.max(1, Math.min(20, Math.trunc(req.limit ?? 5)));
  const batchSize = Math.max(limit * 10, 50);
  const workHint = req.workHint?.trim() || undefined;
  const hintComp = normalizeCompartment(workHint);
  const clauses: string[] = ['e.owner_id = ?', 'e.deleted_at IS NULL', 'e.body IS NOT NULL'];
  const baseParams: Array<string | number> = [ownerId];
  if (!allowPlaybooks) {
    clauses.push("e.kind NOT LIKE 'playbook\\_%' ESCAPE '\\'", "e.kind NOT LIKE 'playbook.%'");
  }
  if (req.occurredFrom) { clauses.push('e.occurred_at >= ?'); baseParams.push(req.occurredFrom); }
  if (req.occurredTo) { clauses.push('e.occurred_at <= ?'); baseParams.push(req.occurredTo); }
  if (req.asOf) { clauses.push('e.occurred_at <= ?'); baseParams.push(req.asOf); }
  if (req.knownAt) { clauses.push('e.recorded_at <= ?'); baseParams.push(req.knownAt); }
  const scope = buildEventScopeClause(auth, workHint);
  const sens = buildSensitivityClause(auth, 'e.sensitivity');
  const sql = `SELECT e.*, ${EVENT_CONTEXT_COLS}
    FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
    WHERE ${clauses.join(' AND ')} ${scope.sql} ${sens.sql}
    ORDER BY e.occurred_at DESC, e.seq DESC LIMIT ? OFFSET ?`;
  const stmt = store.db.prepare(sql);
  const collected: EventRecord[] = [];
  for (let batch = 0, offset = 0; batch < MAX_WINDOW_BATCHES && offset < MAX_WINDOW_SCAN_ROWS; batch += 1, offset += batchSize) {
    const rows = stmt.all(...baseParams, ...scope.params, ...sens.params, batchSize, offset) as Array<Record<string, unknown>>;
    if (rows.length === 0) break;
    for (const row of rows) {
      const ev = mapEventRow(row);
      if (ev.deletedAt || !ev.body || (!allowPlaybooks && isPlaybookKind(ev.kind))) continue;
      if (!matchesEventTemporal(ev, req) || !canReadEventRecord(auth, ev)) continue;
      if (workHint && normalizeCompartment(ev.context?.workId) !== hintComp && !auth.grantedEventIds?.includes(ev.eventId)) continue;
      collected.push(ev);
      if (collected.length >= targetCount) return collected;
    }
    if (rows.length < batchSize) break;
  }
  return collected;
}
