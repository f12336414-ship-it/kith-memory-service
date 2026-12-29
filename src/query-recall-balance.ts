import { canReadEventRecord } from './query-access.js';
import { isPlaybookKind } from './query-helpers.js';
import { matchesEventTemporal, parseIsoMs, SQL_TS } from './query-temporal.js';
import { EVENT_CONTEXT_COLS } from './row-mappers.js';
import { normalizeCompartment } from './sensitivity.js';
import { mapEventRow, type MemoryCoreStore } from './store.js';
import type { AuthContext, EventRecord, RecallItem, RecallRequest } from './types.js';

function isUserPrefItem(item: RecallItem): boolean {
  return (item.targetKind === 'memory' && (item.kind === 'constraint' || item.kind === 'preference' || item.basis === 'user_explicit'))
    || item.kind === 'memory.owner_correction';
}

function isUserUtteranceItem(item: RecallItem): boolean {
  return item.targetKind === 'event' && (item.kind === 'chat.user' || item.kind === 'user_message');
}

export function balanceDefaultRecall(items: readonly RecallItem[], limit: number): RecallItem[] {
  if (items.length <= 1 || limit <= 0) return [...items];
  const indexed = items.map((item, idx) => ({ item, idx, key: `${item.targetKind}:${item.id}:${item.revision ?? 0}` }));
  const prefs = indexed.filter((x) => isUserPrefItem(x.item));
  const userEvents = indexed
    .filter((x) => isUserUtteranceItem(x.item))
    .sort((a, b) => (Number(a.item.source === 'sidecar') - Number(b.item.source === 'sidecar')) || ((parseIsoMs(b.item.occurredAt) ?? 0) - (parseIsoMs(a.item.occurredAt) ?? 0)) || (a.idx - b.idx));
  const prefCap = Math.min(2, limit);
  const userCap = limit <= 2 ? Math.min(1, limit) : Math.min(2, limit);
  const picked = new Map<string, RecallItem>();
  const add = (entry: { key: string; item: RecallItem }) => {
    if (picked.size < limit && !picked.has(entry.key)) picked.set(entry.key, entry.item);
  };
  for (const e of prefs.slice(0, prefCap)) add(e);
  for (const e of userEvents.slice(0, userCap)) add(e);
  for (const e of indexed) add(e);
  return [...picked.values(), ...indexed.filter((e) => !picked.has(e.key)).map((e) => e.item)];
}

export function appendSupplementalUserEventsFts(opts: {
  store: MemoryCoreStore;
  req: RecallRequest;
  auth: AuthContext;
  clauses: readonly string[];
  baseParams: ReadonlyArray<string | number>;
  scope: { sql: string; params: ReadonlyArray<string | number> };
  sens: { sql: string; params: ReadonlyArray<string | number> };
  allowPlaybooks: boolean;
  workHint?: string;
  hintComp: string | null;
  collected: EventRecord[];
  matchesBody: (body: string) => boolean;
}): void {
  const { store, req, auth, clauses, baseParams, scope, sens, allowPlaybooks, workHint, hintComp, collected, matchesBody } = opts;
  if (collected.some((ev) => ev.kind === 'chat.user' || ev.kind === 'user_message' || ev.kind === 'memory.owner_correction')) return;
  const userSql = `SELECT e.*, ${EVENT_CONTEXT_COLS}
    FROM events_fts f
    CROSS JOIN events e ON e.event_id = f.event_id
    LEFT JOIN event_context c ON c.event_id = e.event_id
    WHERE ${clauses.join(' AND ')} AND e.kind IN ('chat.user', 'user_message', 'memory.owner_correction') ${scope.sql} ${sens.sql}
    ORDER BY ${SQL_TS('e.occurred_at')} DESC, e.seq DESC LIMIT 8`;
  const userRows = store.db.prepare(userSql).all(...baseParams, ...scope.params, ...sens.params) as Array<Record<string, unknown>>;
  const seenIds = new Set(collected.map((ev) => ev.eventId));
  let added = 0;
  for (const row of userRows) {
    const ev = mapEventRow(row);
    if (seenIds.has(ev.eventId) || ev.deletedAt || !ev.body || (!allowPlaybooks && isPlaybookKind(ev.kind))) continue;
    if (!matchesEventTemporal(ev, req) || !canReadEventRecord(auth, ev)) continue;
    if (workHint && normalizeCompartment(ev.context?.workId) !== hintComp && !auth.grantedEventIds?.includes(ev.eventId)) continue;
    if (!matchesBody(ev.body)) continue;
    collected.push(ev);
    seenIds.add(ev.eventId);
    if (++added >= 2) break;
  }
}
