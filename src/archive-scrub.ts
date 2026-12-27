import type { DatabaseSync } from 'node:sqlite';
import { sha256Hex } from './tokenizer.js';

export function isForgottenMemoryRow(
  m: Record<string, unknown>,
  tombSet: ReadonlySet<string>
): boolean {
  const ownerId = String(m.owner_id ?? '');
  const memoryId = String(m.memory_id ?? '');
  const revision = Number(m.revision ?? 0);
  const wholeKey = `${ownerId}|${sha256Hex(`${ownerId}|memory|${memoryId}`)}`;
  const revKey = `${ownerId}|${sha256Hex(`${ownerId}|memory|${memoryId}|r${revision}`)}`;
  if (tombSet.has(wholeKey) || tombSet.has(revKey)) return true;
  return m.status === 'withdrawn' && m.value === '[deleted]';
}

export function scrubForgottenArchiveRowsInSnap(
  snap: DatabaseSync,
  events: ReadonlyArray<Record<string, unknown>>,
  memories: Array<Record<string, unknown>>,
  constraints: Array<Record<string, unknown>>,
  tombstones: ReadonlyArray<Record<string, unknown>>
): void {
  const tombSet = new Set(tombstones.map((t) => `${t.owner_id}|${t.key_hash}`));
  const deletedEventKeys = new Set<string>();
  for (const ev of events) {
    if (ev.deleted_at) deletedEventKeys.add(`${ev.owner_id}|${ev.event_id}`);
  }
  for (const t of tombstones) {
    if (t.target_kind === 'event' && t.target_id) {
      deletedEventKeys.add(`${t.owner_id}|${t.target_id}`);
    }
  }

  const updMem = snap.prepare(
    `UPDATE memories SET status = 'withdrawn', subject = '[deleted]', subject_key = ?, value = '[deleted]', source_event_ids_json = '[]', metadata_json = NULL, extensions_json = NULL, critical_extensions_json = NULL
     WHERE owner_id = ? AND memory_id = ? AND revision = ?`
  );
  for (const m of memories) {
    if (!isForgottenMemoryRow(m, tombSet)) continue;
    const ownerId = String(m.owner_id);
    const memoryId = String(m.memory_id);
    const revision = Number(m.revision);
    const scrubbedKey = `deleted:${memoryId}`;
    m.status = 'withdrawn';
    m.subject = '[deleted]';
    m.subject_key = scrubbedKey;
    m.value = '[deleted]';
    m.source_event_ids_json = '[]';
    m.metadata_json = null;
    m.extensions_json = null;
    m.critical_extensions_json = null;
    updMem.run(scrubbedKey, ownerId, memoryId, revision);
  }

  const updCst = snap.prepare(
    `UPDATE constraints SET status = 'withdrawn', action_key = 'deleted', summary = '[deleted]'
     WHERE owner_id = ? AND constraint_id = ?`
  );
  for (const c of constraints) {
    const ownerId = String(c.owner_id);
    const isForgottenCst =
      (c.status === 'withdrawn' && c.summary === '[deleted]')
      || deletedEventKeys.has(`${ownerId}|${c.source_event_id}`);
    if (!isForgottenCst) continue;
    c.status = 'withdrawn';
    c.action_key = 'deleted';
    c.summary = '[deleted]';
    updCst.run(ownerId, String(c.constraint_id));
  }
}
