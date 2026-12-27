import type { MutationStorePort } from './store-mutations-inner.js';
import { tokenizeForFts } from './tokenizer.js';

interface RepairRow {
  revision: number;
  status: string;
  subject: string;
  value: string;
  applies_to: string;
  valid_from: string;
  valid_to: string | null;
}

/**
 * Re-stitch bitemporal intervals for surviving current-knowledge slices of a memory
 * after one or more revisions are withdrawn (e.g. forgetting the latest decision restores
 * the prior valid revision as active; forgetting a middle revision closes the gap).
 */
export function repairMemoryTimelineAfterWithdrawInTx(
  store: MutationStorePort,
  ownerId: string,
  memoryId: string,
  nowIso: string,
  opts?: { enqueueSidecarJob?: boolean }
): number {
  const enqueueSidecar = opts?.enqueueSidecarJob !== false;
  const rows = store.db.prepare(
    `SELECT revision, status, subject, value, applies_to, valid_from, valid_to
     FROM memories
     WHERE owner_id = ? AND memory_id = ? AND recorded_to IS NULL AND status IN ('active', 'superseded', 'quarantined')
     ORDER BY strftime('%Y-%m-%dT%H:%M:%fZ', valid_from) ASC, revision ASC`
  ).all(ownerId, memoryId) as unknown as RepairRow[];
  if (rows.length === 0 || rows.some((r) => r.status === 'quarantined')) return 0;

  let repaired = 0;
  const updMem = store.db.prepare(
    'UPDATE memories SET status = ?, valid_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?'
  );
  const delFts = store.db.prepare(
    'DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?'
  );
  const insFts = store.db.prepare(
    'INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)'
  );
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    const expectedValidTo = i < rows.length - 1 ? rows[i + 1].valid_from : null;
    const expectedStatus = i === rows.length - 1 ? 'active' : 'superseded';
    if (row.valid_to === expectedValidTo && row.status === expectedStatus) continue;
    updMem.run(expectedStatus, expectedValidTo, ownerId, memoryId, row.revision);
    delFts.run(ownerId, memoryId, row.revision);
    insFts.run(memoryId, row.revision, ownerId, row.applies_to, tokenizeForFts(`${row.subject} ${row.value}`));
    const seq = store.nextSeq(ownerId);
    store.recordChange(ownerId, seq, 'memory', memoryId, 'memory_corrected', row.revision, null, nowIso);
    if (enqueueSidecar) store.enqueueJob(ownerId, 'memory', memoryId, row.revision, 'upsert_memory', nowIso);
    repaired += 1;
  }
  return repaired;
}
