import { scanRebuildBatches } from './change-stream.js';
import { getDatasetInfo } from './dataset-lineage.js';
import { DEFAULT_LOCAL_EGRESS_POLICY, evaluateEgress } from './egress-policy.js';
import { regenerateMemoryFromEvidence } from './memory-regenerate.js';
import type { SidecarEngineAdapter, SidecarIngestItem } from './sidecar.js';
import type { MemoryCoreStore } from './store.js';

export interface JobRow {
  job_id: string; owner_id: string; target_kind: 'event' | 'memory' | 'artifact';
  target_id: string; revision: number | null; action: string; state: string;
  attempts: number; next_run_at: string; lease_until: string | null; updated_at: string;
}

export function claimJobBatch(
  store: MemoryCoreStore,
  nowIso: string,
  leaseMs: number,
  batchSize: number
): JobRow[] {
  const leaseUntil = new Date(Date.now() + leaseMs).toISOString();
  return store.tx(() => {
    const rows = store.db.prepare(
      `SELECT j.* FROM jobs j LEFT JOIN engine_state es ON es.owner_id = j.owner_id
       WHERE j.state IN ('pending', 'failed', 'running')
         AND j.action != 'cognition_extract'
         AND (j.state != 'running' OR j.lease_until IS NULL OR j.lease_until <= ?)
         AND j.next_run_at <= ? AND COALESCE(es.engine_status, 'ok') != 'quarantined'
       ORDER BY CASE WHEN j.action = 'remove_memory' THEN 0 WHEN j.action = 'regenerate_memory' THEN 1 WHEN j.action = 'remove_event' THEN 2 ELSE 3 END, j.updated_at ASC, j.rowid ASC LIMIT ?`
    ).all(nowIso, nowIso, batchSize) as unknown as JobRow[];
    const stmt = store.db.prepare(
      `UPDATE jobs SET state = 'running', attempts = attempts + 1, lease_until = ?, updated_at = ? WHERE job_id = ?`
    );
    for (const row of rows) {
      stmt.run(leaseUntil, nowIso, row.job_id);
      row.attempts += 1;
    }
    return rows;
  });
}

function claimActionJobBatch(
  store: MemoryCoreStore,
  action: string,
  nowIso: string,
  leaseMs: number,
  batchSize: number
): JobRow[] {
  const leaseUntil = new Date(Date.now() + leaseMs).toISOString();
  return store.tx(() => {
    const rows = store.db.prepare(
      `SELECT * FROM jobs
       WHERE state IN ('pending', 'failed', 'running')
         AND action = ?
         AND (state != 'running' OR lease_until IS NULL OR lease_until <= ?)
         AND next_run_at <= ?
       ORDER BY updated_at ASC, rowid ASC LIMIT ?`
    ).all(action, nowIso, nowIso, batchSize) as unknown as JobRow[];
    const stmt = store.db.prepare(
      `UPDATE jobs SET state = 'running', attempts = attempts + 1, lease_until = ?, updated_at = ? WHERE job_id = ?`
    );
    for (const row of rows) { stmt.run(leaseUntil, nowIso, row.job_id); row.attempts += 1; }
    return rows;
  });
}

export function claimCognitionJobBatch(
  store: MemoryCoreStore,
  nowIso: string,
  leaseMs: number,
  batchSize: number
): JobRow[] {
  return claimActionJobBatch(store, 'cognition_extract', nowIso, leaseMs, batchSize);
}

export function markJobFailedRecord(
  store: MemoryCoreStore,
  job: JobRow,
  isDead: boolean,
  error: string,
  baseBackoffMs: number,
  maxBackoffMs: number
): void {
  const nowMs = Date.now();
  const backoff = Math.min(maxBackoffMs, baseBackoffMs * (2 ** Math.max(0, job.attempts - 1)));
  const nextRunAt = new Date(nowMs + backoff).toISOString();
  const nowIso = new Date(nowMs).toISOString();
  store.db.prepare(`UPDATE jobs SET state = ?, next_run_at = ?, lease_until = NULL, updated_at = ? WHERE job_id = ?`)
    .run(isDead ? 'dead' : 'failed', nextRunAt, nowIso, job.job_id);
  if (isDead) {
    store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
      .run(
        job.owner_id,
        'job_dead',
        JSON.stringify({ jobId: job.job_id, action: job.action, targetId: job.target_id, attempts: job.attempts, error }),
        nowIso
      );
  }
}

export async function processSidecarJob(
  store: MemoryCoreStore,
  sidecar: SidecarEngineAdapter,
  job: JobRow
): Promise<'done' | 'defer' | 'quarantine'> {
  const ownerId = job.owner_id;
  if (job.action === 'remove_event' || job.action === 'remove_memory') {
    const kind = job.action === 'remove_memory' ? 'memory' : 'event';
    await sidecar.remove(ownerId, kind, job.target_id, job.revision ?? undefined);
    if (job.action === 'remove_event') {
      const pendingSib = store.db.prepare(
        `SELECT 1 FROM jobs WHERE owner_id = ? AND action IN ('remove_memory', 'regenerate_memory') AND state IN ('pending', 'running', 'failed') LIMIT 1`
      ).get(ownerId);
      if (pendingSib) return 'defer';
    }
    const check = await sidecar.verifyRemoval(ownerId, kind, job.target_id, job.revision ?? undefined);
    if (!check.clean) {
      store.setEngineState(ownerId, { engineStatus: 'quarantined' });
      store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
        .run(
          ownerId,
          'sidecar_quarantined',
          JSON.stringify({ jobId: job.job_id, targetKind: kind, targetId: job.target_id, residualIds: check.residualIds, detail: check.detail ?? null }),
          new Date().toISOString()
        );
      return 'quarantine';
    }
    return 'done';
  }
  const policy = sidecar.egressPolicy ?? DEFAULT_LOCAL_EGRESS_POLICY;
  if (job.action === 'index_event') {
    const ev = store.getEventById(ownerId, job.target_id);
    if (!ev || ev.deletedAt || !ev.body) {
      await sidecar.remove(ownerId, 'event', job.target_id);
      return 'done';
    }
    const decision = evaluateEgress(policy, { sensitivity: ev.sensitivity, scope: ev.context?.workId ?? null, deleted: false });
    if (!decision.allowed) {
      await sidecar.remove(ownerId, 'event', job.target_id);
      return 'done';
    }
    await sidecar.ingest(ownerId, {
      targetKind: 'event', targetId: ev.eventId, text: ev.body, occurredAt: ev.occurredAt,
      workId: ev.context?.workId, sensitivity: ev.sensitivity,
      metadata: { kind: ev.kind, actor: ev.actor, seq: ev.seq, sensitivity: ev.sensitivity },
    });
    return 'done';
  }
  if (job.action === 'index_memory' || job.action === 'upsert_memory' || job.action === 'regenerate_memory') {
    let mem = store.getMemoryById(ownerId, job.target_id, job.revision ?? undefined);
    if (!mem || mem.status === 'withdrawn') {
      await sidecar.remove(ownerId, 'memory', job.target_id, job.revision ?? undefined);
      return 'done';
    }
    if (job.action === 'regenerate_memory' && mem.status === 'quarantined') {
      const regen = regenerateMemoryFromEvidence(store, ownerId, mem.memoryId, mem.revision, { enqueueSidecarJob: true });
      if (regen.status !== 'restored' || !regen.memory) {
        await sidecar.remove(ownerId, 'memory', mem.memoryId, mem.revision);
        return 'done';
      }
      mem = regen.memory;
    } else if (mem.status === 'quarantined') {
      await sidecar.remove(ownerId, 'memory', mem.memoryId, mem.revision);
      return 'done';
    }
    const decision = evaluateEgress(policy, { sensitivity: mem.sensitivity, scope: mem.appliesTo, deleted: false });
    if (job.action === 'regenerate_memory' || job.action === 'upsert_memory' || !decision.allowed) {
      await sidecar.remove(ownerId, 'memory', mem.memoryId, mem.revision);
    }
    if (!decision.allowed) return 'done';
    await sidecar.ingest(ownerId, {
      targetKind: 'memory', targetId: mem.memoryId, revision: mem.revision,
      text: `${mem.subject}: ${mem.value}`, occurredAt: mem.validFrom,
      workId: mem.appliesTo, sensitivity: mem.sensitivity,
      metadata: { kind: mem.kind, basis: mem.basis, seq: mem.seq, sensitivity: mem.sensitivity, source_event_ids: mem.sourceEventIds },
    });
    if (job.action === 'regenerate_memory') {
      store.db.prepare(
        `UPDATE jobs SET state = 'done', lease_until = NULL, updated_at = ?
         WHERE owner_id = ? AND target_kind = 'memory' AND target_id = ? AND (revision IS NULL OR revision = ?) AND action = 'upsert_memory' AND state = 'pending'`
      ).run(new Date().toISOString(), ownerId, mem.memoryId, mem.revision);
    }
  }
  return 'done';
}

export function processLocalRegenerateJobs(
  store: MemoryCoreStore,
  nowIso: string,
  leaseMs: number,
  batchSize: number,
  maxAttempts: number,
  baseBackoffMs: number,
  maxBackoffMs: number
): { claimed: number; completed: number; retried: number; dead: number } {
  const rows = claimActionJobBatch(store, 'regenerate_memory', nowIso, leaseMs, batchSize);
  let completed = 0;
  let retried = 0;
  let dead = 0;
  for (const job of rows) {
    try {
      const mem = store.getMemoryById(job.owner_id, job.target_id, job.revision ?? undefined);
      if (mem && mem.status === 'quarantined') {
        regenerateMemoryFromEvidence(store, job.owner_id, mem.memoryId, mem.revision, { enqueueSidecarJob: true });
      }
      store.db.prepare(`UPDATE jobs SET state = 'done', lease_until = NULL, updated_at = ? WHERE job_id = ?`).run(new Date().toISOString(), job.job_id);
      completed += 1;
    } catch (err) {
      const isDead = job.attempts >= maxAttempts;
      markJobFailedRecord(store, job, isDead, err instanceof Error ? err.message : String(err), baseBackoffMs, maxBackoffMs);
      if (isDead) dead += 1; else retried += 1;
    }
  }
  return { claimed: rows.length, completed, retried, dead };
}

export async function streamRebuildSidecar(
  store: MemoryCoreStore,
  sidecar: SidecarEngineAdapter,
  ownerId: string,
  snapshotSeq: number,
  batchSize = 200
): Promise<{ rebuiltCount: number }> {
  const policy = sidecar.egressPolicy ?? DEFAULT_LOCAL_EGRESS_POLICY;
  if (sidecar.clearBank) {
    await sidecar.clearBank(ownerId);
    let rebuiltCount = 0;
    for (const rawBatch of scanRebuildBatches(store, ownerId, snapshotSeq, batchSize)) {
      const allowed: SidecarIngestItem[] = rawBatch.filter((it) =>
        evaluateEgress(policy, { sensitivity: it.sensitivity, scope: it.workId ?? null, deleted: false }).allowed
      );
      if (allowed.length === 0) continue;
      if (sidecar.ingestBatch) {
        const res = await sidecar.ingestBatch(ownerId, allowed);
        rebuiltCount += res.count;
      } else {
        for (const it of allowed) { await sidecar.ingest(ownerId, it); rebuiltCount += 1; }
      }
    }
    return { rebuiltCount };
  }
  const items: SidecarIngestItem[] = [];
  for (const rawBatch of scanRebuildBatches(store, ownerId, snapshotSeq, batchSize)) {
    for (const it of rawBatch) {
      if (evaluateEgress(policy, { sensitivity: it.sensitivity, scope: it.workId ?? null, deleted: false }).allowed) {
        items.push(it);
      }
    }
  }
  return sidecar.rebuildBank(ownerId, items);
}

export function finalizeRebuildState(
  store: MemoryCoreStore,
  ownerId: string,
  snapshotSeq: number,
  rebuiltCount: number,
  preRemoveIds: readonly string[]
): void {
  store.tx(() => {
    const doneAt = new Date().toISOString();
    store.db.prepare(
      `UPDATE jobs SET state = 'done', lease_until = NULL, updated_at = ?
       WHERE owner_id = ? AND state IN ('pending', 'failed', 'dead')
         AND action NOT IN ('remove_event', 'remove_memory', 'regenerate_memory', 'cognition_extract')
         AND (
           (target_kind = 'event' AND EXISTS (
             SELECT 1 FROM events e WHERE e.owner_id = jobs.owner_id AND e.event_id = jobs.target_id AND e.seq <= ?
           ))
           OR (target_kind = 'memory' AND EXISTS (
             SELECT 1 FROM memories m WHERE m.owner_id = jobs.owner_id AND m.memory_id = jobs.target_id AND (jobs.revision IS NULL OR m.revision = jobs.revision) AND m.seq <= ?
           ))
         )`
    ).run(doneAt, ownerId, snapshotSeq, snapshotSeq);
    if (preRemoveIds.length > 0) {
      const ph = preRemoveIds.map(() => '?').join(', ');
      store.db.prepare(
        `UPDATE jobs SET state = 'done', lease_until = NULL, updated_at = ? WHERE owner_id = ? AND job_id IN (${ph})`
      ).run(doneAt, ownerId, ...preRemoveIds);
    }
    const { generationId } = getDatasetInfo(store.db);
    store.setEngineState(ownerId, { engineStatus: 'ok', indexedThrough: snapshotSeq, generationId });
    store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
      .run(ownerId, 'sidecar_rebuilt', JSON.stringify({ rebuiltCount, snapshotSeq, generationId }), doneAt);
  });
}
