import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { resolveClaimAccessInTx } from './claim-access.js';
import { assertStoreCorrectionBasisAllowed } from './provenance-policy.js';
import { mapMemoryRow } from './row-mappers.js';
import type { Sensitivity } from './sensitivity.js';
import { tokenizeForFts } from './tokenizer.js';
import {
  assertSupportedCriticalExtensions,
  assertValidSensitivity,
  type EntityKind,
  MemoryError,
  type MemoryCorrectionInput,
  type MemoryInput,
  type MemoryRecord,
} from './types.js';

export { resolveClaimAccessInTx };

export interface MutationStorePort {
  readonly db: DatabaseSync;
  tx<T>(fn: () => T): T;
  ensureOwner(ownerId: string): void;
  nextSeq(ownerId: string): number;
  recordChange(ownerId: string, seq: number, targetKind: EntityKind, targetId: string, operation: string, revision: number | null, tombstoneKeyHash: string | null, nowIso: string): void;
  enqueueJob(ownerId: string, targetKind: EntityKind, targetId: string, revision: number | null, action: string, nowIso: string): void;
  getMemoryById(ownerId: string, memoryId: string, revision?: number): MemoryRecord | null;
}

export function assertValidTemporalInterval(validFrom: string, validTo: string | null | undefined): void {
  if (validTo === null || validTo === undefined) return;
  const fromMs = Date.parse(validFrom);
  const toMs = Date.parse(validTo);
  if (Number.isFinite(fromMs) && Number.isFinite(toMs) && toMs < fromMs) {
    throw new MemoryError('INVALID_TEMPORAL_INTERVAL', 'validTo cannot precede validFrom', 400);
  }
}

export function nextMonotonicIso(prevIso: string, nowIso: string): string {
  const prevMs = Date.parse(prevIso);
  const nowMs = Date.parse(nowIso);
  if (Number.isFinite(prevMs) && (!Number.isFinite(nowMs) || nowMs <= prevMs)) {
    return new Date(prevMs + 1).toISOString();
  }
  return Number.isFinite(nowMs) ? new Date(nowMs).toISOString() : nowIso;
}

function isStrictlyAfter(candidateIso: string, baseIso: string): boolean {
  const candMs = Date.parse(candidateIso);
  const baseMs = Date.parse(baseIso);
  if (Number.isFinite(candMs) && Number.isFinite(baseMs)) return candMs > baseMs;
  return candidateIso > baseIso;
}

function insertClosedBeliefCopyInTx(
  store: MutationStorePort,
  ownerId: string,
  prev: MemoryRecord,
  copyRev: number,
  validTo: string,
  effNow: string
): void {
  const metaJson = prev.metadata ? JSON.stringify(prev.metadata) : null;
  const extJson = prev.extensions ? JSON.stringify(prev.extensions) : null;
  const critJson = prev.criticalExtensions ? JSON.stringify(prev.criticalExtensions) : null;
  store.db.prepare(
    `INSERT INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'superseded', ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    prev.memoryId, copyRev, ownerId, prev.kind, prev.subjectKey, prev.subject, prev.value, prev.appliesTo,
    prev.basis, prev.generatorVersion, prev.validFrom, validTo, effNow, prev.seq,
    JSON.stringify(prev.sourceEventIds), JSON.stringify(prev.artifactIds), metaJson, prev.sensitivity, extJson, critJson
  );
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
    .run(prev.memoryId, copyRev, ownerId, prev.appliesTo, tokenizeForFts(`${prev.subject} ${prev.value}`));
}

export function createMemoryNoTx(store: MutationStorePort, ownerId: string, input: MemoryInput): MemoryRecord {
  assertSupportedCriticalExtensions(input.criticalExtensions);
  const explicitSens = assertValidSensitivity(input.sensitivity);
  assertValidTemporalInterval(input.validFrom, input.validTo);
  store.ensureOwner(ownerId);
  const memoryId = input.memoryId ?? `mem_${randomUUID()}`;
  const existing = store.db.prepare('SELECT MAX(revision) AS max_rev FROM memories WHERE owner_id = ? AND memory_id = ?')
    .get(ownerId, memoryId) as { max_rev: number | null };
  if (existing.max_rev !== null) {
    throw new MemoryError('MEMORY_EXISTS', `Memory ${memoryId} already exists; use correctMemory`, 409);
  }
  const now = new Date().toISOString();
  const seq = store.nextSeq(ownerId);
  const artifactIds = input.artifactIds ?? [];
  const { appliesTo, sensitivity } = resolveClaimAccessInTx(
    store.db, ownerId, input.sourceEventIds, artifactIds, input.appliesTo, explicitSens
  );
  const metaJson = input.metadata ? JSON.stringify(input.metadata) : null;
  const extJson = input.extensions ? JSON.stringify(input.extensions) : null;
  const critJson = input.criticalExtensions ? JSON.stringify(input.criticalExtensions) : null;
  store.db.prepare(
    `INSERT INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json)
     VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    memoryId, ownerId, input.kind, input.subjectKey, input.subject, input.value, appliesTo,
    input.basis, input.generatorVersion, input.validFrom, input.validTo ?? null, now, seq,
    JSON.stringify(input.sourceEventIds), JSON.stringify(artifactIds), metaJson, sensitivity, extJson, critJson
  );
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, 1, ?, ?, ?)')
    .run(memoryId, ownerId, appliesTo, tokenizeForFts(`${input.subject} ${input.value}`));
  for (const evtId of input.sourceEventIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`)
      .run(ownerId, memoryId, evtId, now);
  }
  for (const artId of artifactIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'references', 'artifact', ?, ?)`)
      .run(ownerId, memoryId, artId, now);
  }
  store.recordChange(ownerId, seq, 'memory', memoryId, 'memory_added', 1, null, now);
  store.enqueueJob(ownerId, 'memory', memoryId, 1, 'index_memory', now);
  return store.getMemoryById(ownerId, memoryId, 1)!;
}

export function correctMemoryNoTx(store: MutationStorePort, ownerId: string, input: MemoryCorrectionInput): MemoryRecord {
  assertSupportedCriticalExtensions(input.criticalExtensions);
  const explicitSens = assertValidSensitivity(input.sensitivity);
  assertStoreCorrectionBasisAllowed(store.db, ownerId, input.basis, input.sourceEventIds);
  const activeRow = store.db.prepare(
    `SELECT * FROM memories WHERE owner_id = ? AND memory_id = ? AND status = 'active' AND recorded_to IS NULL ORDER BY strftime('%Y-%m-%dT%H:%M:%fZ', valid_from) DESC, revision DESC LIMIT 1`
  ).get(ownerId, input.memoryId) as Record<string, unknown> | undefined;
  const latest = activeRow ? mapMemoryRow(activeRow) : store.getMemoryById(ownerId, input.memoryId);
  if (!latest) throw new MemoryError('MEMORY_NOT_FOUND', `Memory not found: ${input.memoryId}`, 404);
  if (latest.status === 'quarantined') {
    throw new MemoryError('MEMORY_QUARANTINED', `Memory ${input.memoryId} is quarantined pending regeneration`, 409);
  }
  if (latest.revision !== input.expectedRevision) {
    throw new MemoryError('REVISION_CONFLICT', `Expected revision ${input.expectedRevision}, found ${latest.revision}`, 409);
  }
  const nextValidFrom = input.retroactive ? latest.validFrom : input.effectiveFrom;
  const nextValidTo = input.retroactive ? latest.validTo : null;
  if (!input.retroactive) assertValidTemporalInterval(latest.validFrom, input.effectiveFrom);
  assertValidTemporalInterval(nextValidFrom, nextValidTo);
  const effNow = nextMonotonicIso(latest.recordedAt, new Date().toISOString());
  const maxRevRow = store.db.prepare('SELECT MAX(revision) AS max_rev FROM memories WHERE owner_id = ? AND memory_id = ?')
    .get(ownerId, latest.memoryId) as { max_rev: number | null };
  const baseNextRev = Math.max(latest.revision, Number(maxRevRow.max_rev ?? latest.revision)) + 1;
  const seq = store.nextSeq(ownerId);

  // Append-only bitemporal close: close prior belief's transaction time without mutating valid_to in place.
  store.db.prepare(`UPDATE memories SET status = 'superseded', recorded_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?`)
    .run(effNow, ownerId, latest.memoryId, latest.revision);
  let nextRev = baseNextRev;
  if (!input.retroactive && isStrictlyAfter(input.effectiveFrom, latest.validFrom)) {
    insertClosedBeliefCopyInTx(store, ownerId, latest, baseNextRev, input.effectiveFrom, effNow);
    nextRev = baseNextRev + 1;
  }

  const subject = input.subject ?? latest.subject;
  const artifactIds = input.artifactIds ?? latest.artifactIds;
  const requestedAppliesTo = input.appliesTo ?? latest.appliesTo;
  const { appliesTo, sensitivity } = resolveClaimAccessInTx(
    store.db, ownerId, input.sourceEventIds, artifactIds, requestedAppliesTo, explicitSens, latest
  );
  const metaJson = input.metadata !== undefined
    ? (input.metadata ? JSON.stringify(input.metadata) : null)
    : (latest.metadata ? JSON.stringify(latest.metadata) : null);
  const extJson = input.extensions !== undefined
    ? (input.extensions ? JSON.stringify(input.extensions) : null)
    : (latest.extensions ? JSON.stringify(latest.extensions) : null);
  const critJson = input.criticalExtensions !== undefined
    ? (input.criticalExtensions ? JSON.stringify(input.criticalExtensions) : null)
    : (latest.criticalExtensions ? JSON.stringify(latest.criticalExtensions) : null);
  store.db.prepare(
    `INSERT INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    latest.memoryId, nextRev, ownerId, latest.kind, latest.subjectKey, subject, input.value, appliesTo,
    input.basis, input.generatorVersion ?? latest.generatorVersion, nextValidFrom, nextValidTo, effNow, seq,
    JSON.stringify(input.sourceEventIds), JSON.stringify(artifactIds), metaJson, sensitivity, extJson, critJson
  );
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
    .run(latest.memoryId, nextRev, ownerId, appliesTo, tokenizeForFts(`${subject} ${input.value}`));
  for (const evtId of input.sourceEventIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`)
      .run(ownerId, latest.memoryId, evtId, effNow);
  }
  store.recordChange(ownerId, seq, 'memory', latest.memoryId, 'memory_corrected', nextRev, null, effNow);
  store.enqueueJob(ownerId, 'memory', latest.memoryId, nextRev, 'index_memory', effNow);
  return store.getMemoryById(ownerId, latest.memoryId, nextRev)!;
}

export function withdrawMemoryNoTx(
  store: MutationStorePort,
  ownerId: string,
  memoryId: string,
  expectedRevision: number,
  reason?: string
): MemoryRecord {
  const latest = store.getMemoryById(ownerId, memoryId);
  if (!latest) throw new MemoryError('MEMORY_NOT_FOUND', `Memory not found: ${memoryId}`, 404);
  if (latest.revision !== expectedRevision) {
    throw new MemoryError('REVISION_CONFLICT', `Expected revision ${expectedRevision}, found ${latest.revision}`, 409);
  }
  const now = new Date().toISOString();
  const seq = store.nextSeq(ownerId);
  store.db.prepare(
    `UPDATE memories SET status = 'withdrawn', metadata_json = NULL, extensions_json = NULL, critical_extensions_json = NULL, recorded_to = COALESCE(recorded_to, ?)
     WHERE owner_id = ? AND memory_id = ? AND revision = ?`
  ).run(now, ownerId, memoryId, expectedRevision);
  store.db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ?')
    .run(ownerId, memoryId);
  store.db.prepare('DELETE FROM memory_digests WHERE owner_id = ?').run(ownerId);
  store.recordChange(ownerId, seq, 'memory', memoryId, 'memory_withdrawn', expectedRevision, null, now);
  store.enqueueJob(ownerId, 'memory', memoryId, expectedRevision, 'remove_memory', now);
  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, 'memory_withdrawn', JSON.stringify({ memoryId, expectedRevision, reason: reason ?? null }), now);
  return store.getMemoryById(ownerId, memoryId, expectedRevision)!;
}

export interface HistoricalRevisionInput {
  memoryId: string; kind: string; subjectKey: string; subject: string; value: string;
  appliesTo: string; basis: MemoryInput['basis']; generatorVersion: string;
  validFrom: string; validTo: string; sourceEventIds: string[];
  artifactIds?: string[]; metadata?: Record<string, unknown> | null;
  sensitivity?: Sensitivity; tightenPrevRev?: number;
}

export function insertHistoricalMemoryRevisionNoTx(
  store: MutationStorePort,
  ownerId: string,
  input: HistoricalRevisionInput,
  nowIso = new Date().toISOString()
): MemoryRecord {
  const explicitSens = assertValidSensitivity(input.sensitivity);
  assertValidTemporalInterval(input.validFrom, input.validTo);
  const maxRevRow = store.db.prepare('SELECT MAX(revision) AS max_rev FROM memories WHERE owner_id = ? AND memory_id = ?')
    .get(ownerId, input.memoryId) as { max_rev: number | null };
  let nextRev = Number(maxRevRow.max_rev ?? 0) + 1;
  let effNow = Number.isFinite(Date.parse(nowIso)) ? new Date(Date.parse(nowIso)).toISOString() : nowIso;

  if (input.tightenPrevRev !== undefined) {
    const prev = store.getMemoryById(ownerId, input.memoryId, input.tightenPrevRev);
    if (prev) {
      assertValidTemporalInterval(prev.validFrom, input.validFrom);
      effNow = nextMonotonicIso(prev.recordedAt, effNow);
      store.db.prepare('UPDATE memories SET recorded_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?')
        .run(effNow, ownerId, input.memoryId, prev.revision);
      if (isStrictlyAfter(input.validFrom, prev.validFrom)) {
        insertClosedBeliefCopyInTx(store, ownerId, prev, nextRev, input.validFrom, effNow);
        nextRev += 1;
      }
    }
  }

  const seq = store.nextSeq(ownerId);
  const artifactIds = input.artifactIds ?? [];
  const { appliesTo, sensitivity } = resolveClaimAccessInTx(
    store.db, ownerId, input.sourceEventIds, artifactIds, input.appliesTo, explicitSens
  );
  const metaJson = input.metadata ? JSON.stringify(input.metadata) : null;
  store.db.prepare(
    `INSERT INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'superseded', ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, NULL)`
  ).run(
    input.memoryId, nextRev, ownerId, input.kind, input.subjectKey, input.subject, input.value, appliesTo,
    input.basis, input.generatorVersion, input.validFrom, input.validTo, effNow, seq,
    JSON.stringify(input.sourceEventIds), JSON.stringify(artifactIds), metaJson, sensitivity
  );
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
    .run(input.memoryId, nextRev, ownerId, appliesTo, tokenizeForFts(`${input.subject} ${input.value}`));
  for (const evtId of input.sourceEventIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`)
      .run(ownerId, input.memoryId, evtId, effNow);
  }
  store.recordChange(ownerId, seq, 'memory', input.memoryId, 'memory_backfilled', nextRev, null, effNow);
  return store.getMemoryById(ownerId, input.memoryId, nextRev)!;
}
