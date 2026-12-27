import { assertValidTemporalInterval, nextMonotonicIso, resolveClaimAccessInTx } from './store-mutations-inner.js';
import type { MemoryCoreStore } from './store.js';
import { tokenizeForFts } from './tokenizer.js';
import type { Sensitivity } from './sensitivity.js';
import type { EventRecord, MemoryRecord } from './types.js';
import type { ExtractedMemoryCandidate } from './cognition-types.js';

export interface SourceEventStamp {
  eventId: string;
  occurredAt: string;
  occurredMs: number;
  seq: number;
}

function parseIsoMs(raw: string): number {
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : 0;
}

export function loadSliceSourceStamps(
  store: MemoryCoreStore,
  ownerId: string,
  slice: Pick<MemoryRecord, 'sourceEventIds'>
): SourceEventStamp[] {
  if (slice.sourceEventIds.length === 0) return [];
  const ph = slice.sourceEventIds.map(() => '?').join(', ');
  const rows = store.db.prepare(
    `SELECT event_id, occurred_at, seq FROM events WHERE owner_id = ? AND event_id IN (${ph}) AND deleted_at IS NULL`
  ).all(ownerId, ...slice.sourceEventIds) as Array<{ event_id: string; occurred_at: string; seq: number }>;
  return rows
    .map((r) => ({
      eventId: String(r.event_id),
      occurredAt: String(r.occurred_at),
      occurredMs: parseIsoMs(String(r.occurred_at)),
      seq: Number(r.seq),
    }))
    .sort((a, b) => a.occurredMs - b.occurredMs || a.seq - b.seq);
}

export function maxConfirmedMs(
  slice: Pick<MemoryRecord, 'validFrom'>,
  stamps: readonly SourceEventStamp[]
): number {
  let maxMs = parseIsoMs(slice.validFrom);
  for (const s of stamps) {
    if (s.occurredMs > maxMs) maxMs = s.occurredMs;
  }
  return maxMs;
}

interface ReplacementSliceInput {
  memoryId: string;
  revision: number;
  kind: string;
  subjectKey: string;
  subject: string;
  value: string;
  requestedAppliesTo: string;
  requestedSensitivity?: Sensitivity;
  inheritFrom: MemoryRecord;
  basis: MemoryRecord['basis'];
  status: MemoryRecord['status'];
  generatorVersion: string;
  validFrom: string;
  validTo: string | null;
  sourceEventIds: string[];
  artifactIds: string[];
  metadata: Record<string, unknown> | null;
  extensions: Record<string, unknown> | null;
  criticalExtensions: Record<string, unknown> | null;
  changeOp: 'memory_backfilled' | 'memory_corrected';
}

function insertReplacementSlice(
  store: MemoryCoreStore,
  ownerId: string,
  input: ReplacementSliceInput,
  effNow: string
): void {
  assertValidTemporalInterval(input.validFrom, input.validTo);
  const seq = store.nextSeq(ownerId);
  const { appliesTo, sensitivity } = resolveClaimAccessInTx(
    store.db,
    ownerId,
    input.sourceEventIds,
    input.artifactIds,
    input.requestedAppliesTo,
    input.requestedSensitivity,
    input.inheritFrom
  );
  store.db.prepare(
    `INSERT INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    input.memoryId, input.revision, ownerId, input.kind, input.subjectKey, input.subject, input.value,
    appliesTo, input.basis, input.status, input.generatorVersion, input.validFrom, input.validTo, effNow, seq,
    JSON.stringify(input.sourceEventIds), JSON.stringify(input.artifactIds),
    input.metadata ? JSON.stringify(input.metadata) : null,
    sensitivity,
    input.extensions ? JSON.stringify(input.extensions) : null,
    input.criticalExtensions ? JSON.stringify(input.criticalExtensions) : null
  );
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
    .run(input.memoryId, input.revision, ownerId, appliesTo, tokenizeForFts(`${input.subject} ${input.value}`));
  for (const evtId of input.sourceEventIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`)
      .run(ownerId, input.memoryId, evtId, effNow);
  }
  store.recordChange(ownerId, seq, 'memory', input.memoryId, input.changeOp, input.revision, null, effNow);
  store.enqueueJob(ownerId, 'memory', input.memoryId, input.revision, 'index_memory', effNow);
}

export function splitCorroboratedSliceNoTx(
  store: MemoryCoreStore,
  ownerId: string,
  targetSlice: MemoryRecord,
  stamps: readonly SourceEventStamp[],
  event: EventRecord,
  cand: ExtractedMemoryCandidate,
  candValidFrom: string,
  candMs: number,
  candMeta: Record<string, unknown> | null,
  nowIso: string
): 'split' | 'skipped' {
  const beforeStamps = stamps.filter((s) => s.occurredMs < candMs);
  const sameTsStamps = stamps.filter((s) => s.occurredMs === candMs);
  const afterStamps = stamps.filter((s) => s.occurredMs > candMs);
  if (afterStamps.length === 0) return 'skipped';
  if (sameTsStamps.some((s) => s.seq >= event.seq)) return 'skipped';

  const resumeValidFrom = afterStamps[0].occurredAt;
  assertValidTemporalInterval(candValidFrom, resumeValidFrom);
  const effNow = nextMonotonicIso(targetSlice.recordedAt, nowIso);
  const maxRevRow = store.db.prepare('SELECT MAX(revision) AS max_rev FROM memories WHERE owner_id = ? AND memory_id = ?')
    .get(ownerId, targetSlice.memoryId) as { max_rev: number | null };
  let nextRev = Number(maxRevRow.max_rev ?? targetSlice.revision) + 1;

  // Append-only close: preserve historical view at prior recorded_at <= T < effNow.
  store.db.prepare(`UPDATE memories SET status = 'superseded', recorded_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?`)
    .run(effNow, ownerId, targetSlice.memoryId, targetSlice.revision);

  const createdRevs: number[] = [];
  if (parseIsoMs(targetSlice.validFrom) < candMs) {
    insertReplacementSlice(store, ownerId, {
      memoryId: targetSlice.memoryId, revision: nextRev, kind: targetSlice.kind,
      subjectKey: targetSlice.subjectKey, subject: targetSlice.subject, value: targetSlice.value,
      requestedAppliesTo: targetSlice.appliesTo, inheritFrom: targetSlice,
      basis: targetSlice.basis, status: 'superseded', generatorVersion: targetSlice.generatorVersion,
      validFrom: targetSlice.validFrom, validTo: candValidFrom,
      sourceEventIds: beforeStamps.length > 0 ? beforeStamps.map((s) => s.eventId) : [...targetSlice.sourceEventIds],
      artifactIds: [...targetSlice.artifactIds], metadata: targetSlice.metadata ?? null,
      extensions: targetSlice.extensions ?? null, criticalExtensions: targetSlice.criticalExtensions ?? null,
      changeOp: 'memory_backfilled',
    }, effNow);
    createdRevs.push(nextRev);
    nextRev += 1;
  }

  insertReplacementSlice(store, ownerId, {
    memoryId: targetSlice.memoryId, revision: nextRev, kind: targetSlice.kind,
    subjectKey: targetSlice.subjectKey, subject: cand.subject, value: cand.value,
    requestedAppliesTo: cand.appliesTo, requestedSensitivity: cand.sensitivity, inheritFrom: targetSlice,
    basis: cand.basis, status: 'superseded', generatorVersion: cand.generatorVersion,
    validFrom: candValidFrom, validTo: resumeValidFrom,
    sourceEventIds: [event.eventId], artifactIds: [...(cand.artifactIds ?? [])],
    metadata: candMeta, extensions: null, criticalExtensions: null,
    changeOp: 'memory_backfilled',
  }, effNow);
  createdRevs.push(nextRev);
  nextRev += 1;

  insertReplacementSlice(store, ownerId, {
    memoryId: targetSlice.memoryId, revision: nextRev, kind: targetSlice.kind,
    subjectKey: targetSlice.subjectKey, subject: targetSlice.subject, value: targetSlice.value,
    requestedAppliesTo: targetSlice.appliesTo, inheritFrom: targetSlice,
    basis: targetSlice.basis, status: targetSlice.status, generatorVersion: targetSlice.generatorVersion,
    validFrom: resumeValidFrom, validTo: targetSlice.validTo,
    sourceEventIds: afterStamps.map((s) => s.eventId), artifactIds: [...targetSlice.artifactIds],
    metadata: targetSlice.metadata ?? null, extensions: targetSlice.extensions ?? null,
    criticalExtensions: targetSlice.criticalExtensions ?? null,
    changeOp: targetSlice.status === 'active' ? 'memory_corrected' : 'memory_backfilled',
  }, effNow);
  createdRevs.push(nextRev);

  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, 'memory_bitemporal_split', JSON.stringify({
      memoryId: targetSlice.memoryId, closedRev: targetSlice.revision, createdRevs, eventId: event.eventId,
    }), effNow);
  return 'split';
}
