import { loadSliceSourceStamps, maxConfirmedMs, splitCorroboratedSliceNoTx } from './bitemporal-split.js';
import { insertCognitionProposal } from './cognition-proposals.js';
import type { ExtractedMemoryCandidate } from './cognition-types.js';
import { enforcementRank } from './constraint-algebra.js';
import { classifyEnforcement, resolveDirectivePolarity } from './directives.js';
import { mapMemoryRow } from './row-mappers.js';
import {
  assertValidTemporalInterval,
  correctMemoryNoTx,
  createMemoryNoTx,
  insertHistoricalMemoryRevisionNoTx,
  nextMonotonicIso,
  resolveClaimAccessInTx,
  withdrawMemoryNoTx,
} from './store-mutations-inner.js';
import type { MemoryCoreStore } from './store.js';
import { tokenizeForFts } from './tokenizer.js';
import type { EventRecord, MemoryRecord } from './types.js';

export interface ConsolidationCounters {
  created: number;
  evolved: number;
  deduplicated: number;
  withdrawn: number;
  skipped: number;
  deferred?: number;
  rejected?: number;
}

export interface ConsolidationWriters {
  create: typeof createMemoryNoTx;
  correct: typeof correctMemoryNoTx;
  withdraw: typeof withdrawMemoryNoTx;
}

export function normalizeClaimValue(text: string): string {
  return text.toLowerCase().replace(/[\s，,。；;！!：:、'"“”‘’()（）]+/g, ' ').trim();
}

export function parseIsoUtcMs(raw: string): number {
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : 0;
}

function ruleMemoryRank(text: string): number {
  const p = resolveDirectivePolarity(text);
  if (p) return enforcementRank(classifyEnforcement(text, p), p);
  if (/禁止|需确认/.test(text)) return 3;
  if (/允许/.test(text)) return 1;
  return 0;
}

function maxSourceEventSeq(store: MemoryCoreStore, ownerId: string, sourceEventIds: readonly string[]): number | null {
  if (sourceEventIds.length === 0) return null;
  const placeholders = sourceEventIds.map(() => '?').join(', ');
  const row = store.db.prepare(
    `SELECT MAX(seq) AS max_seq FROM events WHERE owner_id = ? AND event_id IN (${placeholders})`
  ).get(ownerId, ...sourceEventIds) as { max_seq: number | null } | undefined;
  return row && row.max_seq !== null ? Number(row.max_seq) : null;
}

function corroborateMemorySliceInTx(
  store: MemoryCoreStore,
  ownerId: string,
  slice: MemoryRecord,
  event: EventRecord,
  cand: ExtractedMemoryCandidate,
  nowIso: string
): void {
  const merged = slice.sourceEventIds.includes(event.eventId)
    ? slice.sourceEventIds
    : [...slice.sourceEventIds, event.eventId];
  const access = resolveClaimAccessInTx(
    store.db, ownerId, merged, slice.artifactIds, slice.appliesTo, cand.sensitivity, slice
  );
  const accessChanged = access.appliesTo !== slice.appliesTo || access.sensitivity !== slice.sensitivity;
  store.db.prepare(
    'UPDATE memories SET source_event_ids_json = ?, applies_to = ?, sensitivity = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?'
  ).run(JSON.stringify(merged), access.appliesTo, access.sensitivity, ownerId, slice.memoryId, slice.revision);
  store.db.prepare(
    `INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`
  ).run(ownerId, slice.memoryId, event.eventId, nowIso);
  if (accessChanged) {
    store.db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      .run(ownerId, slice.memoryId, slice.revision);
    store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
      .run(slice.memoryId, slice.revision, ownerId, access.appliesTo, tokenizeForFts(`${slice.subject} ${slice.value}`));
    const reclassSeq = store.nextSeq(ownerId);
    store.recordChange(ownerId, reclassSeq, 'memory', slice.memoryId, 'memory_reclassified', slice.revision, null, nowIso);
    store.enqueueJob(ownerId, 'memory', slice.memoryId, slice.revision, 'regenerate_memory', nowIso);
  }
}

function loadLiveTimelineSlices(store: MemoryCoreStore, ownerId: string, memoryId: string): MemoryRecord[] {
  const rows = store.db.prepare(
    `SELECT * FROM memories
     WHERE owner_id = ? AND memory_id = ? AND status IN ('active', 'superseded') AND recorded_to IS NULL`
  ).all(ownerId, memoryId) as Array<Record<string, unknown>>;
  return rows
    .map(mapMemoryRow)
    .sort((a, b) => parseIsoUtcMs(a.validFrom) - parseIsoUtcMs(b.validFrom) || a.revision - b.revision);
}

function handleLateHistoricalBackfill(
  store: MemoryCoreStore,
  ownerId: string,
  event: EventRecord,
  cand: ExtractedMemoryCandidate,
  existing: MemoryRecord,
  candValidFrom: string,
  candMs: number,
  candMeta: Record<string, unknown> | null,
  summary: ConsolidationCounters,
  nowIso: string
): void {
  const slices = loadLiveTimelineSlices(store, ownerId, existing.memoryId);
  const exactSlice = slices.find((s) => parseIsoUtcMs(s.validFrom) === candMs);
  if (exactSlice) {
    if (normalizeClaimValue(exactSlice.value) === normalizeClaimValue(cand.value)) {
      corroborateMemorySliceInTx(store, ownerId, exactSlice, event, cand, nowIso);
      summary.deduplicated += 1;
      return;
    }
    const isRulePair = cand.kind === 'rule' && exactSlice.kind === 'rule';
    const candRank = isRulePair ? ruleMemoryRank(cand.value) : 0;
    const existRank = isRulePair ? ruleMemoryRank(exactSlice.value) : 0;
    if (isRulePair && candRank < existRank) { summary.skipped += 1; return; }
    const exactSrcSeq = maxSourceEventSeq(store, ownerId, exactSlice.sourceEventIds);
    if (!(isRulePair && candRank > existRank) && exactSrcSeq !== null && event.seq <= exactSrcSeq) {
      summary.skipped += 1;
      return;
    }
    const nextLater = slices.find((s) => parseIsoUtcMs(s.validFrom) > candMs);
    const validTo = exactSlice.validTo ?? nextLater?.validFrom ?? existing.validFrom;
    assertValidTemporalInterval(candValidFrom, validTo);
    const effNow = nextMonotonicIso(exactSlice.recordedAt, nowIso);
    store.db.prepare('UPDATE memories SET recorded_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      .run(effNow, ownerId, exactSlice.memoryId, exactSlice.revision);
    const backfilled = insertHistoricalMemoryRevisionNoTx(store, ownerId, {
      memoryId: existing.memoryId, kind: existing.kind, subjectKey: existing.subjectKey,
      subject: cand.subject, value: cand.value, appliesTo: cand.appliesTo,
      basis: cand.basis, generatorVersion: cand.generatorVersion,
      validFrom: candValidFrom, validTo, sourceEventIds: [event.eventId],
      artifactIds: cand.artifactIds, metadata: candMeta, sensitivity: cand.sensitivity,
    }, effNow);
    store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
      .run(ownerId, 'memory_historical_backfilled', JSON.stringify({ memoryId: backfilled.memoryId, revision: backfilled.revision, eventId: event.eventId }), nowIso);
    summary.evolved += 1;
    return;
  }

  let prevSlice: MemoryRecord | undefined;
  let nextSlice: MemoryRecord | undefined;
  for (const s of slices) {
    const ms = parseIsoUtcMs(s.validFrom);
    if (ms < candMs) prevSlice = s;
    else if (ms > candMs && !nextSlice) nextSlice = s;
  }
  if (prevSlice && normalizeClaimValue(prevSlice.value) === normalizeClaimValue(cand.value)) {
    corroborateMemorySliceInTx(store, ownerId, prevSlice, event, cand, nowIso);
    summary.deduplicated += 1;
    return;
  }
  if (prevSlice) {
    const prevStamps = loadSliceSourceStamps(store, ownerId, prevSlice);
    if (candMs < maxConfirmedMs(prevSlice, prevStamps)) {
      const outcome = splitCorroboratedSliceNoTx(store, ownerId, prevSlice, prevStamps, event, cand, candValidFrom, candMs, candMeta, nowIso);
      if (outcome === 'split') summary.evolved += 1; else summary.skipped += 1;
      return;
    }
  }
  const validTo = nextSlice ? nextSlice.validFrom : existing.validFrom;
  const backfilled = insertHistoricalMemoryRevisionNoTx(store, ownerId, {
    memoryId: existing.memoryId, kind: existing.kind, subjectKey: existing.subjectKey,
    subject: cand.subject, value: cand.value, appliesTo: cand.appliesTo,
    basis: cand.basis, generatorVersion: cand.generatorVersion,
    validFrom: candValidFrom, validTo, sourceEventIds: [event.eventId],
    artifactIds: cand.artifactIds, metadata: candMeta, sensitivity: cand.sensitivity,
    ...(prevSlice ? { tightenPrevRev: prevSlice.revision } : {}),
  }, nowIso);
  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, 'memory_historical_backfilled', JSON.stringify({ memoryId: backfilled.memoryId, revision: backfilled.revision, eventId: event.eventId }), nowIso);
  summary.evolved += 1;
}

export function consolidateExistingMemoryBitemporal(
  store: MemoryCoreStore,
  ownerId: string,
  event: EventRecord,
  cand: ExtractedMemoryCandidate,
  existing: MemoryRecord,
  writers: ConsolidationWriters,
  summary: ConsolidationCounters,
  nowIso: string
): void {
  const incomingValidFrom = cand.validFrom || event.occurredAt;
  const candMs = parseIsoUtcMs(incomingValidFrom);
  const existingMs = parseIsoUtcMs(existing.validFrom);
  const existingSrcSeq = maxSourceEventSeq(store, ownerId, existing.sourceEventIds);
  const existingStamps = loadSliceSourceStamps(store, ownerId, existing);
  const existingMaxMs = maxConfirmedMs(existing, existingStamps);

  if (cand.operation === 'withdraw') {
    if (candMs < existingMaxMs || (candMs === existingMaxMs && existingSrcSeq !== null && event.seq <= existingSrcSeq)) {
      summary.skipped += 1;
      return;
    }
    writers.withdraw(store, ownerId, existing.memoryId, existing.revision, `auto_withdraw:${event.eventId}`);
    summary.withdrawn += 1;
    return;
  }

  const candMeta = cand.metadata ? { ...cand.metadata } as Record<string, unknown> : null;
  if (candMs < existingMs) {
    if ((existing.basis === 'user_explicit' || existing.basis === 'verified_receipt') && cand.basis === 'model_inferred') {
      insertCognitionProposal(
        store, ownerId, event, cand, 'shadow_conflict', 'cannot_override_explicit_memory', existing.memoryId, nowIso
      );
      summary.skipped += 1;
      summary.deferred = (summary.deferred ?? 0) + 1;
      return;
    }
    handleLateHistoricalBackfill(store, ownerId, event, cand, existing, incomingValidFrom, candMs, candMeta, summary, nowIso);
    return;
  }

  if (normalizeClaimValue(existing.value) === normalizeClaimValue(cand.value)) {
    corroborateMemorySliceInTx(store, ownerId, existing, event, cand, nowIso);
    summary.deduplicated += 1;
    return;
  }

  if (candMs === existingMs) {
    const isRulePair = cand.kind === 'rule' && existing.kind === 'rule';
    const candRank = isRulePair ? ruleMemoryRank(cand.value) : 0;
    const existRank = isRulePair ? ruleMemoryRank(existing.value) : 0;
    if (isRulePair && candRank < existRank) { summary.skipped += 1; return; }
    if (!(isRulePair && candRank > existRank) && existingSrcSeq !== null && event.seq <= existingSrcSeq) {
      summary.skipped += 1;
      return;
    }
  }

  if ((existing.basis === 'user_explicit' || existing.basis === 'verified_receipt') && cand.basis === 'model_inferred') {
    insertCognitionProposal(
      store, ownerId, event, cand, 'shadow_conflict', 'cannot_override_explicit_memory', existing.memoryId, nowIso
    );
    summary.skipped += 1;
    summary.deferred = (summary.deferred ?? 0) + 1;
    return;
  }

  if (candMs < existingMaxMs) {
    const outcome = splitCorroboratedSliceNoTx(store, ownerId, existing, existingStamps, event, cand, incomingValidFrom, candMs, candMeta, nowIso);
    if (outcome === 'split') summary.evolved += 1; else summary.skipped += 1;
    return;
  }

  const evolved = writers.correct(store, ownerId, {
    memoryId: existing.memoryId,
    expectedRevision: existing.revision,
    value: cand.value,
    subject: cand.subject,
    appliesTo: cand.appliesTo,
    sensitivity: cand.sensitivity,
    basis: cand.basis,
    effectiveFrom: incomingValidFrom,
    generatorVersion: cand.generatorVersion,
    sourceEventIds: [event.eventId],
    artifactIds: cand.artifactIds,
    metadata: candMeta,
  });
  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, 'memory_auto_evolved', JSON.stringify({ memoryId: evolved.memoryId, fromRev: existing.revision, toRev: evolved.revision, eventId: event.eventId }), nowIso);
  summary.evolved += 1;
}
