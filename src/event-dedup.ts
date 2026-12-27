import { bindEventArtifactDigestsInTx, validateEventArtifactDigestsInTx } from './constraints-artifacts.js';
import { findCanonicalDuplicateInTx } from './event-identity.js';
import { mapMemoryRow } from './row-mappers.js';
import {
  maxSensitivity,
  normalizeCompartment,
  normalizeSensitivity,
  type Sensitivity,
  sensitivityRank,
} from './sensitivity.js';
import { type MutationStorePort, resolveClaimAccessInTx } from './store-mutations-inner.js';
import { sha256Hex, stableStringify, tokenizeForFts } from './tokenizer.js';
import type { AppendEventResult, EventInput } from './types.js';

export function buildEventContentPayload(item: EventInput, sens?: Sensitivity): Record<string, unknown> {
  return {
    kind: item.kind,
    actor: item.actor,
    body: item.body,
    occurredAt: item.occurredAt,
    context: item.context ?? null,
    metadata: item.metadata ?? null,
    ...(sens !== undefined ? { sensitivity: sens } : {}),
    ...(item.extensions !== undefined ? { extensions: item.extensions } : {}),
    ...(item.criticalExtensions !== undefined ? { criticalExtensions: item.criticalExtensions } : {}),
  };
}

export function computeEventContentHash(item: EventInput, sens?: Sensitivity): string {
  return sha256Hex(stableStringify(buildEventContentPayload(item, sens)));
}

function matchesExceptSensitivity(existingHash: string, item: EventInput): boolean {
  const variants: Array<Sensitivity | undefined> = [undefined, 'public', 'private', 'sensitive'];
  for (const s of variants) {
    if (existingHash === computeEventContentHash(item, s)) return true;
  }
  return false;
}

function reconcileDerivedMemoriesForEventInTx(
  store: MutationStorePort,
  ownerId: string,
  eventId: string,
  nowIso: string
): void {
  const rows = store.db.prepare(
    `SELECT * FROM memories WHERE owner_id = ? AND status IN ('active', 'superseded')`
  ).all(ownerId) as Array<Record<string, unknown>>;
  let anyChanged = false;
  for (const row of rows) {
    const m = mapMemoryRow(row);
    if (!m.sourceEventIds.includes(eventId)) continue;
    const access = resolveClaimAccessInTx(
      store.db, ownerId, m.sourceEventIds, m.artifactIds, m.appliesTo, m.sensitivity, m
    );
    if (access.appliesTo === m.appliesTo && access.sensitivity === m.sensitivity) continue;
    anyChanged = true;
    store.db.prepare(
      'UPDATE memories SET applies_to = ?, sensitivity = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?'
    ).run(access.appliesTo, access.sensitivity, ownerId, m.memoryId, m.revision);
    store.db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      .run(ownerId, m.memoryId, m.revision);
    store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
      .run(m.memoryId, m.revision, ownerId, access.appliesTo, tokenizeForFts(`${m.subject} ${m.value}`));
    const memSeq = store.nextSeq(ownerId);
    store.recordChange(ownerId, memSeq, 'memory', m.memoryId, 'memory_reclassified', m.revision, null, nowIso);
    store.enqueueJob(ownerId, 'memory', m.memoryId, m.revision, 'regenerate_memory', nowIso);
  }
  if (anyChanged) {
    store.db.prepare('DELETE FROM memory_digests WHERE owner_id = ?').run(ownerId);
  }
}

function finalizeDedupInTx(
  store: MutationStorePort,
  ownerId: string,
  item: EventInput,
  eventId: string,
  existingSeq: number,
  existingWorkId: string | null,
  existingSensitivityRaw: string,
  incomingSens: Sensitivity,
  updateContentHash: boolean,
  nowIso: string
): AppendEventResult {
  const existingComp = normalizeCompartment(existingWorkId);
  const incomingComp = normalizeCompartment(item.context?.workId);
  if (existingComp !== incomingComp) {
    return { sourceEventId: item.sourceEventId, status: 'conflict', eventId, error: 'compartment_mismatch' };
  }

  const valErr = validateEventArtifactDigestsInTx(store, ownerId, item.artifactDigests);
  if (valErr) return { sourceEventId: item.sourceEventId, status: 'missing_artifact', eventId, error: valErr };

  const existingSens = normalizeSensitivity(existingSensitivityRaw);
  let latestSeq = existingSeq;
  if (sensitivityRank(incomingSens) > sensitivityRank(existingSens)) {
    const upgraded = maxSensitivity(existingSens, incomingSens);
    if (updateContentHash) {
      const nextHash = computeEventContentHash(item, upgraded);
      store.db.prepare('UPDATE events SET sensitivity = ?, content_hash = ? WHERE owner_id = ? AND event_id = ?')
        .run(upgraded, nextHash, ownerId, eventId);
    } else {
      store.db.prepare('UPDATE events SET sensitivity = ? WHERE owner_id = ? AND event_id = ?')
        .run(upgraded, ownerId, eventId);
    }
    const reclassSeq = store.nextSeq(ownerId);
    store.recordChange(ownerId, reclassSeq, 'event', eventId, 'event_reclassified', null, null, nowIso);
    store.enqueueJob(ownerId, 'event', eventId, null, 'index_event', nowIso);
    reconcileDerivedMemoriesForEventInTx(store, ownerId, eventId, nowIso);
    latestSeq = reclassSeq;
  }

  const { error: bindErr, boundArtifactIds } = bindEventArtifactDigestsInTx(
    store, ownerId, eventId, item.artifactDigests, nowIso
  );
  if (bindErr) return { sourceEventId: item.sourceEventId, status: 'missing_artifact', eventId, error: bindErr };
  if (boundArtifactIds.length > 0) {
    const attachSeq = store.nextSeq(ownerId);
    store.recordChange(ownerId, attachSeq, 'event', eventId, 'event_artifacts_attached', null, null, nowIso);
    store.enqueueJob(ownerId, 'event', eventId, null, 'index_event', nowIso);
    latestSeq = attachSeq;
  }

  return { sourceEventId: item.sourceEventId, status: 'deduplicated', eventId, seq: latestSeq };
}

export function resolveEventDedupInTx(
  store: MutationStorePort,
  ownerId: string,
  sourceId: string,
  item: EventInput,
  normalizedSens: Sensitivity | undefined,
  contentHash: string,
  nowIso: string
): AppendEventResult | null {
  const incomingSens: Sensitivity = normalizedSens ?? 'private';
  const existing = store.db.prepare(
    `SELECT e.event_id, e.content_hash, e.seq, e.sensitivity, c.work_id
     FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE e.owner_id = ? AND e.source_id = ? AND e.source_event_id = ?`
  ).get(ownerId, sourceId, item.sourceEventId) as {
    event_id: string; content_hash: string; seq: number; sensitivity: string; work_id: string | null;
  } | undefined;

  if (existing) {
    const existingComp = normalizeCompartment(existing.work_id);
    const incomingComp = normalizeCompartment(item.context?.workId);
    if (existingComp !== incomingComp) {
      return {
        sourceEventId: item.sourceEventId,
        status: 'conflict',
        eventId: existing.event_id,
        error: 'compartment_mismatch',
      };
    }
    if (existing.content_hash !== contentHash && !matchesExceptSensitivity(existing.content_hash, item)) {
      return {
        sourceEventId: item.sourceEventId,
        status: 'conflict',
        eventId: existing.event_id,
        error: 'Same source_event_id with different content',
      };
    }
    return finalizeDedupInTx(
      store, ownerId, item, existing.event_id, Number(existing.seq),
      existing.work_id, existing.sensitivity, incomingSens, true, nowIso
    );
  }

  const canonicalDup = findCanonicalDuplicateInTx(store.db, ownerId, item);
  if (!canonicalDup) return null;
  return finalizeDedupInTx(
    store, ownerId, item, canonicalDup.event_id, canonicalDup.seq,
    canonicalDup.work_id, canonicalDup.sensitivity, incomingSens, false, nowIso
  );
}
