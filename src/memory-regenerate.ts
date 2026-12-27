import { repairMemoryTimelineAfterWithdrawInTx } from './bitemporal-repair.js';
import { extractExtensionsWithUnknowns, MEMORY_KNOWN_FIELDS, normalizeArchiveSensitivity } from './archive-codec.js';
import type { ExtractedMemoryCandidate } from './cognition-types.js';
import { verifyCognitionCandidate } from './cognition-verifier.js';
import { extractTopicTokens, hasTopicOverlap } from './directives.js';
import { isEventTombstonedInTx } from './event-identity.js';
import { RuleBasedMemoryExtractor } from './extractor.js';
import { isNonUserOrNoteEvent, isTrustedReceiptEvent } from './provenance-policy.js';
import { EVENT_CONTEXT_COLS, mapEventRow } from './row-mappers.js';
import { resolveClaimAccessInTx } from './store-mutations-inner.js';
import type { MemoryCoreStore } from './store.js';
import { sha256Hex, tokenizeForFts } from './tokenizer.js';
import type { EventRecord, MemoryRecord } from './types.js';

const GENERIC_SUBJECTS = new Set(['用户约束规则', '长期共识', '定时安排']);

function normalizeText(raw: string): string {
  return raw.toLowerCase().replace(/[\s，,。；;！!：:、'"“”‘’()（）]+/g, ' ').trim();
}

function stripSubjectScope(subjectKey: string, appliesTo: string): string | null {
  const scopeSuffix = appliesTo ? `:${appliesTo}` : '';
  if (scopeSuffix && subjectKey.endsWith(scopeSuffix) && subjectKey.length > scopeSuffix.length) {
    return subjectKey.slice(0, -scopeSuffix.length);
  }
  const parts = subjectKey.split(':');
  if (parts.length < 3) return null;
  return parts.slice(0, -1).join(':');
}

function candidateMatchesMemory(mem: MemoryRecord, cand: ExtractedMemoryCandidate): boolean {
  if (cand.kind !== mem.kind) return false;
  if (cand.subjectKey === mem.subjectKey) return true;
  const memPrefix = stripSubjectScope(mem.subjectKey, mem.appliesTo);
  const candPrefix = stripSubjectScope(cand.subjectKey, cand.appliesTo);
  if (memPrefix && candPrefix && memPrefix === candPrefix) return true;
  const memSub = normalizeText(mem.subject);
  const candSub = normalizeText(cand.subject);
  if (!memSub || memSub !== candSub) return false;
  if (!GENERIC_SUBJECTS.has(mem.subject.trim())) return true;
  return hasTopicOverlap(extractTopicTokens(mem.subjectKey), extractTopicTokens(cand.subjectKey));
}

function candidateSatisfiesBasis(mem: MemoryRecord, ev: EventRecord, cand: ExtractedMemoryCandidate): boolean {
  if (cand.proposalStatus || cand.operation === 'withdraw') return false;
  const forceShadow = isNonUserOrNoteEvent(ev)
    && ev.kind !== 'memory_doc'
    && !(cand.basis === 'verified_receipt' && cand.trustedReceipt && isTrustedReceiptEvent(ev));
  if (forceShadow) return false;
  if (!verifyCognitionCandidate(ev, cand).ok) return false;
  if (mem.basis === 'user_explicit' && cand.basis !== 'user_explicit') return false;
  if (mem.basis === 'verified_receipt' && cand.basis !== 'verified_receipt') return false;
  return true;
}

function recordMemoryWithdrawalTombstoneInTx(
  store: MemoryCoreStore,
  ownerId: string,
  memoryId: string,
  revision: number,
  operationId: string,
  nowIso: string
): string {
  const alive = store.db.prepare(
    `SELECT COUNT(*) AS cnt FROM memories WHERE owner_id = ? AND memory_id = ? AND status != 'withdrawn'`
  ).get(ownerId, memoryId) as { cnt: number };
  const keyHash = Number(alive.cnt) === 0
    ? sha256Hex(`${ownerId}|memory|${memoryId}`)
    : sha256Hex(`${ownerId}|memory|${memoryId}|r${revision}`);
  const targetId = Number(alive.cnt) === 0 ? memoryId : `${memoryId}@r${revision}`;
  store.db.prepare(
    'INSERT OR REPLACE INTO tombstones (owner_id, key_hash, target_kind, target_id, operation_id, recorded_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(ownerId, keyHash, 'memory', targetId, operationId, nowIso);
  const seq = store.nextSeq(ownerId);
  store.recordChange(ownerId, seq, 'memory', memoryId, 'memory_deleted', revision, keyHash, nowIso);
  return keyHash;
}

function pruneUnreferencedMemoryEventRelations(store: MemoryCoreStore, ownerId: string, memoryId: string): void {
  const rows = store.db.prepare(
    `SELECT source_event_ids_json FROM memories WHERE owner_id = ? AND memory_id = ? AND status != 'withdrawn'`
  ).all(ownerId, memoryId) as Array<{ source_event_ids_json: string }>;
  const keep = new Set<string>();
  for (const r of rows) {
    try {
      for (const id of JSON.parse(String(r.source_event_ids_json)) as string[]) keep.add(id);
    } catch {}
  }
  const rels = store.db.prepare(
    `SELECT id, to_id FROM relations WHERE owner_id = ? AND from_kind = 'memory' AND from_id = ? AND to_kind = 'event'`
  ).all(ownerId, memoryId) as Array<{ id: number; to_id: string }>;
  const del = store.db.prepare('DELETE FROM relations WHERE id = ?');
  for (const rel of rels) {
    if (!keep.has(rel.to_id)) del.run(rel.id);
  }
}

export interface RegenerateMemoryResult {
  status: 'restored' | 'withdrawn' | 'already_withdrawn' | 'not_found';
  memory?: MemoryRecord;
  tombstoneHash?: string;
}

export function regenerateMemoryFromEvidenceInTx(
  store: MemoryCoreStore,
  ownerId: string,
  memoryId: string,
  revision: number,
  opts?: { enqueueSidecarJob?: boolean; nowIso?: string; operationId?: string }
): RegenerateMemoryResult {
  const mem = store.getMemoryById(ownerId, memoryId, revision);
  if (!mem) return { status: 'not_found' };
  if (mem.status === 'withdrawn') return { status: 'already_withdrawn' };

  const nowIso = opts?.nowIso ?? new Date().toISOString();
  const enqueueSidecar = opts?.enqueueSidecarJob !== false;
  const opId = opts?.operationId ?? `regen:${memoryId}@r${revision}`;
  const evStmt = store.db.prepare(
    `SELECT e.*, ${EVENT_CONTEXT_COLS}
     FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE e.owner_id = ? AND e.event_id = ? AND e.deleted_at IS NULL AND e.body IS NOT NULL`
  );
  const aliveEvents: EventRecord[] = [];
  for (const eid of mem.sourceEventIds) {
    const row = evStmt.get(ownerId, eid) as Record<string, unknown> | undefined;
    if (!row) continue;
    const ev = mapEventRow(row);
    const tomb = isEventTombstonedInTx(store.db, ownerId, ev.sourceId, {
      sourceEventId: ev.sourceEventId, kind: ev.kind, actor: ev.actor,
      body: ev.body ?? '', occurredAt: ev.occurredAt, context: ev.context ?? undefined,
    });
    if (!tomb) aliveEvents.push(ev);
  }
  aliveEvents.sort((a, b) => (Date.parse(a.occurredAt) || 0) - (Date.parse(b.occurredAt) || 0) || a.seq - b.seq);

  const extractor = new RuleBasedMemoryExtractor();
  const matches: Array<{ event: EventRecord; cand: ExtractedMemoryCandidate }> = [];
  for (const ev of aliveEvents) {
    for (const cand of extractor.extractSync(ev, { store, ownerId })) {
      if (candidateSatisfiesBasis(mem, ev, cand) && candidateMatchesMemory(mem, cand)) {
        matches.push({ event: ev, cand });
      }
    }
  }

  if (matches.length === 0) {
    store.db.prepare(
      `UPDATE memories SET status = 'withdrawn', subject = '[deleted]', subject_key = 'deleted:' || memory_id, value = '[deleted]', source_event_ids_json = '[]', metadata_json = NULL, extensions_json = NULL, critical_extensions_json = NULL, recorded_to = COALESCE(recorded_to, ?)
       WHERE owner_id = ? AND memory_id = ? AND revision = ?`
    ).run(nowIso, ownerId, memoryId, revision);
    store.db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      .run(ownerId, memoryId, revision);
    store.db.prepare('DELETE FROM memory_digests WHERE owner_id = ?').run(ownerId);
    store.db.prepare('DELETE FROM cognition_proposals WHERE owner_id = ? AND conflict_memory_id = ?').run(ownerId, memoryId);
    pruneUnreferencedMemoryEventRelations(store, ownerId, memoryId);
    const tombstoneHash = recordMemoryWithdrawalTombstoneInTx(store, ownerId, memoryId, revision, opId, nowIso);
    repairMemoryTimelineAfterWithdrawInTx(store, ownerId, memoryId, nowIso, { enqueueSidecarJob: enqueueSidecar });
    if (enqueueSidecar) store.enqueueJob(ownerId, 'memory', memoryId, revision, 'remove_memory', nowIso);
    store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
      .run(ownerId, 'memory_regeneration_withdrawn', JSON.stringify({ memoryId, revision, tombstoneHash }), nowIso);
    return { status: 'withdrawn', tombstoneHash };
  }

  const best = matches[matches.length - 1];
  const bestNorm = normalizeText(best.cand.value);
  const provingMatches = matches.filter((m) => normalizeText(m.cand.value) === bestNorm);
  const provingEventIds = [...new Set(provingMatches.map((m) => m.event.eventId))];
  const earliestProvingAt = provingMatches[0]?.event.occurredAt;
  const earliestMs = earliestProvingAt ? Date.parse(earliestProvingAt) : NaN;
  const validToMs = mem.validTo ? Date.parse(mem.validTo) : NaN;
  const beforeValidTo = !mem.validTo || (Number.isFinite(earliestMs) && Number.isFinite(validToMs) ? earliestMs < validToMs : earliestProvingAt < mem.validTo);
  const nextValidFrom = earliestProvingAt && beforeValidTo ? earliestProvingAt : mem.validFrom;
  const aliveArtifactIds = mem.artifactIds.filter((aid) => Boolean(
    store.db.prepare('SELECT 1 FROM artifacts WHERE owner_id = ? AND artifact_id = ? AND deleted_at IS NULL').get(ownerId, aid)
  ));
  const access = resolveClaimAccessInTx(
    store.db, ownerId, provingEventIds, aliveArtifactIds, best.cand.appliesTo, best.cand.sensitivity
  );
  const hasNewerActive = Boolean(store.db.prepare(
    `SELECT 1 FROM memories WHERE owner_id = ? AND memory_id = ? AND revision != ? AND status = 'active' LIMIT 1`
  ).get(ownerId, memoryId, revision));
  const nextStatus = mem.validTo === null && mem.recordedTo === null && !hasNewerActive ? 'active' : 'superseded';
  const metaJson = best.cand.metadata ? JSON.stringify(best.cand.metadata) : null;

  store.db.prepare(
    `UPDATE memories SET status = ?, subject = ?, value = ?, applies_to = ?, sensitivity = ?, basis = ?, valid_from = ?, source_event_ids_json = ?, artifact_ids_json = ?, metadata_json = ?, extensions_json = NULL, critical_extensions_json = NULL
     WHERE owner_id = ? AND memory_id = ? AND revision = ?`
  ).run(
    nextStatus, best.cand.subject, best.cand.value, access.appliesTo, access.sensitivity, best.cand.basis, nextValidFrom,
    JSON.stringify(provingEventIds), JSON.stringify(aliveArtifactIds), metaJson, ownerId, memoryId, revision
  );
  store.db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?')
    .run(ownerId, memoryId, revision);
  store.db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
    .run(memoryId, revision, ownerId, access.appliesTo, tokenizeForFts(`${best.cand.subject} ${best.cand.value}`));
  pruneUnreferencedMemoryEventRelations(store, ownerId, memoryId);
  for (const eid of provingEventIds) {
    store.db.prepare(`INSERT OR IGNORE INTO relations (owner_id, from_kind, from_id, type, to_kind, to_id, created_at) VALUES (?, 'memory', ?, 'evidenced_by', 'event', ?, ?)`).run(ownerId, memoryId, eid, nowIso);
  }
  repairMemoryTimelineAfterWithdrawInTx(store, ownerId, memoryId, nowIso, { enqueueSidecarJob: enqueueSidecar });
  const seq = store.nextSeq(ownerId);
  store.recordChange(ownerId, seq, 'memory', memoryId, 'memory_regenerated', revision, null, nowIso);
  if (enqueueSidecar) store.enqueueJob(ownerId, 'memory', memoryId, revision, 'upsert_memory', nowIso);
  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, 'memory_regenerated', JSON.stringify({ memoryId, revision, status: nextStatus, sourceEventIds: provingEventIds }), nowIso);
  return { status: 'restored', memory: store.getMemoryById(ownerId, memoryId, revision)! };
}

export function regenerateMemoryFromEvidence(
  store: MemoryCoreStore, ownerId: string, memoryId: string, revision: number,
  opts?: { enqueueSidecarJob?: boolean; nowIso?: string; operationId?: string }
): RegenerateMemoryResult {
  return store.tx(() => regenerateMemoryFromEvidenceInTx(store, ownerId, memoryId, revision, opts));
}

export interface ArchiveClosureContext {
  tombSet: ReadonlySet<string>;
  deletedEventKeys: ReadonlySet<string>;
  aliveEventKeys: ReadonlySet<string>;
  tombstonedEventKeys: ReadonlySet<string>;
  nowIso: string;
}

export function importArchiveMemoriesWithClosureInTx(
  store: MemoryCoreStore,
  rows: readonly Record<string, unknown>[],
  ctx: ArchiveClosureContext
): {
  suppressedCount: number;
  toRegenerate: Array<{ ownerId: string; memoryId: string; revision: number }>;
  affectedMemoryKeys: Array<{ ownerId: string; memoryId: string }>;
} {
  let suppressedCount = 0;
  const toRegenerate: Array<{ ownerId: string; memoryId: string; revision: number }> = [];
  const withdrawnRevs: Array<{ ownerId: string; memoryId: string; revision: number }> = [];
  const affectedMap = new Map<string, { ownerId: string; memoryId: string }>();
  const trackAffected = (ownerId: string, memoryId: string) => {
    const k = `${ownerId}|${memoryId}`;
    if (!affectedMap.has(k)) affectedMap.set(k, { ownerId, memoryId });
  };
  const insMem = store.db.prepare(
    'INSERT OR REPLACE INTO memories (memory_id, revision, owner_id, kind, subject_key, subject, value, applies_to, basis, status, generator_version, valid_from, valid_to, recorded_at, recorded_to, seq, source_event_ids_json, artifact_ids_json, metadata_json, sensitivity, extensions_json, critical_extensions_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  for (let idx = 0; idx < rows.length; idx += 1) {
    const m = rows[idx];
    const ownerId = String(m.owner_id), memoryId = String(m.memory_id), revision = Number(m.revision);
    const directBlocked = ctx.tombSet.has(`${ownerId}|${sha256Hex(`${ownerId}|memory|${memoryId}`)}`)
      || ctx.tombSet.has(`${ownerId}|${sha256Hex(`${ownerId}|memory|${memoryId}|r${revision}`)}`)
      || (m.status === 'withdrawn' && m.value === '[deleted]');
    const rawSources = parseSourceIds(m.source_event_ids_json);
    const isSourceCompromised = rawSources.some((eid) => {
      const k = `${ownerId}|${eid}`;
      return ctx.deletedEventKeys.has(k) || ctx.tombstonedEventKeys.has(k) || !ctx.aliveEventKeys.has(k);
    });
    const remaining = rawSources.filter((eid) => {
      const k = `${ownerId}|${eid}`;
      return ctx.aliveEventKeys.has(k) && !ctx.deletedEventKeys.has(k) && !ctx.tombstonedEventKeys.has(k);
    });
    const ext = extractExtensionsWithUnknowns(m, MEMORY_KNOWN_FIELDS, `memories.jsonl:${idx + 1}`);
    const needsClosure = !directBlocked && (m.status === 'quarantined' || (rawSources.length > 0 && isSourceCompromised));
    if (directBlocked || (needsClosure && remaining.length === 0)) {
      suppressedCount += 1;
      trackAffected(ownerId, memoryId);
      insMem.run(memoryId, revision, ownerId, String(m.kind), `deleted:${memoryId}`, '[deleted]', '[deleted]', String(m.applies_to), String(m.basis), 'withdrawn', String(m.generator_version), String(m.valid_from), (m.valid_to ?? null) as string | null, String(m.recorded_at), String(m.recorded_to ?? ctx.nowIso), Number(m.seq), '[]', String(m.artifact_ids_json), null, normalizeArchiveSensitivity(m.sensitivity), null, null);
      if (needsClosure) withdrawnRevs.push({ ownerId, memoryId, revision });
    } else if (needsClosure) {
      suppressedCount += 1;
      trackAffected(ownerId, memoryId);
      insMem.run(memoryId, revision, ownerId, String(m.kind), String(m.subject_key), String(m.subject), '[quarantined]', String(m.applies_to), String(m.basis), 'quarantined', String(m.generator_version), String(m.valid_from), (m.valid_to ?? null) as string | null, String(m.recorded_at), (m.recorded_to ?? null) as string | null, Number(m.seq), JSON.stringify(remaining), String(m.artifact_ids_json), null, normalizeArchiveSensitivity(m.sensitivity), null, null);
      toRegenerate.push({ ownerId, memoryId, revision });
    } else {
      insMem.run(memoryId, revision, ownerId, String(m.kind), String(m.subject_key), String(m.subject), String(m.value), String(m.applies_to), String(m.basis), String(m.status), String(m.generator_version), String(m.valid_from), (m.valid_to ?? null) as string | null, String(m.recorded_at), (m.recorded_to ?? null) as string | null, Number(m.seq), String(m.source_event_ids_json), String(m.artifact_ids_json), (m.metadata_json ?? null) as string | null, normalizeArchiveSensitivity(m.sensitivity), ext.extensionsJson, ext.criticalExtensionsJson);
    }
  }
  for (const w of withdrawnRevs) {
    recordMemoryWithdrawalTombstoneInTx(store, w.ownerId, w.memoryId, w.revision, `restore_closure:${w.memoryId}@r${w.revision}`, ctx.nowIso);
  }
  return { suppressedCount, toRegenerate, affectedMemoryKeys: [...affectedMap.values()] };
}

function parseSourceIds(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string' && v.length > 0);
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string' && v.length > 0) : [];
  } catch {
    return [];
  }
}
