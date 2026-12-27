import type { DatabaseSync } from 'node:sqlite';
import {
  buildTombstoneLookup,
  type CandidateIdentityHashes,
  type CanonicalEventIdentityInput,
  canonicalStreamChannel,
  computeCandidateIdentityHashes,
  computeCanonicalAliasHashes,
  computeEventTombstoneEntries,
  computeEventTombstoneHashes,
  eventKeyHash,
  type EventTombstoneEntry,
  isArchivedEventTombstoned,
  normalizeIdentityPart,
  normalizeOccurredAtUtc,
  normalizeUtteranceBody,
  type TombstoneKeyKind,
  type TombstoneMatchRow,
  tombstoneRowMatchesCandidate,
} from './event-identity-hashes.js';
import type { EventInput } from './types.js';

export {
  buildTombstoneLookup,
  type CandidateIdentityHashes,
  type CanonicalEventIdentityInput,
  canonicalStreamChannel,
  computeCandidateIdentityHashes,
  computeCanonicalAliasHashes,
  computeEventTombstoneEntries,
  computeEventTombstoneHashes,
  eventKeyHash,
  type EventTombstoneEntry,
  isArchivedEventTombstoned,
  normalizeIdentityPart,
  normalizeOccurredAtUtc,
  normalizeUtteranceBody,
  type TombstoneKeyKind,
  type TombstoneMatchRow,
  tombstoneRowMatchesCandidate,
};

export function isEventCandidateTombstonedInTx(
  db: DatabaseSync,
  ownerId: string,
  input: CanonicalEventIdentityInput
): boolean {
  const entries = computeEventTombstoneEntries(input);
  const cand = computeCandidateIdentityHashes(input);
  const stmt = db.prepare('SELECT key_kind, origin_msg_hash, turn_hash FROM tombstones WHERE owner_id = ? AND key_hash = ?');
  for (const entry of entries) {
    const row = stmt.get(ownerId, entry.hash) as TombstoneMatchRow | undefined;
    if (row && tombstoneRowMatchesCandidate(row, cand)) return true;
  }
  return false;
}

export function isEventTombstonedInTx(
  db: DatabaseSync,
  ownerId: string,
  sourceId: string,
  item: EventInput
): boolean {
  return isEventCandidateTombstonedInTx(db, ownerId, {
    ownerId,
    sourceId,
    sourceEventId: item.sourceEventId,
    kind: item.kind,
    actor: item.actor,
    body: item.body,
    occurredAt: item.occurredAt,
    conversationId: item.context?.conversationId,
    turnId: item.context?.turnId,
    originMessageId: item.context?.originMessageId,
  });
}

export interface CanonicalDuplicateMatch {
  event_id: string;
  seq: number;
  work_id: string | null;
  sensitivity: string;
}

export function findCanonicalDuplicateInTx(
  db: DatabaseSync,
  ownerId: string,
  item: EventInput
): CanonicalDuplicateMatch | undefined {
  const convId = normalizeIdentityPart(item.context?.conversationId);
  const turnId = normalizeIdentityPart(item.context?.turnId);
  const originMsgId = normalizeIdentityPart(item.context?.originMessageId);
  const actor = normalizeIdentityPart(item.actor)?.toLowerCase() ?? null;
  const normBody = normalizeUtteranceBody(item.body);
  if (!convId || !actor || !normBody || (!turnId && !originMsgId)) return undefined;

  const channel = canonicalStreamChannel(item.kind);
  const rows = db.prepare(
    `SELECT e.event_id, e.seq, e.kind, e.actor, e.body, e.sensitivity, c.turn_id, c.origin_message_id, c.work_id
     FROM event_context c
     JOIN events e ON e.event_id = c.event_id
     WHERE c.owner_id = ? AND c.conversation_id = ? AND e.deleted_at IS NULL
       AND ((? IS NOT NULL AND c.origin_message_id = ?) OR (? IS NOT NULL AND c.turn_id = ?))`
  ).all(ownerId, convId, originMsgId, originMsgId, turnId, turnId) as Array<{
    event_id: string; seq: number; kind: string; actor: string; body: string | null;
    sensitivity: string; turn_id: string | null; origin_message_id: string | null; work_id: string | null;
  }>;

  for (const r of rows) {
    if (normalizeIdentityPart(r.actor)?.toLowerCase() !== actor) continue;
    if (normalizeUtteranceBody(r.body) !== normBody) continue;
    const existingOriginMsgId = normalizeIdentityPart(r.origin_message_id);
    const existingTurnId = normalizeIdentityPart(r.turn_id);
    if (originMsgId && existingOriginMsgId && originMsgId !== existingOriginMsgId) continue;
    if (turnId && existingTurnId && turnId !== existingTurnId) continue;
    const msgMatch = Boolean(originMsgId && existingOriginMsgId && originMsgId === existingOriginMsgId);
    const turnMatch = Boolean(turnId && existingTurnId === turnId && canonicalStreamChannel(r.kind) === channel);
    if (msgMatch || turnMatch) {
      return {
        event_id: String(r.event_id),
        seq: Number(r.seq),
        work_id: typeof r.work_id === 'string' ? r.work_id : null,
        sensitivity: String(r.sensitivity),
      };
    }
  }
  return undefined;
}

export function findCanonicalSiblingEventIdsInTx(
  db: DatabaseSync,
  ownerId: string,
  eventId: string
): string[] {
  const row = db.prepare(
    `SELECT e.event_id, e.kind, e.actor, e.body, e.occurred_at, c.conversation_id, c.turn_id, c.origin_message_id
     FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE e.owner_id = ? AND e.event_id = ?`
  ).get(ownerId, eventId) as Record<string, unknown> | undefined;
  if (!row) return [];
  const convId = normalizeIdentityPart(row.conversation_id);
  if (!convId) return [];
  const targetOriginMsgId = normalizeIdentityPart(row.origin_message_id);
  const targetTurnId = normalizeIdentityPart(row.turn_id);
  const targetEntries = computeEventTombstoneEntries({
    ownerId, kind: row.kind as string | null, actor: row.actor as string | null, body: row.body as string | null,
    occurredAt: row.occurred_at as string | null, conversationId: convId, turnId: targetTurnId, originMessageId: targetOriginMsgId,
  }).filter((e) => e.keyKind !== 'primary');
  if (targetEntries.length === 0) return [];
  const targetByHash = new Map(targetEntries.map((e) => [e.hash, e]));
  const candidates = db.prepare(
    `SELECT e.event_id, e.kind, e.actor, e.body, e.occurred_at, c.conversation_id, c.turn_id, c.origin_message_id
     FROM event_context c JOIN events e ON e.event_id = c.event_id
     WHERE c.owner_id = ? AND c.conversation_id = ? AND e.event_id != ? AND e.deleted_at IS NULL`
  ).all(ownerId, convId, eventId) as Array<Record<string, unknown>>;
  const out: string[] = [];
  for (const cand of candidates) {
    const candOriginMsgId = normalizeIdentityPart(cand.origin_message_id);
    const candTurnId = normalizeIdentityPart(cand.turn_id);
    if (targetOriginMsgId && candOriginMsgId && targetOriginMsgId !== candOriginMsgId) continue;
    if (targetTurnId && candTurnId && targetTurnId !== candTurnId) continue;
    const candEntries = computeEventTombstoneEntries({
      ownerId, kind: cand.kind as string | null, actor: cand.actor as string | null, body: cand.body as string | null,
      occurredAt: cand.occurred_at as string | null, conversationId: convId, turnId: candTurnId, originMessageId: candOriginMsgId,
    }).filter((e) => e.keyKind !== 'primary');
    const matched = candEntries.some((ce) => {
      const te = targetByHash.get(ce.hash);
      return Boolean(te && tombstoneRowMatchesCandidate(
        { key_kind: te.keyKind, origin_msg_hash: te.originMsgHash, turn_hash: te.turnHash },
        { originMsgHash: ce.originMsgHash, turnHash: ce.turnHash }
      ));
    });
    if (matched) out.push(String(cand.event_id));
  }
  return out;
}
