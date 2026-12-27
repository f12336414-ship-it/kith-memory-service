import type { DatabaseSync } from 'node:sqlite';
import { sha256Hex } from './tokenizer.js';
import type { EventInput } from './types.js';

export interface CanonicalEventIdentityInput {
  ownerId: string;
  sourceId?: string | null;
  sourceEventId?: string | null;
  kind?: string | null;
  actor?: string | null;
  body?: string | null;
  occurredAt?: string | null;
  conversationId?: string | null;
  turnId?: string | null;
  originMessageId?: string | null;
}

const CHAT_STREAM_KINDS = new Set([
  'chat.user',
  'chat.assistant',
  'user_message',
  'assistant_reply',
  'assistant_note',
  'message.user',
  'message.assistant',
]);

export function normalizeIdentityPart(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function normalizeOccurredAtUtc(value: unknown): string | null {
  const raw = normalizeIdentityPart(value);
  if (!raw) return null;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : raw;
}

export function normalizeUtteranceBody(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const normalized = value.replace(/\r\n/g, '\n').trim();
  return normalized.length > 0 ? normalized : null;
}

export function canonicalStreamChannel(kind: unknown): string {
  const k = normalizeIdentityPart(kind)?.toLowerCase() ?? 'chat';
  return CHAT_STREAM_KINDS.has(k) ? 'chat' : k;
}

export function eventKeyHash(ownerId: string, sourceId: string, sourceEventId: string): string {
  return sha256Hex(`${ownerId}|${sourceId}|${sourceEventId}`);
}

export function computeCanonicalAliasHashes(input: CanonicalEventIdentityInput): string[] {
  const hashes: string[] = [];
  const convId = normalizeIdentityPart(input.conversationId);
  const actor = normalizeIdentityPart(input.actor)?.toLowerCase() ?? null;
  if (!convId || !actor) return hashes;

  const originMsgId = normalizeIdentityPart(input.originMessageId);
  const normBody = normalizeUtteranceBody(input.body);
  const bodyHash = normBody ? sha256Hex(normBody) : null;

  if (originMsgId) {
    hashes.push(sha256Hex(`${input.ownerId}|canonical_msg|${convId}|${originMsgId}|${actor}`));
  } else {
    const turnId = normalizeIdentityPart(input.turnId);
    if (turnId && bodyHash) {
      const channel = canonicalStreamChannel(input.kind);
      hashes.push(sha256Hex(`${input.ownerId}|canonical_turn|${convId}|${turnId}|${actor}|${channel}|${bodyHash}`));
    }
  }
  const normAt = normalizeOccurredAtUtc(input.occurredAt);
  if (normAt && bodyHash) {
    hashes.push(sha256Hex(`${input.ownerId}|canonical_utterance|${convId}|${normAt}|${actor}|${bodyHash}`));
  }
  return [...new Set(hashes)];
}

export function computeEventTombstoneHashes(input: CanonicalEventIdentityInput): string[] {
  const out: string[] = [];
  const srcId = normalizeIdentityPart(input.sourceId);
  const srcEvId = normalizeIdentityPart(input.sourceEventId);
  if (srcId && srcEvId) out.push(eventKeyHash(input.ownerId, srcId, srcEvId));
  for (const alias of computeCanonicalAliasHashes(input)) {
    if (!out.includes(alias)) out.push(alias);
  }
  return out;
}

export function isEventTombstonedInTx(
  db: DatabaseSync,
  ownerId: string,
  sourceId: string,
  item: EventInput
): boolean {
  const hashes = computeEventTombstoneHashes({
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
  const stmt = db.prepare('SELECT 1 FROM tombstones WHERE owner_id = ? AND key_hash = ?');
  for (const h of hashes) {
    if (stmt.get(ownerId, h)) return true;
  }
  return false;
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
    if (originMsgId && existingOriginMsgId) {
      if (originMsgId === existingOriginMsgId) {
        return {
          event_id: String(r.event_id),
          seq: Number(r.seq),
          work_id: typeof r.work_id === 'string' ? r.work_id : null,
          sensitivity: String(r.sensitivity),
        };
      }
      continue;
    }
    const turnMatch = Boolean(turnId && normalizeIdentityPart(r.turn_id) === turnId && canonicalStreamChannel(r.kind) === channel);
    if (turnMatch) {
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
    `SELECT e.event_id, e.kind, e.actor, e.body, e.occurred_at,
            c.conversation_id, c.turn_id, c.origin_message_id
     FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE e.owner_id = ? AND e.event_id = ?`
  ).get(ownerId, eventId) as Record<string, unknown> | undefined;
  if (!row) return [];
  const convId = normalizeIdentityPart(row.conversation_id);
  if (!convId) return [];
  const targetOriginMsgId = normalizeIdentityPart(row.origin_message_id);
  const targetAliases = new Set(computeCanonicalAliasHashes({
    ownerId,
    kind: row.kind as string | null,
    actor: row.actor as string | null,
    body: row.body as string | null,
    occurredAt: row.occurred_at as string | null,
    conversationId: convId,
    turnId: row.turn_id as string | null,
    originMessageId: targetOriginMsgId,
  }));
  if (targetAliases.size === 0) return [];
  const candidates = db.prepare(
    `SELECT e.event_id, e.kind, e.actor, e.body, e.occurred_at, c.conversation_id, c.turn_id, c.origin_message_id
     FROM event_context c JOIN events e ON e.event_id = c.event_id
     WHERE c.owner_id = ? AND c.conversation_id = ? AND e.event_id != ? AND e.deleted_at IS NULL`
  ).all(ownerId, convId, eventId) as Array<Record<string, unknown>>;
  const out: string[] = [];
  for (const cand of candidates) {
    const candOriginMsgId = normalizeIdentityPart(cand.origin_message_id);
    if (targetOriginMsgId && candOriginMsgId && targetOriginMsgId !== candOriginMsgId) continue;
    const aliases = computeCanonicalAliasHashes({
      ownerId,
      kind: cand.kind as string | null,
      actor: cand.actor as string | null,
      body: cand.body as string | null,
      occurredAt: cand.occurred_at as string | null,
      conversationId: convId,
      turnId: cand.turn_id as string | null,
      originMessageId: candOriginMsgId,
    });
    if (aliases.some((h) => targetAliases.has(h))) out.push(String(cand.event_id));
  }
  return out;
}

export function isArchivedEventTombstoned(
  ev: Record<string, unknown>,
  tombSet: ReadonlySet<string>
): boolean {
  const ownerId = normalizeIdentityPart(ev.owner_id);
  if (!ownerId) return false;
  const hashes = computeEventTombstoneHashes({
    ownerId,
    sourceId: ev.source_id as string | null,
    sourceEventId: ev.source_event_id as string | null,
    kind: ev.kind as string | null,
    actor: ev.actor as string | null,
    body: ev.body as string | null,
    occurredAt: ev.occurred_at as string | null,
    conversationId: ev.conversation_id as string | null,
    turnId: ev.turn_id as string | null,
    originMessageId: ev.origin_message_id as string | null,
  });
  return hashes.some((h) => tombSet.has(`${ownerId}|${h}`));
}
