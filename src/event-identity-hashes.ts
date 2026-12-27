import { sha256Hex } from './tokenizer.js';

export type TombstoneKeyKind = 'primary' | 'canonical_msg' | 'canonical_turn_body' | 'canonical_utterance';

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

export interface EventTombstoneEntry {
  hash: string;
  keyKind: TombstoneKeyKind;
  originMsgHash: string | null;
  turnHash: string | null;
}

export interface TombstoneMatchRow {
  key_kind?: string | null;
  origin_msg_hash?: string | null;
  turn_hash?: string | null;
}

export interface CandidateIdentityHashes {
  originMsgHash: string | null;
  turnHash: string | null;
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

export function computeCandidateIdentityHashes(
  input: Pick<CanonicalEventIdentityInput, 'originMessageId' | 'turnId'>
): CandidateIdentityHashes {
  const originMsgId = normalizeIdentityPart(input.originMessageId);
  const turnId = normalizeIdentityPart(input.turnId);
  return {
    originMsgHash: originMsgId ? sha256Hex(originMsgId) : null,
    turnHash: turnId ? sha256Hex(turnId) : null,
  };
}

export function computeEventTombstoneEntries(input: CanonicalEventIdentityInput): EventTombstoneEntry[] {
  const { originMsgHash, turnHash } = computeCandidateIdentityHashes(input);
  const entries: EventTombstoneEntry[] = [];
  const seen = new Set<string>();
  const push = (hash: string, keyKind: TombstoneKeyKind): void => {
    if (seen.has(hash)) return;
    seen.add(hash);
    entries.push({ hash, keyKind, originMsgHash, turnHash });
  };

  const srcId = normalizeIdentityPart(input.sourceId);
  const srcEvId = normalizeIdentityPart(input.sourceEventId);
  if (srcId && srcEvId) push(eventKeyHash(input.ownerId, srcId, srcEvId), 'primary');

  const convId = normalizeIdentityPart(input.conversationId);
  const actor = normalizeIdentityPart(input.actor)?.toLowerCase() ?? null;
  if (!convId || !actor) return entries;

  const originMsgId = normalizeIdentityPart(input.originMessageId);
  const turnId = normalizeIdentityPart(input.turnId);
  const normBody = normalizeUtteranceBody(input.body);
  const bodyHash = normBody ? sha256Hex(normBody) : null;

  if (originMsgId) {
    push(sha256Hex(`${input.ownerId}|canonical_msg|${convId}|${originMsgId}|${actor}`), 'canonical_msg');
  }
  if (turnId && bodyHash) {
    const channel = canonicalStreamChannel(input.kind);
    push(sha256Hex(`${input.ownerId}|canonical_turn|${convId}|${turnId}|${actor}|${channel}|${bodyHash}`), 'canonical_turn_body');
  }
  const normAt = normalizeOccurredAtUtc(input.occurredAt);
  if (normAt && bodyHash) {
    push(sha256Hex(`${input.ownerId}|canonical_utterance|${convId}|${normAt}|${actor}|${bodyHash}`), 'canonical_utterance');
  }
  return entries;
}

export function computeCanonicalAliasHashes(input: CanonicalEventIdentityInput): string[] {
  return computeEventTombstoneEntries(input).filter((e) => e.keyKind !== 'primary').map((e) => e.hash);
}

export function computeEventTombstoneHashes(input: CanonicalEventIdentityInput): string[] {
  return computeEventTombstoneEntries(input).map((e) => e.hash);
}

export function tombstoneRowMatchesCandidate(
  tombRow: TombstoneMatchRow,
  cand: CandidateIdentityHashes
): boolean {
  const kind = normalizeIdentityPart(tombRow.key_kind);
  if (!kind || kind === 'primary' || kind === 'canonical_msg') return true;
  const tombOrigin = normalizeIdentityPart(tombRow.origin_msg_hash)?.toLowerCase() ?? null;
  const candOrigin = normalizeIdentityPart(cand.originMsgHash)?.toLowerCase() ?? null;
  if (kind === 'canonical_turn_body') {
    return !(tombOrigin && candOrigin && tombOrigin !== candOrigin);
  }
  if (kind === 'canonical_utterance') {
    if (tombOrigin && candOrigin && tombOrigin !== candOrigin) return false;
    const tombTurn = normalizeIdentityPart(tombRow.turn_hash)?.toLowerCase() ?? null;
    const candTurn = normalizeIdentityPart(cand.turnHash)?.toLowerCase() ?? null;
    return !(tombTurn && candTurn && tombTurn !== candTurn);
  }
  return true;
}

export function buildTombstoneLookup(
  tombstones: ReadonlyArray<Record<string, unknown>>
): Map<string, TombstoneMatchRow[]> {
  const map = new Map<string, TombstoneMatchRow[]>();
  for (const t of tombstones) {
    const ownerId = normalizeIdentityPart(t.owner_id);
    const keyHash = normalizeIdentityPart(t.key_hash)?.toLowerCase();
    if (!ownerId || !keyHash) continue;
    const k = `${ownerId}|${keyHash}`;
    const list = map.get(k) ?? [];
    list.push({
      key_kind: normalizeIdentityPart(t.key_kind),
      origin_msg_hash: normalizeIdentityPart(t.origin_msg_hash),
      turn_hash: normalizeIdentityPart(t.turn_hash),
    });
    map.set(k, list);
  }
  return map;
}

export function isArchivedEventTombstoned(
  ev: Record<string, unknown>,
  tombLookup: ReadonlySet<string> | ReadonlyMap<string, readonly TombstoneMatchRow[]>
): boolean {
  const ownerId = normalizeIdentityPart(ev.owner_id);
  if (!ownerId) return false;
  const input: CanonicalEventIdentityInput = {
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
  };
  const entries = computeEventTombstoneEntries(input);
  if (!('get' in tombLookup)) {
    return entries.some((e) => tombLookup.has(`${ownerId}|${e.hash}`));
  }
  const cand = computeCandidateIdentityHashes(input);
  return entries.some((e) => {
    const rows = tombLookup.get(`${ownerId}|${e.hash}`);
    return Boolean(rows && rows.some((row) => tombstoneRowMatchesCandidate(row, cand)));
  });
}
