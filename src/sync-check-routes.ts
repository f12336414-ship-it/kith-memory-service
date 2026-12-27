import type http from 'node:http';
import {
  findCanonicalDuplicateInTx,
  isEventCandidateTombstonedInTx,
  normalizeIdentityPart,
} from './event-identity.js';
import { readJsonBody, sendJson } from './server-routes.js';
import type { MemoryCoreStore } from './store.js';
import { type AuthContext, MemoryError } from './types.js';

const MAX_CHECK_ITEMS = 500;

interface CheckEventCandidate {
  sourceEventId: string;
  kind?: string;
  actor?: string;
  body?: string;
  occurredAt?: string;
  conversationId?: string;
  turnId?: string;
  originMessageId?: string;
}

function optStr(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string') throw new MemoryError('INVALID_PARAM', `Field "${key}" must be a string`, 400);
  return v;
}

function parseCheckRequest(body: Record<string, unknown>, auth: AuthContext): {
  ownerId: string;
  sourceId: string;
  entries: CheckEventCandidate[];
} {
  let ownerId = auth.ownerId;
  if (body.ownerId !== undefined && body.ownerId !== null) {
    if (typeof body.ownerId !== 'string' || !body.ownerId.trim()) {
      throw new MemoryError('INVALID_PARAM', 'Parameter "ownerId" must be a non-empty string', 400);
    }
    const reqOwner = body.ownerId.trim();
    if (auth.role !== 'admin' && reqOwner !== auth.ownerId) {
      throw new MemoryError('FORBIDDEN', 'Cannot check events for another owner', 403);
    }
    ownerId = reqOwner;
  }

  let requestedSourceId: string | undefined;
  if (body.sourceId !== undefined && body.sourceId !== null) {
    if (typeof body.sourceId !== 'string' || !body.sourceId.trim()) {
      throw new MemoryError('INVALID_PARAM', 'Parameter "sourceId" must be a non-empty string', 400);
    }
    requestedSourceId = body.sourceId.trim();
  }
  if (auth.role !== 'admin' && auth.sourceId && requestedSourceId && requestedSourceId !== auth.sourceId) {
    throw new MemoryError('FORBIDDEN', `Caller is locked to sourceId "${auth.sourceId}"`, 403);
  }
  const sourceId = auth.role === 'admin'
    ? (requestedSourceId ?? auth.sourceId)
    : (auth.sourceId ?? requestedSourceId);
  if (!sourceId) {
    throw new MemoryError('INVALID_PARAM', 'Parameter "sourceId" must be a non-empty string', 400);
  }

  if (body.sourceEventIds !== undefined && !Array.isArray(body.sourceEventIds)) {
    throw new MemoryError('INVALID_PARAM', 'Parameter "sourceEventIds" must be an array', 400);
  }
  if (body.items !== undefined && !Array.isArray(body.items)) {
    throw new MemoryError('INVALID_PARAM', 'Parameter "items" must be an array', 400);
  }

  const rawIds = (body.sourceEventIds ?? []) as unknown[];
  const rawItems = (body.items ?? []) as unknown[];
  if (rawIds.length > MAX_CHECK_ITEMS || rawItems.length > MAX_CHECK_ITEMS) {
    throw new MemoryError('INVALID_PARAM', `Maximum ${MAX_CHECK_ITEMS} items per /v1/sync/check-events request`, 400);
  }

  const byId = new Map<string, CheckEventCandidate>();
  for (let i = 0; i < rawIds.length; i += 1) {
    const id = rawIds[i];
    if (typeof id !== 'string' || !id.trim()) {
      throw new MemoryError('INVALID_PARAM', `sourceEventIds[${i}] must be a non-empty string`, 400);
    }
    if (!byId.has(id)) byId.set(id, { sourceEventId: id });
  }
  for (let i = 0; i < rawItems.length; i += 1) {
    const raw = rawItems[i];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new MemoryError('INVALID_PARAM', `items[${i}] must be an object`, 400);
    }
    const r = raw as Record<string, unknown>;
    if (typeof r.sourceEventId !== 'string' || !r.sourceEventId.trim()) {
      throw new MemoryError('INVALID_PARAM', `items[${i}].sourceEventId must be a non-empty string`, 400);
    }
    const ctxObj = r.context && typeof r.context === 'object' && !Array.isArray(r.context)
      ? (r.context as Record<string, unknown>)
      : undefined;
    byId.set(r.sourceEventId, {
      sourceEventId: r.sourceEventId,
      kind: optStr(r, 'kind'),
      actor: optStr(r, 'actor'),
      body: optStr(r, 'body'),
      occurredAt: optStr(r, 'occurredAt'),
      conversationId: optStr(r, 'conversationId') ?? (ctxObj ? optStr(ctxObj, 'conversationId') : undefined),
      turnId: optStr(r, 'turnId') ?? (ctxObj ? optStr(ctxObj, 'turnId') : undefined),
      originMessageId: optStr(r, 'originMessageId') ?? (ctxObj ? optStr(ctxObj, 'originMessageId') : undefined),
    });
  }
  if (byId.size > MAX_CHECK_ITEMS) {
    throw new MemoryError('INVALID_PARAM', `Maximum ${MAX_CHECK_ITEMS} items per /v1/sync/check-events request`, 400);
  }
  return { ownerId, sourceId, entries: [...byId.values()] };
}

export async function handleSyncCheckEventsRoute(
  method: string,
  url: URL,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  auth: AuthContext,
  store: MemoryCoreStore
): Promise<boolean> {
  if (method !== 'POST' || url.pathname !== '/v1/sync/check-events') return false;
  if (auth.grant) {
    throw new MemoryError('SYNC_WRITER_REQUIRED', 'MemoryGrant tokens cannot access /v1/sync/check-events', 403);
  }
  if (auth.role !== 'sync-writer' && auth.role !== 'harness-client' && auth.role !== 'admin') {
    throw new MemoryError('FORBIDDEN', 'sync-writer, harness-client, or admin required for /v1/sync/check-events', 403);
  }

  const body = await readJsonBody(req);
  const { ownerId, sourceId, entries } = parseCheckRequest(body, auth);

  const evStmt = store.db.prepare(
    'SELECT event_id, deleted_at FROM events WHERE owner_id = ? AND source_id = ? AND source_event_id = ?'
  );

  const present: string[] = [];
  const tombstoned: string[] = [];
  const missing: string[] = [];

  for (const entry of entries) {
    if (isEventCandidateTombstonedInTx(store.db, ownerId, {
      ownerId,
      sourceId,
      sourceEventId: entry.sourceEventId,
      kind: entry.kind,
      actor: entry.actor,
      body: entry.body,
      occurredAt: entry.occurredAt,
      conversationId: entry.conversationId,
      turnId: entry.turnId,
      originMessageId: entry.originMessageId,
    })) {
      tombstoned.push(entry.sourceEventId);
      continue;
    }

    const row = evStmt.get(ownerId, sourceId, entry.sourceEventId) as { event_id: string; deleted_at: string | null } | undefined;
    if (row) {
      if (row.deleted_at) tombstoned.push(entry.sourceEventId);
      else present.push(entry.sourceEventId);
      continue;
    }

    const hasCanonical = Boolean(
      normalizeIdentityPart(entry.conversationId)
      && normalizeIdentityPart(entry.actor)
      && typeof entry.body === 'string'
      && (normalizeIdentityPart(entry.originMessageId) || normalizeIdentityPart(entry.turnId))
    );
    if (hasCanonical) {
      const dup = findCanonicalDuplicateInTx(store.db, ownerId, {
        sourceEventId: entry.sourceEventId,
        kind: entry.kind ?? 'chat.user',
        actor: entry.actor!,
        body: entry.body!,
        occurredAt: entry.occurredAt ?? '',
        context: {
          conversationId: entry.conversationId,
          turnId: entry.turnId,
          originMessageId: entry.originMessageId,
        },
      });
      if (dup) {
        present.push(entry.sourceEventId);
        continue;
      }
    }

    missing.push(entry.sourceEventId);
  }

  sendJson(res, 200, {
    ...store.getDatasetInfo(),
    committedSeq: store.currentSeq(ownerId),
    present,
    tombstoned,
    missing,
  });
  return true;
}
