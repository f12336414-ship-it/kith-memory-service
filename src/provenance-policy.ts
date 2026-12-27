import type { DatabaseSync } from 'node:sqlite';
import { normalizeCompartment } from './sensitivity.js';
import {
  type AuthContext,
  type EventInput,
  type EventRecord,
  type IngestMode,
  type MemoryBasis,
  MemoryError,
} from './types.js';

export const TRUSTED_RECEIPT_KINDS: ReadonlySet<string> = new Set([
  'verified_receipt',
  'task_receipt',
  'execution_receipt',
  'receipt',
]);

const RAW_USER_KINDS: ReadonlySet<string> = new Set([
  'user_message',
  'chat.user',
  'message.user',
]);

const WORKER_CAPTURE_ROLES: ReadonlySet<string> = new Set([
  'delegated',
  'attached',
  'delegate',
  'task_prompt',
  'work_trace',
  'deliverable',
  'assistant_reply',
]);

export function isNonUserOrNoteEvent(ev: Pick<EventRecord | EventInput, 'actor' | 'kind'>): boolean {
  return ev.kind === 'assistant_note' || ev.actor !== 'user';
}

export function isRawUserUtteranceEvent(
  ev: Pick<EventInput, 'actor' | 'kind' | 'context'>,
  requestedCaptureRole?: string,
  ownerId?: string
): boolean {
  return (
    ev.actor === 'user'
    || (ownerId !== undefined && ev.actor === ownerId)
    || RAW_USER_KINDS.has(ev.kind)
    || ev.context?.captureRole === 'human_utterance'
    || requestedCaptureRole === 'human_utterance'
  );
}

export function isTrustedReceiptEvent(
  ev: Pick<EventRecord | EventInput, 'actor' | 'kind' | 'context'>
): boolean {
  if (ev.kind === 'assistant_note' || ev.actor === 'assistant') return false;
  if (ev.context?.captureRole && WORKER_CAPTURE_ROLES.has(ev.context.captureRole)) return false;
  return TRUSTED_RECEIPT_KINDS.has(ev.kind) || ev.kind.endsWith('.receipt');
}

export function isStaticRawCaptureRole(auth: AuthContext): boolean {
  return !auth.grant && (auth.role === 'sync-writer' || auth.role === 'admin');
}

export function hasRevisionAuthority(auth: AuthContext): boolean {
  if (auth.role === 'work-scoped-reader') return false;
  if (auth.grant) {
    if (auth.grant.mode === 'delegated' || auth.grant.mode === 'attached') return false;
    return auth.grant.canWrite === true && auth.grant.allowedTools.includes('memory_correct');
  }
  return auth.role === 'harness-client' || auth.role === 'mutator' || auth.role === 'admin';
}

export function assertRevisionAuthority(auth: AuthContext): void {
  if (!hasRevisionAuthority(auth)) {
    throw new MemoryError(
      'REVISION_AUTHORITY_REQUIRED',
      'Delegated, attached, and work-scoped principals cannot execute authoritative memory_correct',
      403
    );
  }
}

export function canEventMaterializeConstraint(
  ev: Pick<EventInput, 'actor' | 'kind' | 'context'>,
  opts: { allowConstraints: boolean; ingestMode: IngestMode; trustedSyncWriter: boolean }
): boolean {
  if (!opts.allowConstraints || opts.ingestMode === 'backfill') return false;
  if (ev.kind === 'assistant_note' || ev.actor !== 'user') return false;
  if (ev.context?.taskId) return false;
  if (ev.context?.captureRole && WORKER_CAPTURE_ROLES.has(ev.context.captureRole)) return false;
  if (normalizeCompartment(ev.context?.workId) !== null && !opts.trustedSyncWriter) return false;
  return true;
}

interface CaptureOwnerLookupRow {
  capture_owner_id: string;
  stream_key: string;
  principal_id: string;
  root_session_id: string | null;
  ctx_meta: string | null;
}

function parseCaptureSourceId(ctxMeta: string | null): string | null {
  if (!ctxMeta) return null;
  try {
    const parsed = JSON.parse(ctxMeta) as Record<string, unknown>;
    return typeof parsed.captureSourceId === 'string' && parsed.captureSourceId.trim()
      ? parsed.captureSourceId.trim()
      : null;
  } catch {
    return null;
  }
}

function findMatchingCaptureOwners(
  db: DatabaseSync,
  ownerId: string,
  conversationId: string | undefined,
  rootSessionId: string | undefined
): CaptureOwnerLookupRow[] {
  const byId = new Map<string, CaptureOwnerLookupRow>();
  if (conversationId) {
    const rows = db.prepare(
      `SELECT co.capture_owner_id, co.stream_key, co.principal_id, co.root_session_id, mc.metadata_json AS ctx_meta
       FROM capture_owners co
       LEFT JOIN memory_contexts mc ON mc.capture_owner_id = co.capture_owner_id
       WHERE co.owner_id = ? AND co.stream_key = ?`
    ).all(ownerId, conversationId) as unknown as CaptureOwnerLookupRow[];
    for (const r of rows) byId.set(r.capture_owner_id, r);
  }
  if (rootSessionId) {
    const rows = db.prepare(
      `SELECT co.capture_owner_id, co.stream_key, co.principal_id, co.root_session_id, mc.metadata_json AS ctx_meta
       FROM capture_owners co
       LEFT JOIN memory_contexts mc ON mc.capture_owner_id = co.capture_owner_id
       WHERE co.owner_id = ? AND co.root_session_id = ?`
    ).all(ownerId, rootSessionId) as unknown as CaptureOwnerLookupRow[];
    for (const r of rows) byId.set(r.capture_owner_id, r);
  }
  return [...byId.values()];
}

function callerMatchesCaptureOwner(
  auth: AuthContext,
  resolvedSourceId: string,
  row: CaptureOwnerLookupRow
): boolean {
  if (auth.grant) {
    return auth.grant.mode === 'root' && auth.grant.principalId === row.principal_id;
  }
  if (resolvedSourceId === row.principal_id) return true;
  if (auth.role === 'sync-writer' && auth.sourceId) {
    const claimedBySource = parseCaptureSourceId(row.ctx_meta);
    if (claimedBySource && claimedBySource === auth.sourceId) return true;
  }
  return false;
}

export function assertMcpRecordEventsAuthority(
  db: DatabaseSync,
  auth: AuthContext,
  resolvedSourceId: string,
  events: readonly EventInput[],
  requestedCaptureRoles: ReadonlyArray<string | undefined>
): void {
  const staticTrusted = isStaticRawCaptureRole(auth);
  const isRootGrant = auth.grant?.mode === 'root';
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    const reqRole = requestedCaptureRoles[i];
    if (!staticTrusted && (TRUSTED_RECEIPT_KINDS.has(ev.kind) || ev.kind.endsWith('.receipt') || ev.kind === 'memory_doc')) {
      throw new MemoryError('CAPTURE_AUTHORITY_REQUIRED', `Event kind "${ev.kind}" requires sync-writer capture authority`, 403);
    }
    if (!isRawUserUtteranceEvent(ev, reqRole, auth.ownerId)) continue;

    if (!staticTrusted && !isRootGrant) {
      const convOwners = findMatchingCaptureOwners(db, auth.ownerId, ev.context?.conversationId, undefined);
      if (convOwners.some((row) => !callerMatchesCaptureOwner(auth, resolvedSourceId, row))) {
        throw new MemoryError('CAPTURE_OWNER_MISMATCH', 'Stream is already owned by another capture principal', 403);
      }
      throw new MemoryError(
        'CAPTURE_AUTHORITY_REQUIRED',
        'Only sync-writer or an owning root capture grant may submit actor="user" or human_utterance events',
        403
      );
    }

    const rootSess = ev.context?.rootSessionId ?? auth.grant?.rootSessionId;
    const owners = findMatchingCaptureOwners(db, auth.ownerId, ev.context?.conversationId, rootSess);
    for (const row of owners) {
      if (!callerMatchesCaptureOwner(auth, resolvedSourceId, row)) {
        throw new MemoryError(
          'CAPTURE_OWNER_MISMATCH',
          `Stream "${row.stream_key}" is owned by capture principal "${row.principal_id}"`,
          403
        );
      }
    }
    if (isRootGrant && owners.length === 0) {
      throw new MemoryError(
        'CAPTURE_AUTHORITY_REQUIRED',
        'Root grant does not own a capture_owners record for this stream',
        403
      );
    }
  }
}

export function assertSyncEventsCaptureAuthority(
  db: DatabaseSync,
  auth: AuthContext,
  resolvedSourceId: string,
  events: readonly EventInput[]
): void {
  for (const ev of events) {
    if (!isRawUserUtteranceEvent(ev, undefined, auth.ownerId)) continue;
    const owners = findMatchingCaptureOwners(db, auth.ownerId, ev.context?.conversationId, ev.context?.rootSessionId);
    for (const row of owners) {
      if (!callerMatchesCaptureOwner(auth, resolvedSourceId, row)) {
        throw new MemoryError(
          'CAPTURE_OWNER_MISMATCH',
          `Stream "${row.stream_key}" is owned by capture principal "${row.principal_id}"`,
          403
        );
      }
    }
  }
}

export function resolveMcpCorrectionBasis(
  auth: AuthContext,
  citedEvents: ReadonlyArray<EventRecord | null>,
  requestedBasis: MemoryBasis | undefined
): MemoryBasis {
  const liveEvents = citedEvents.filter((ev): ev is EventRecord => Boolean(ev && !ev.deletedAt));
  const hasUserEvidence = liveEvents.some((ev) => ev.actor === 'user' && ev.kind !== 'assistant_note');
  const hasReceiptEvidence = liveEvents.some((ev) => isTrustedReceiptEvent(ev));

  if (requestedBasis === undefined) {
    return 'model_inferred';
  }
  if (requestedBasis === 'user_explicit' && !hasUserEvidence) {
    throw new MemoryError(
      'INVALID_BASIS_FOR_EVIDENCE',
      'basis="user_explicit" requires at least one non-note user utterance source event',
      403
    );
  }
  if (requestedBasis === 'verified_receipt' && !hasReceiptEvidence && !isStaticRawCaptureRole(auth)) {
    throw new MemoryError(
      'INVALID_BASIS_FOR_EVIDENCE',
      'basis="verified_receipt" requires trusted receipt evidence',
      403
    );
  }
  return requestedBasis;
}

export function assertStoreCorrectionBasisAllowed(
  db: DatabaseSync,
  ownerId: string,
  basis: MemoryBasis,
  sourceEventIds: readonly string[]
): void {
  if (basis !== 'user_explicit' || sourceEventIds.length === 0) return;
  const stmt = db.prepare('SELECT actor, kind, deleted_at FROM events WHERE owner_id = ? AND event_id = ?');
  let found = 0;
  let hasQualified = false;
  for (const eid of sourceEventIds) {
    const row = stmt.get(ownerId, eid) as { actor?: string; kind?: string; deleted_at?: string | null } | undefined;
    if (!row || row.deleted_at) continue;
    found += 1;
    if (((row.actor === 'user' || row.actor === ownerId) && row.kind !== 'assistant_note') || row.kind === 'memory_doc') {
      hasQualified = true;
    }
  }
  if (found > 0 && !hasQualified) {
    throw new MemoryError(
      'INVALID_BASIS_FOR_EVIDENCE',
      'user_explicit basis cannot be backed solely by assistant_note or non-user events',
      403
    );
  }
}
