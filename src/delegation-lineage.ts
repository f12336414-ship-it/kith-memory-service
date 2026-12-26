import type { DatabaseSync } from 'node:sqlite';
import { mapCaptureOwnerRow, mapContextRow, mapInvocationRow } from './delegation-mappers.js';
import type {
  CaptureOwnerRecord,
  ContextLineageResponse,
  MemoryContextRecord,
  MemoryInvocationRecord,
} from './delegation-types.js';
import { type AuthContext, MemoryError } from './types.js';

export function readContextLineage(
  db: DatabaseSync,
  contextId: string,
  callerAuth: AuthContext
): ContextLineageResponse {
  const ctxRow = db.prepare('SELECT * FROM memory_contexts WHERE context_id = ?')
    .get(contextId) as Record<string, unknown> | undefined;
  if (!ctxRow) throw new MemoryError('NOT_FOUND', `Context not found: ${contextId}`, 404);
  const context = mapContextRow(ctxRow);
  if (context.ownerId !== callerAuth.ownerId && callerAuth.role !== 'admin') {
    throw new MemoryError('FORBIDDEN', 'Access denied', 403);
  }

  const contexts: MemoryContextRecord[] = [];
  const seenCtx = new Set<string>();
  let curCtx: MemoryContextRecord | null = context;
  while (curCtx && !seenCtx.has(curCtx.contextId)) {
    seenCtx.add(curCtx.contextId);
    contexts.unshift(curCtx);
    const pRow: Record<string, unknown> | undefined = curCtx.parentContextId
      ? (db.prepare('SELECT * FROM memory_contexts WHERE context_id = ?').get(curCtx.parentContextId) as Record<string, unknown> | undefined)
      : undefined;
    curCtx = pRow ? mapContextRow(pRow) : null;
  }

  if (callerAuth.grant) {
    const callerCtxId = callerAuth.grant.contextId;
    if (!contexts.some((c) => c.contextId === callerCtxId)) {
      throw new MemoryError('FORBIDDEN', 'Grant cannot inspect unrelated context lineage', 403);
    }
  } else if (callerAuth.role === 'work-scoped-reader' && context.compartment !== callerAuth.workId) {
    throw new MemoryError('FORBIDDEN', 'Access denied', 403);
  }

  const directInvRows = db.prepare(
    'SELECT * FROM memory_invocations WHERE owner_id = ? AND context_id = ? ORDER BY created_at ASC, invocation_id ASC'
  ).all(context.ownerId, context.contextId) as Array<Record<string, unknown>>;

  const invMap = new Map<string, MemoryInvocationRecord>();
  const queue = directInvRows.map(mapInvocationRow);
  while (queue.length > 0) {
    const inv = queue.shift()!;
    if (invMap.has(inv.invocationId)) continue;
    invMap.set(inv.invocationId, inv);
    if (inv.parentInvocationId && !invMap.has(inv.parentInvocationId)) {
      const pRow = db.prepare('SELECT * FROM memory_invocations WHERE invocation_id = ?')
        .get(inv.parentInvocationId) as Record<string, unknown> | undefined;
      if (pRow) queue.push(mapInvocationRow(pRow));
    }
  }

  const ordered: MemoryInvocationRecord[] = [];
  const placed = new Set<string>();
  const visit = (inv: MemoryInvocationRecord) => {
    if (placed.has(inv.invocationId)) return;
    if (inv.parentInvocationId && invMap.has(inv.parentInvocationId)) {
      visit(invMap.get(inv.parentInvocationId)!);
    }
    placed.add(inv.invocationId);
    ordered.push(inv);
  };
  const sorted = [...invMap.values()].sort(
    (a, b) => a.createdAt.localeCompare(b.createdAt) || a.invocationId.localeCompare(b.invocationId)
  );
  for (const inv of sorted) visit(inv);

  let captureOwner: CaptureOwnerRecord | undefined;
  if (context.captureOwnerId) {
    const capRow = db.prepare('SELECT * FROM capture_owners WHERE capture_owner_id = ?')
      .get(context.captureOwnerId) as Record<string, unknown> | undefined;
    if (capRow) captureOwner = mapCaptureOwnerRow(capRow);
  }

  return { context, invocations: ordered, ...(captureOwner ? { captureOwner } : {}), contexts };
}

export function isAncestorOrSelfGrant(db: DatabaseSync, ancestorId: string, targetGrantId: string): boolean {
  let curId: string | null = targetGrantId;
  const seen = new Set<string>();
  while (curId && !seen.has(curId)) {
    if (curId === ancestorId) return true;
    seen.add(curId);
    const row = db.prepare('SELECT parent_grant_id FROM memory_grants WHERE grant_id = ?')
      .get(curId) as { parent_grant_id: string | null } | undefined;
    curId = row?.parent_grant_id ?? null;
  }
  return false;
}
