import { randomBytes, randomUUID } from 'node:crypto';
import { getDatasetInfo } from './dataset-lineage.js';
import { isAncestorOrSelfGrant, readContextLineage } from './delegation-lineage.js';
import { mapContextRow, mapGrantRow, mapInvocationRow, toIssuedGrant } from './delegation-mappers.js';
import {
  assertPolicyWithinStaticCaller,
  grantToAuthContext,
  resolveChildGrantPolicy,
  type ResolvedGrantPolicy,
  resolveRootGrantPolicy,
} from './delegation-policy.js';
import {
  type AttachContextRequest,
  type CaptureOwnerRecord,
  type ChildContextResponse,
  type ContextLineageResponse,
  type ForkContextRequest,
  GRANT_AUDIENCE,
  GRANT_TOKEN_PREFIX,
  type GrantResolveResult,
  type IssuedMemoryGrant,
  type MemoryContextRecord,
  type MemoryGrantRecord,
  type OpenContextRequest,
  type OpenContextResponse,
  TRUSTED_OPEN_ROLES,
} from './delegation-types.js';
import type { MemoryCoreStore } from './store.js';
import { sha256Hex } from './tokenizer.js';
import { type AuthContext, type DelegationMode, MemoryError } from './types.js';

export class DelegationStore {
  constructor(private readonly store: MemoryCoreStore) {}

  private principalForInvocation(invocationId: string): string {
    const row = this.store.db.prepare('SELECT principal_id FROM memory_invocations WHERE invocation_id = ?')
      .get(invocationId) as { principal_id: string } | undefined;
    return row ? String(row.principal_id) : 'delegated_agent';
  }

  private getGrantByIdRaw(grantId: string): MemoryGrantRecord | null {
    const row = this.store.db.prepare('SELECT * FROM memory_grants WHERE grant_id = ?')
      .get(grantId) as Record<string, unknown> | undefined;
    return row ? mapGrantRow(row, this.principalForInvocation(String(row.invocation_id))) : null;
  }

  private validateGrantRow(row: Record<string, unknown>, nowMs: number): GrantResolveResult {
    const live = getDatasetInfo(this.store.db);
    let cur: Record<string, unknown> | undefined = row;
    const seen = new Set<string>();
    const leafId = String(row.grant_id);
    while (cur) {
      const gid = String(cur.grant_id);
      if (seen.has(gid)) return { ok: false, code: 'GRANT_REVOKED', error: 'Cyclic grant lineage detected' };
      seen.add(gid);
      if (String(cur.audience) !== GRANT_AUDIENCE) {
        return { ok: false, code: 'GRANT_UNKNOWN', error: 'Grant audience mismatch' };
      }
      if (
        String(cur.dataset_id) !== live.datasetId
        || Number(cur.epoch) !== live.epoch
        || String(cur.generation_id) !== live.generationId
      ) {
        return { ok: false, code: 'GRANT_GENERATION_MISMATCH', error: 'Grant invalidated by dataset generation or epoch change' };
      }
      if (cur.revoked_at !== null && cur.revoked_at !== undefined) {
        return { ok: false, code: 'GRANT_REVOKED', error: gid === leafId ? 'Grant has been revoked' : 'Ancestor grant has been revoked' };
      }
      const expMs = Date.parse(String(cur.expires_at));
      if (!Number.isFinite(expMs) || expMs <= nowMs) {
        return { ok: false, code: 'GRANT_EXPIRED', error: gid === leafId ? 'Grant has expired' : 'Ancestor grant has expired' };
      }
      if (typeof cur.parent_grant_id === 'string' && cur.parent_grant_id.length > 0) {
        const parent = this.store.db.prepare('SELECT * FROM memory_grants WHERE grant_id = ?')
          .get(cur.parent_grant_id) as Record<string, unknown> | undefined;
        if (!parent) return { ok: false, code: 'GRANT_REVOKED', error: 'Parent grant missing' };
        cur = parent;
      } else {
        cur = undefined;
      }
    }
    const grant = mapGrantRow(row, this.principalForInvocation(String(row.invocation_id)));
    return { ok: true, grant, auth: grantToAuthContext(grant) };
  }

  resolveGrant(rawToken: string, nowMs = Date.now()): GrantResolveResult {
    if (!rawToken.startsWith(GRANT_TOKEN_PREFIX)) {
      return { ok: false, code: 'GRANT_UNKNOWN', error: 'Invalid grant token format' };
    }
    const row = this.store.db.prepare('SELECT * FROM memory_grants WHERE token_hash = ?')
      .get(sha256Hex(rawToken)) as Record<string, unknown> | undefined;
    if (!row) return { ok: false, code: 'GRANT_UNKNOWN', error: 'Unknown memory grant token' };
    return this.validateGrantRow(row, nowMs);
  }

  private insertGrantInTx(params: {
    ownerId: string; rootSessionId: string; contextId: string; invocationId: string;
    parentGrantId: string | null; mode: DelegationMode; policy: ResolvedGrantPolicy; nowIso: string;
  }): IssuedMemoryGrant {
    const ds = getDatasetInfo(this.store.db);
    const grantId = `grt_${randomUUID()}`;
    const rawToken = `${GRANT_TOKEN_PREFIX}${randomBytes(32).toString('base64url')}`;
    const { policy } = params;
    this.store.db.prepare(
      `INSERT INTO memory_grants (
        grant_id, token_hash, owner_id, dataset_id, epoch, generation_id, root_session_id,
        context_id, invocation_id, parent_grant_id, mode, audience, role,
        allowed_scopes_json, allowed_sensitivities_json, allowed_tools_json,
        can_write, can_delegate, max_depth, expires_at, revoked_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
    ).run(
      grantId, sha256Hex(rawToken), params.ownerId, ds.datasetId, ds.epoch, ds.generationId, params.rootSessionId,
      params.contextId, params.invocationId, params.parentGrantId, params.mode, GRANT_AUDIENCE, policy.role,
      JSON.stringify(policy.allowedScopes), JSON.stringify(policy.allowedSensitivities), JSON.stringify(policy.allowedTools),
      policy.canWrite ? 1 : 0, policy.canDelegate ? 1 : 0, policy.maxDepth, policy.expiresAt, params.nowIso
    );
    return toIssuedGrant(this.getGrantByIdRaw(grantId)!, rawToken);
  }

  openContext(callerAuth: AuthContext, req: OpenContextRequest): OpenContextResponse {
    const nowMs = Date.now();
    const policy = resolveRootGrantPolicy(callerAuth, req, nowMs);
    const ownerId = req.ownerId?.trim() || callerAuth.ownerId;
    if (ownerId !== callerAuth.ownerId && callerAuth.role !== 'admin') {
      throw new MemoryError('FORBIDDEN', 'Cannot open context for a different ownerId', 403);
    }
    const principalId = req.principalId.trim();
    if (!principalId) throw new MemoryError('INVALID_PARAM', 'principalId must be a non-empty string', 400);
    return this.store.tx(() => {
      this.store.ensureOwner(ownerId);
      const nowIso = new Date(nowMs).toISOString();
      const rootSessionId = `rsess_${randomUUID()}`;
      const contextId = `ctx_${randomUUID()}`;
      const invocationId = `inv_${randomUUID()}`;
      let captureOwner: CaptureOwnerRecord | undefined;
      if (req.claimCapture === true) {
        const streamKey = req.captureStreamKey?.trim() || `${principalId}:${rootSessionId}`;
        if (this.store.db.prepare('SELECT 1 FROM capture_owners WHERE stream_key = ?').get(streamKey)) {
          throw new MemoryError('CAPTURE_OWNER_CONFLICT', `Capture stream already claimed: ${streamKey}`, 409);
        }
        const captureOwnerId = `cap_${randomUUID()}`;
        this.store.db.prepare(
          'INSERT INTO capture_owners (capture_owner_id, owner_id, stream_key, principal_id, root_session_id, created_at) VALUES (?, ?, ?, ?, ?, ?)'
        ).run(captureOwnerId, ownerId, streamKey, principalId, rootSessionId, nowIso);
        captureOwner = { captureOwnerId, ownerId, streamKey, principalId, rootSessionId, createdAt: nowIso };
      }
      const ctxMeta = captureOwner && callerAuth.sourceId
        ? { ...(req.metadata ?? {}), captureSourceId: callerAuth.sourceId }
        : req.metadata;
      this.store.db.prepare(
        `INSERT INTO memory_contexts (context_id, owner_id, root_session_id, parent_context_id, mode, compartment, capture_owner_id, created_by_principal, created_at, closed_at, metadata_json)
         VALUES (?, ?, ?, NULL, 'root', ?, ?, ?, ?, NULL, ?)`
      ).run(contextId, ownerId, rootSessionId, policy.compartment, captureOwner?.captureOwnerId ?? null, principalId, nowIso, ctxMeta ? JSON.stringify(ctxMeta) : null);
      this.store.db.prepare(
        `INSERT INTO memory_invocations (invocation_id, owner_id, root_session_id, context_id, parent_invocation_id, mode, principal_id, agent_label, created_at, closed_at)
         VALUES (?, ?, ?, ?, NULL, 'root', ?, ?, ?, NULL)`
      ).run(invocationId, ownerId, rootSessionId, contextId, principalId, req.agentLabel?.trim() || null, nowIso);
      const grant = this.insertGrantInTx({ ownerId, rootSessionId, contextId, invocationId, parentGrantId: null, mode: 'root', policy, nowIso });
      const context = mapContextRow(this.store.db.prepare('SELECT * FROM memory_contexts WHERE context_id = ?').get(contextId) as Record<string, unknown>);
      const invocation = mapInvocationRow(this.store.db.prepare('SELECT * FROM memory_invocations WHERE invocation_id = ?').get(invocationId) as Record<string, unknown>);
      return { context, invocation, ...(captureOwner ? { captureOwner } : {}), grant };
    });
  }

  private resolveParentGrant(
    callerAuth: AuthContext,
    ids: { parentGrantId?: string; contextId?: string; parentInvocationId?: string },
    nowMs: number
  ): { parentGrant: MemoryGrantRecord; parentContext: MemoryContextRecord } {
    let grantRow: Record<string, unknown> | undefined;
    if (callerAuth.grant) {
      if (ids.parentGrantId && ids.parentGrantId !== callerAuth.grant.grantId) {
        throw new MemoryError('FORBIDDEN', 'Grant caller cannot specify a different parentGrantId', 403);
      }
      if (ids.contextId && ids.contextId !== callerAuth.grant.contextId) {
        throw new MemoryError('FORBIDDEN', 'Grant caller cannot specify a different contextId', 403);
      }
      if (ids.parentInvocationId && ids.parentInvocationId !== callerAuth.grant.invocationId) {
        throw new MemoryError('FORBIDDEN', 'Grant caller cannot specify a different parentInvocationId', 403);
      }
      grantRow = this.store.db.prepare('SELECT * FROM memory_grants WHERE grant_id = ?').get(callerAuth.grant.grantId) as Record<string, unknown> | undefined;
    } else {
      if (!TRUSTED_OPEN_ROLES.has(callerAuth.role)) {
        throw new MemoryError('FORBIDDEN', `Role ${callerAuth.role} cannot delegate memory contexts`, 403);
      }
      if (ids.parentGrantId) {
        grantRow = this.store.db.prepare('SELECT * FROM memory_grants WHERE owner_id = ? AND grant_id = ?')
          .get(callerAuth.ownerId, ids.parentGrantId) as Record<string, unknown> | undefined;
      } else if (ids.contextId && ids.parentInvocationId) {
        grantRow = this.store.db.prepare('SELECT * FROM memory_grants WHERE owner_id = ? AND context_id = ? AND invocation_id = ? ORDER BY created_at DESC LIMIT 1')
          .get(callerAuth.ownerId, ids.contextId, ids.parentInvocationId) as Record<string, unknown> | undefined;
      } else if (ids.contextId) {
        grantRow = this.store.db.prepare('SELECT * FROM memory_grants WHERE owner_id = ? AND context_id = ? ORDER BY created_at DESC LIMIT 1')
          .get(callerAuth.ownerId, ids.contextId) as Record<string, unknown> | undefined;
      }
    }
    if (!grantRow) throw new MemoryError('NOT_FOUND', 'Parent grant not found', 404);
    const validated = this.validateGrantRow(grantRow, nowMs);
    if (!validated.ok) throw new MemoryError(validated.code, validated.error, callerAuth.grant ? 401 : 403);
    const ctxRow = this.store.db.prepare('SELECT * FROM memory_contexts WHERE owner_id = ? AND context_id = ?')
      .get(validated.grant.ownerId, validated.grant.contextId) as Record<string, unknown> | undefined;
    if (!ctxRow) throw new MemoryError('NOT_FOUND', 'Parent context not found', 404);
    const parentContext = mapContextRow(ctxRow);
    if (ids.contextId && ids.contextId !== parentContext.contextId) {
      throw new MemoryError('INVALID_PARAM', 'contextId does not match parentGrant', 400);
    }
    if (ids.parentInvocationId && ids.parentInvocationId !== validated.grant.invocationId) {
      throw new MemoryError('INVALID_PARAM', 'parentInvocationId does not match parentGrant', 400);
    }
    return { parentGrant: validated.grant, parentContext };
  }

  attachContext(callerAuth: AuthContext, req: AttachContextRequest): ChildContextResponse {
    const nowMs = Date.now();
    const principalId = req.principalId.trim();
    if (!principalId) throw new MemoryError('INVALID_PARAM', 'principalId must be a non-empty string', 400);
    return this.store.tx(() => {
      const { parentGrant, parentContext } = this.resolveParentGrant(
        callerAuth,
        { parentGrantId: req.parentGrantId, contextId: req.contextId, parentInvocationId: req.parentInvocationId },
        nowMs
      );
      const policy = resolveChildGrantPolicy(parentGrant, parentContext.compartment, req, 'attached', nowMs);
      if (!callerAuth.grant) assertPolicyWithinStaticCaller(callerAuth, policy);
      const nowIso = new Date(nowMs).toISOString();
      const invocationId = `inv_${randomUUID()}`;
      this.store.db.prepare(
        `INSERT INTO memory_invocations (invocation_id, owner_id, root_session_id, context_id, parent_invocation_id, mode, principal_id, agent_label, created_at, closed_at)
         VALUES (?, ?, ?, ?, ?, 'attached', ?, ?, ?, NULL)`
      ).run(invocationId, parentContext.ownerId, parentContext.rootSessionId, parentContext.contextId, parentGrant.invocationId, principalId, req.agentLabel?.trim() || null, nowIso);
      const grant = this.insertGrantInTx({
        ownerId: parentContext.ownerId, rootSessionId: parentContext.rootSessionId, contextId: parentContext.contextId,
        invocationId, parentGrantId: parentGrant.grantId, mode: 'attached', policy, nowIso,
      });
      const invocation = mapInvocationRow(this.store.db.prepare('SELECT * FROM memory_invocations WHERE invocation_id = ?').get(invocationId) as Record<string, unknown>);
      return { context: parentContext, invocation, grant };
    });
  }

  forkContext(callerAuth: AuthContext, req: ForkContextRequest): ChildContextResponse {
    const nowMs = Date.now();
    const principalId = req.principalId.trim();
    if (!principalId) throw new MemoryError('INVALID_PARAM', 'principalId must be a non-empty string', 400);
    return this.store.tx(() => {
      const { parentGrant, parentContext } = this.resolveParentGrant(
        callerAuth,
        { parentGrantId: req.parentGrantId, contextId: req.parentContextId, parentInvocationId: req.parentInvocationId },
        nowMs
      );
      const policy = resolveChildGrantPolicy(parentGrant, parentContext.compartment, req, 'delegated', nowMs);
      if (!callerAuth.grant) assertPolicyWithinStaticCaller(callerAuth, policy);
      const nowIso = new Date(nowMs).toISOString();
      const contextId = `ctx_${randomUUID()}`;
      const invocationId = `inv_${randomUUID()}`;
      this.store.db.prepare(
        `INSERT INTO memory_contexts (context_id, owner_id, root_session_id, parent_context_id, mode, compartment, capture_owner_id, created_by_principal, created_at, closed_at, metadata_json)
         VALUES (?, ?, ?, ?, 'delegated', ?, NULL, ?, ?, NULL, ?)`
      ).run(contextId, parentContext.ownerId, parentContext.rootSessionId, parentContext.contextId, policy.compartment, principalId, nowIso, req.metadata ? JSON.stringify(req.metadata) : null);
      this.store.db.prepare(
        `INSERT INTO memory_invocations (invocation_id, owner_id, root_session_id, context_id, parent_invocation_id, mode, principal_id, agent_label, created_at, closed_at)
         VALUES (?, ?, ?, ?, ?, 'delegated', ?, ?, ?, NULL)`
      ).run(invocationId, parentContext.ownerId, parentContext.rootSessionId, contextId, parentGrant.invocationId, principalId, req.agentLabel?.trim() || null, nowIso);
      const grant = this.insertGrantInTx({
        ownerId: parentContext.ownerId, rootSessionId: parentContext.rootSessionId, contextId,
        invocationId, parentGrantId: parentGrant.grantId, mode: 'delegated', policy, nowIso,
      });
      const context = mapContextRow(this.store.db.prepare('SELECT * FROM memory_contexts WHERE context_id = ?').get(contextId) as Record<string, unknown>);
      const invocation = mapInvocationRow(this.store.db.prepare('SELECT * FROM memory_invocations WHERE invocation_id = ?').get(invocationId) as Record<string, unknown>);
      return { context, invocation, grant };
    });
  }

  revokeGrant(grantId: string, callerAuth: AuthContext): { ok: true; grantId: string; revokedAt: string } {
    const target = this.getGrantByIdRaw(grantId);
    if (!target) throw new MemoryError('NOT_FOUND', `Grant not found: ${grantId}`, 404);
    const allowed = callerAuth.grant
      ? (target.ownerId === callerAuth.ownerId && isAncestorOrSelfGrant(this.store.db, callerAuth.grant.grantId, target.grantId))
      : ((callerAuth.role === 'admin' || callerAuth.role === 'sync-writer') && (callerAuth.role === 'admin' || target.ownerId === callerAuth.ownerId));
    if (!allowed) throw new MemoryError('FORBIDDEN', 'Not authorized to revoke this grant', 403);
    if (target.revokedAt) return { ok: true, grantId, revokedAt: target.revokedAt };
    const revokedAt = new Date().toISOString();
    this.store.db.prepare('UPDATE memory_grants SET revoked_at = ? WHERE grant_id = ?').run(revokedAt, grantId);
    return { ok: true, grantId, revokedAt };
  }

  getContextLineage(contextId: string, callerAuth: AuthContext): ContextLineageResponse {
    return readContextLineage(this.store.db, contextId, callerAuth);
  }
}
