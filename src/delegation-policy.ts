import {
  defaultToolsForRole,
  isCompartmentScoped,
  normalizeScopesInput,
  normalizeSensitivitiesInput,
  normalizeToolsInput,
  scopeToCompartment,
  validateDepth,
  validateTtlSec,
} from './delegation-mappers.js';
import {
  DEFAULT_MAX_DEPTH,
  type AttachContextRequest,
  type ForkContextRequest,
  type MemoryGrantRecord,
  type OpenContextRequest,
  TRUSTED_OPEN_ROLES,
  WRITE_MCP_TOOLS,
} from './delegation-types.js';
import {
  effectiveAllowedSensitivities,
  normalizeCompartment,
  roleSensitivityCeiling,
  type Sensitivity,
} from './sensitivity.js';
import { type AuthContext, MemoryError, type Role } from './types.js';

export interface ResolvedGrantPolicy {
  role: Role;
  compartment: string | null;
  allowedScopes: string[];
  allowedSensitivities: Sensitivity[];
  allowedTools: string[];
  canWrite: boolean;
  canDelegate: boolean;
  maxDepth: number;
  expiresAt: string;
}

function isScopeSubset(scope: string, parentScopes: readonly string[]): boolean {
  return parentScopes.includes('*') || parentScopes.includes(scope);
}

function selectAllowedTools(requested: readonly string[] | undefined, permitted: readonly string[]): string[] {
  if (requested === undefined) return [...permitted];
  const normalized = normalizeToolsInput(requested);
  for (const t of normalized) {
    if (!permitted.includes(t)) {
      throw new MemoryError('GRANT_ESCALATION_DENIED', `Tool "${t}" exceeds caller or grant policy`, 403);
    }
  }
  return normalized;
}

function selectAllowedSensitivities(
  requested: readonly string[] | undefined,
  ceiling: readonly Sensitivity[],
  defaults: readonly Sensitivity[]
): Sensitivity[] {
  if (ceiling.length === 0) {
    throw new MemoryError('GRANT_EMPTY_PERMISSION', 'Effective sensitivity intersection is empty', 403);
  }
  if (requested === undefined) {
    const out = ceiling.filter((s) => defaults.includes(s));
    const resolved = out.length > 0 ? out : [...ceiling];
    if (resolved.length === 0) {
      throw new MemoryError('GRANT_EMPTY_PERMISSION', 'Effective sensitivity intersection is empty', 403);
    }
    return resolved;
  }
  if (requested.length === 0) {
    throw new MemoryError('GRANT_EMPTY_PERMISSION', 'Effective sensitivity intersection is empty', 403);
  }
  const normalized = normalizeSensitivitiesInput(requested);
  for (const s of normalized) {
    if (!ceiling.includes(s)) {
      throw new MemoryError('GRANT_ESCALATION_DENIED', `Sensitivity "${s}" exceeds caller or role ceiling`, 403);
    }
  }
  return normalized;
}

export function resolveRootGrantPolicy(
  callerAuth: AuthContext,
  req: OpenContextRequest,
  nowMs = Date.now()
): ResolvedGrantPolicy {
  if (callerAuth.grant) {
    throw new MemoryError('CHILD_CANNOT_OPEN_ROOT', 'MemoryGrant tokens cannot open root contexts', 403);
  }
  if (!TRUSTED_OPEN_ROLES.has(callerAuth.role)) {
    throw new MemoryError('FORBIDDEN', `Role ${callerAuth.role} cannot open root memory contexts`, 403);
  }
  const callerCanWrite = callerAuth.role !== 'supervisor-reader';
  const canWrite = req.canWrite !== undefined ? req.canWrite : callerCanWrite;
  if (canWrite && !callerCanWrite) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'supervisor-reader cannot issue writable grants', 403);
  }

  const reqComp = req.compartment !== undefined ? scopeToCompartment(req.compartment) : null;
  let allowedScopes: string[];
  if (reqComp !== null) {
    if (req.scopes !== undefined && normalizeScopesInput(req.scopes).some((s) => s !== reqComp)) {
      throw new MemoryError('GRANT_ESCALATION_DENIED', `scopes must stay inside compartment ${reqComp}`, 403);
    }
    allowedScopes = [reqComp];
  } else if (req.scopes !== undefined) {
    allowedScopes = normalizeScopesInput(req.scopes);
  } else {
    allowedScopes = callerAuth.workId ? [callerAuth.workId] : ['*'];
  }

  const callerComp = scopeToCompartment(callerAuth.workId);
  if (callerComp && (allowedScopes.includes('*') || allowedScopes.some((s) => s !== callerComp))) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Cannot widen beyond caller workId', 403);
  }

  const compartment = reqComp ?? (allowedScopes.length === 1 ? scopeToCompartment(allowedScopes[0]) : null);
  const role: Role = isCompartmentScoped(allowedScopes, compartment)
    ? 'work-scoped-reader'
    : (canWrite ? 'harness-client' : 'supervisor-reader');

  const callerSens = effectiveAllowedSensitivities(callerAuth.role, callerAuth.allowedSensitivities);
  const { hardCeiling, defaultAllowed } = roleSensitivityCeiling(role);
  const maxSens = callerSens.filter((s) => hardCeiling.includes(s));
  const allowedSensitivities = selectAllowedSensitivities(req.sensitivities, maxSens, defaultAllowed);
  const allowedTools = selectAllowedTools(req.tools, defaultToolsForRole(role, canWrite));

  const canDelegate = req.canDelegate !== undefined ? req.canDelegate : true;
  const maxDepth = canDelegate ? validateDepth(req.maxDepth, DEFAULT_MAX_DEPTH) : validateDepth(req.maxDepth, 0);
  if (!canDelegate && maxDepth > 0) {
    throw new MemoryError('INVALID_PARAM', 'maxDepth must be 0 when canDelegate is false', 400);
  }
  const expiresAt = new Date(nowMs + Math.trunc(validateTtlSec(req.ttlSec) * 1000)).toISOString();

  return { role, compartment, allowedScopes, allowedSensitivities, allowedTools, canWrite, canDelegate, maxDepth, expiresAt };
}

export function resolveChildGrantPolicy(
  parent: MemoryGrantRecord,
  parentCompartment: string | null,
  req: AttachContextRequest | ForkContextRequest,
  mode: 'attached' | 'delegated',
  nowMs = Date.now()
): ResolvedGrantPolicy {
  if (!parent.canDelegate) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Parent grant does not permit delegation', 403);
  }
  if (parent.maxDepth <= 0) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Parent grant maxDepth exhausted', 403);
  }
  const parentExpMs = Date.parse(parent.expiresAt);
  if (!Number.isFinite(parentExpMs) || parentExpMs <= nowMs) {
    throw new MemoryError('GRANT_EXPIRED', 'Parent grant has expired', 401);
  }

  const remainingDepth = parent.maxDepth - 1;
  const requestedDepth = validateDepth(req.maxDepth, remainingDepth);
  if (requestedDepth > remainingDepth) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', `Requested maxDepth ${requestedDepth} exceeds remaining depth ${remainingDepth}`, 403);
  }
  if (req.canDelegate === true && remainingDepth === 0) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Cannot grant canDelegate=true when remaining depth is 0', 403);
  }
  const canDelegate = req.canDelegate !== undefined ? req.canDelegate : remainingDepth > 0;
  const maxDepth = canDelegate ? requestedDepth : 0;

  const canWrite = req.canWrite !== undefined ? req.canWrite : parent.canWrite;
  if (canWrite && !parent.canWrite) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Cannot escalate canWrite beyond parent grant', 403);
  }

  let allowedScopes: string[];
  let compartment: string | null = parentCompartment;
  const forkReq = mode === 'delegated' ? (req as ForkContextRequest) : null;
  if (forkReq && forkReq.compartment !== undefined) {
    const reqComp = scopeToCompartment(forkReq.compartment);
    if (reqComp === null) {
      if (!parent.allowedScopes.includes('*') && !parent.allowedScopes.includes('global') && !parent.allowedScopes.includes('main')) {
        throw new MemoryError('GRANT_ESCALATION_DENIED', 'Cannot widen compartment-scoped parent to global scope', 403);
      }
      compartment = null;
      if (req.scopes !== undefined) {
        const norm = normalizeScopesInput(req.scopes);
        for (const s of norm) {
          if (!isScopeSubset(s, parent.allowedScopes)) {
            throw new MemoryError('GRANT_ESCALATION_DENIED', `Scope "${s}" exceeds parent allowedScopes`, 403);
          }
        }
        allowedScopes = norm;
      } else {
        allowedScopes = [...parent.allowedScopes];
      }
    } else {
      if (!isScopeSubset(reqComp, parent.allowedScopes)) {
        throw new MemoryError('GRANT_ESCALATION_DENIED', `Compartment "${reqComp}" exceeds parent allowedScopes`, 403);
      }
      if (req.scopes !== undefined && normalizeScopesInput(req.scopes).some((s) => s !== reqComp)) {
        throw new MemoryError('GRANT_ESCALATION_DENIED', `scopes must stay inside compartment "${reqComp}"`, 403);
      }
      compartment = reqComp;
      allowedScopes = [reqComp];
    }
  } else if (req.scopes !== undefined) {
    const norm = normalizeScopesInput(req.scopes);
    for (const s of norm) {
      if (!isScopeSubset(s, parent.allowedScopes)) {
        throw new MemoryError('GRANT_ESCALATION_DENIED', `Scope "${s}" exceeds parent allowedScopes`, 403);
      }
    }
    allowedScopes = norm;
    if (mode === 'delegated') {
      compartment = allowedScopes.length === 1 ? scopeToCompartment(allowedScopes[0]) : parentCompartment;
    }
  } else {
    allowedScopes = [...parent.allowedScopes];
  }

  const scoped = parent.role === 'work-scoped-reader' || isCompartmentScoped(allowedScopes, compartment);
  const role: Role = scoped ? 'work-scoped-reader' : (canWrite ? 'harness-client' : 'supervisor-reader');

  const roleHard = roleSensitivityCeiling(role).hardCeiling;
  const sensCeiling = parent.allowedSensitivities.filter((s) => roleHard.includes(s));
  const allowedSensitivities = selectAllowedSensitivities(req.sensitivities, sensCeiling, sensCeiling);

  const parentTools = parent.allowedTools
    .filter((t) => t !== 'memory_forget' && t !== 'memory_correct')
    .filter((t) => canWrite || !WRITE_MCP_TOOLS.has(t))
    .filter((t) => role !== 'work-scoped-reader' || t !== 'memory_reflect');
  const allowedTools = selectAllowedTools(req.tools, parentTools);

  let expiresAt = parent.expiresAt;
  if (req.ttlSec !== undefined) {
    const reqExpMs = nowMs + Math.trunc(validateTtlSec(req.ttlSec) * 1000);
    if (reqExpMs > parentExpMs) {
      throw new MemoryError('GRANT_ESCALATION_DENIED', 'Requested ttlSec exceeds parent grant expiration', 403);
    }
    expiresAt = new Date(reqExpMs).toISOString();
  }

  return { role, compartment, allowedScopes, allowedSensitivities, allowedTools, canWrite, canDelegate, maxDepth, expiresAt };
}

export function assertPolicyWithinStaticCaller(callerAuth: AuthContext, policy: ResolvedGrantPolicy): void {
  if (callerAuth.role === 'supervisor-reader' && policy.canWrite) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'supervisor-reader cannot delegate writable grants', 403);
  }
  const callerSens = effectiveAllowedSensitivities(callerAuth.role, callerAuth.allowedSensitivities);
  if (callerSens.length === 0) {
    throw new MemoryError('GRANT_EMPTY_PERMISSION', 'Effective sensitivity intersection is empty', 403);
  }
  for (const s of policy.allowedSensitivities) {
    if (!callerSens.includes(s)) {
      throw new MemoryError('GRANT_ESCALATION_DENIED', `Sensitivity "${s}" exceeds caller ceiling`, 403);
    }
  }
  const callerComp = normalizeCompartment(callerAuth.workId);
  if (callerComp && (policy.allowedScopes.includes('*') || policy.allowedScopes.some((s) => s !== callerComp))) {
    throw new MemoryError('GRANT_ESCALATION_DENIED', 'Cannot delegate beyond caller workId', 403);
  }
}

export function grantToAuthContext(grant: MemoryGrantRecord): AuthContext {
  const nonWildcardCompartments = grant.allowedScopes
    .map((s) => scopeToCompartment(s))
    .filter((c): c is string => c !== null);
  const workId = grant.allowedScopes.includes('*')
    ? undefined
    : (nonWildcardCompartments.length === 1 ? nonWildcardCompartments[0] : undefined);
  return {
    ownerId: grant.ownerId,
    role: grant.role,
    sourceId: grant.principalId,
    ...(workId ? { workId } : {}),
    allowedSensitivities: [...grant.allowedSensitivities],
    grant: {
      grantId: grant.grantId,
      parentGrantId: grant.parentGrantId,
      mode: grant.mode,
      rootSessionId: grant.rootSessionId,
      contextId: grant.contextId,
      invocationId: grant.invocationId,
      allowedScopes: [...grant.allowedScopes],
      allowedTools: [...grant.allowedTools],
      canWrite: grant.canWrite,
      canDelegate: grant.canDelegate,
      maxDepth: grant.maxDepth,
      expiresAt: grant.expiresAt,
      principalId: grant.principalId,
    },
  };
}
