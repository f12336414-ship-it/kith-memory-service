import {
  DEFAULT_GRANT_TTL_SEC,
  DELEGATABLE_MCP_TOOLS,
  GRANT_AUDIENCE,
  MAX_ALLOWED_DEPTH,
  MAX_GRANT_TTL_SEC,
  type CaptureOwnerRecord,
  type IssuedMemoryGrant,
  type MemoryContextRecord,
  type MemoryGrantRecord,
  type MemoryInvocationRecord,
  READ_ONLY_MCP_TOOLS,
} from './delegation-types.js';
import {
  normalizeCompartment,
  normalizeSensitivityList,
  parseSensitivityInput,
  type Sensitivity,
} from './sensitivity.js';
import { type DelegationMode, MemoryError, type Role } from './types.js';

function parseJsonArray(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  const parsed = JSON.parse(raw);
  return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
}

function parseJsonObj(raw: unknown): Record<string, unknown> | null {
  return typeof raw === 'string' && raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : null;
}

export function normalizeScopesInput(raw: readonly string[], field = 'scopes'): string[] {
  if (raw.length === 0) throw new MemoryError('INVALID_PARAM', `${field} must be a non-empty array`, 400);
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new MemoryError('INVALID_PARAM', `${field} entries must be non-empty strings`, 400);
    }
    const trimmed = item.trim();
    if (trimmed === '*') return ['*'];
    if (!out.includes(trimmed)) out.push(trimmed);
  }
  return out;
}

export function normalizeSensitivitiesInput(raw: readonly string[]): Sensitivity[] {
  if (raw.length === 0) throw new MemoryError('INVALID_PARAM', 'sensitivities must be a non-empty array', 400);
  const out: Sensitivity[] = [];
  for (const item of raw) {
    const parsed = parseSensitivityInput(item);
    if (!parsed.ok || !parsed.value) {
      throw new MemoryError('INVALID_SENSITIVITY', `Invalid sensitivity: ${String(item)}`, 400);
    }
    if (!out.includes(parsed.value)) out.push(parsed.value);
  }
  return out;
}

export function normalizeToolsInput(raw: readonly string[]): string[] {
  if (raw.length === 0) throw new MemoryError('INVALID_PARAM', 'tools must be a non-empty array', 400);
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new MemoryError('INVALID_PARAM', 'tools entries must be non-empty strings', 400);
    }
    const name = item.trim();
    if (name === 'memory_forget') {
      throw new MemoryError('GRANT_ESCALATION_DENIED', 'memory_forget is never allowed in memory grants', 403);
    }
    if (!DELEGATABLE_MCP_TOOLS.includes(name)) {
      throw new MemoryError('INVALID_PARAM', `Unknown memory tool: ${name}`, 400);
    }
    if (!out.includes(name)) out.push(name);
  }
  return out;
}

export function scopeToCompartment(scope: string | null | undefined): string | null {
  if (typeof scope !== 'string') return null;
  const trimmed = scope.trim();
  if (!trimmed || trimmed === '*' || trimmed === 'main' || trimmed === 'global') return null;
  return normalizeCompartment(trimmed);
}

export function isCompartmentScoped(scopes: readonly string[], compartment: string | null): boolean {
  if (compartment !== null) return true;
  if (scopes.includes('*')) return false;
  return scopes.some((s) => scopeToCompartment(s) !== null);
}

export function defaultToolsForRole(role: Role, canWrite: boolean): string[] {
  const base = canWrite ? [...DELEGATABLE_MCP_TOOLS] : [...READ_ONLY_MCP_TOOLS];
  return role === 'work-scoped-reader'
    ? base.filter((t) => t !== 'memory_reflect' && t !== 'memory_correct')
    : base;
}

export function validateTtlSec(ttlSec: number | undefined): number {
  if (ttlSec === undefined) return DEFAULT_GRANT_TTL_SEC;
  if (typeof ttlSec !== 'number' || !Number.isFinite(ttlSec) || ttlSec <= 0 || ttlSec > MAX_GRANT_TTL_SEC) {
    throw new MemoryError('INVALID_PARAM', `ttlSec must be in (0, ${MAX_GRANT_TTL_SEC}]`, 400);
  }
  return ttlSec;
}

export function validateDepth(depth: number | undefined, fallback: number): number {
  if (depth === undefined) return fallback;
  if (typeof depth !== 'number' || !Number.isInteger(depth) || depth < 0 || depth > MAX_ALLOWED_DEPTH) {
    throw new MemoryError('INVALID_PARAM', `maxDepth must be an integer in [0, ${MAX_ALLOWED_DEPTH}]`, 400);
  }
  return depth;
}

export function mapContextRow(r: Record<string, unknown>): MemoryContextRecord {
  return {
    contextId: String(r.context_id),
    ownerId: String(r.owner_id),
    rootSessionId: String(r.root_session_id),
    parentContextId: typeof r.parent_context_id === 'string' ? r.parent_context_id : null,
    mode: String(r.mode) as DelegationMode,
    compartment: typeof r.compartment === 'string' ? r.compartment : null,
    captureOwnerId: typeof r.capture_owner_id === 'string' ? r.capture_owner_id : null,
    createdByPrincipal: String(r.created_by_principal),
    createdAt: String(r.created_at),
    closedAt: typeof r.closed_at === 'string' ? r.closed_at : null,
    metadata: parseJsonObj(r.metadata_json),
  };
}

export function mapInvocationRow(r: Record<string, unknown>): MemoryInvocationRecord {
  return {
    invocationId: String(r.invocation_id),
    ownerId: String(r.owner_id),
    rootSessionId: String(r.root_session_id),
    contextId: String(r.context_id),
    parentInvocationId: typeof r.parent_invocation_id === 'string' ? r.parent_invocation_id : null,
    mode: String(r.mode) as DelegationMode,
    principalId: String(r.principal_id),
    agentLabel: typeof r.agent_label === 'string' ? r.agent_label : null,
    createdAt: String(r.created_at),
    closedAt: typeof r.closed_at === 'string' ? r.closed_at : null,
  };
}

export function mapCaptureOwnerRow(r: Record<string, unknown>): CaptureOwnerRecord {
  return {
    captureOwnerId: String(r.capture_owner_id),
    ownerId: String(r.owner_id),
    streamKey: String(r.stream_key),
    principalId: String(r.principal_id),
    rootSessionId: typeof r.root_session_id === 'string' ? r.root_session_id : null,
    createdAt: String(r.created_at),
  };
}

export function mapGrantRow(r: Record<string, unknown>, principalId: string): MemoryGrantRecord {
  return {
    grantId: String(r.grant_id),
    ownerId: String(r.owner_id),
    datasetId: String(r.dataset_id),
    epoch: Number(r.epoch),
    generationId: String(r.generation_id),
    rootSessionId: String(r.root_session_id),
    contextId: String(r.context_id),
    invocationId: String(r.invocation_id),
    parentGrantId: typeof r.parent_grant_id === 'string' ? r.parent_grant_id : null,
    mode: String(r.mode) as DelegationMode,
    audience: String(r.audience),
    role: String(r.role) as Role,
    allowedScopes: parseJsonArray(r.allowed_scopes_json),
    allowedSensitivities: normalizeSensitivityList(parseJsonArray(r.allowed_sensitivities_json)) ?? [],
    allowedTools: parseJsonArray(r.allowed_tools_json),
    canWrite: Number(r.can_write) === 1,
    canDelegate: Number(r.can_delegate) === 1,
    maxDepth: Number(r.max_depth),
    expiresAt: String(r.expires_at),
    revokedAt: typeof r.revoked_at === 'string' ? r.revoked_at : null,
    createdAt: String(r.created_at),
    principalId,
  };
}

export function toIssuedGrant(g: MemoryGrantRecord, token: string): IssuedMemoryGrant {
  return {
    grantId: g.grantId, token, mode: g.mode, datasetId: g.datasetId, epoch: g.epoch, generationId: g.generationId,
    rootSessionId: g.rootSessionId, contextId: g.contextId, invocationId: g.invocationId, parentGrantId: g.parentGrantId,
    role: g.role, allowedScopes: g.allowedScopes, allowedSensitivities: g.allowedSensitivities,
    allowedTools: g.allowedTools, canWrite: g.canWrite, canDelegate: g.canDelegate, maxDepth: g.maxDepth,
    expiresAt: g.expiresAt, audience: GRANT_AUDIENCE,
  };
}
