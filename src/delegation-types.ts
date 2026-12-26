import type { Sensitivity } from './sensitivity.js';
import type { AuthContext, DelegationMode, Role } from './types.js';

export const GRANT_AUDIENCE = 'kith-memory-service';
export const GRANT_TOKEN_PREFIX = 'kms_g_';
export const DEFAULT_GRANT_TTL_SEC = 3600;
export const MAX_GRANT_TTL_SEC = 86_400;
export const DEFAULT_MAX_DEPTH = 4;
export const MAX_ALLOWED_DEPTH = 16;

export const DELEGATABLE_MCP_TOOLS: readonly string[] = Object.freeze([
  'memory_recall',
  'memory_timeline',
  'memory_source',
  'memory_reflect',
  'memory_record_event',
  'memory_correct',
]);

export const READ_ONLY_MCP_TOOLS: readonly string[] = Object.freeze([
  'memory_recall',
  'memory_timeline',
  'memory_source',
  'memory_reflect',
]);

export const WRITE_MCP_TOOLS: ReadonlySet<string> = new Set([
  'memory_record_event',
  'memory_correct',
  'memory_forget',
]);

export const TRUSTED_OPEN_ROLES: ReadonlySet<Role> = new Set([
  'sync-writer',
  'supervisor-reader',
  'harness-client',
  'admin',
]);

export interface MemoryContextRecord {
  contextId: string;
  ownerId: string;
  rootSessionId: string;
  parentContextId: string | null;
  mode: DelegationMode;
  compartment: string | null;
  captureOwnerId: string | null;
  createdByPrincipal: string;
  createdAt: string;
  closedAt: string | null;
  metadata: Record<string, unknown> | null;
}

export interface MemoryInvocationRecord {
  invocationId: string;
  ownerId: string;
  rootSessionId: string;
  contextId: string;
  parentInvocationId: string | null;
  mode: DelegationMode;
  principalId: string;
  agentLabel: string | null;
  createdAt: string;
  closedAt: string | null;
}

export interface CaptureOwnerRecord {
  captureOwnerId: string;
  ownerId: string;
  streamKey: string;
  principalId: string;
  rootSessionId: string | null;
  createdAt: string;
}

export interface MemoryGrantRecord {
  grantId: string;
  ownerId: string;
  datasetId: string;
  epoch: number;
  generationId: string;
  rootSessionId: string;
  contextId: string;
  invocationId: string;
  parentGrantId: string | null;
  mode: DelegationMode;
  audience: string;
  role: Role;
  allowedScopes: string[];
  allowedSensitivities: Sensitivity[];
  allowedTools: string[];
  canWrite: boolean;
  canDelegate: boolean;
  maxDepth: number;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  principalId: string;
}

export interface IssuedMemoryGrant {
  grantId: string;
  token: string;
  mode: DelegationMode;
  datasetId: string;
  epoch: number;
  generationId: string;
  rootSessionId: string;
  contextId: string;
  invocationId: string;
  parentGrantId: string | null;
  role: Role;
  allowedScopes: string[];
  allowedSensitivities: Sensitivity[];
  allowedTools: string[];
  canWrite: boolean;
  canDelegate: boolean;
  maxDepth: number;
  expiresAt: string;
  audience: typeof GRANT_AUDIENCE;
}

export interface OpenContextRequest {
  ownerId?: string;
  principalId: string;
  agentLabel?: string;
  compartment?: string;
  claimCapture?: boolean;
  captureStreamKey?: string;
  scopes?: string[];
  sensitivities?: string[];
  tools?: string[];
  canWrite?: boolean;
  canDelegate?: boolean;
  maxDepth?: number;
  ttlSec?: number;
  metadata?: Record<string, unknown>;
}

export interface AttachContextRequest {
  parentGrantId?: string;
  contextId?: string;
  parentInvocationId?: string;
  principalId: string;
  agentLabel?: string;
  scopes?: string[];
  sensitivities?: string[];
  tools?: string[];
  canWrite?: boolean;
  canDelegate?: boolean;
  maxDepth?: number;
  ttlSec?: number;
}

export interface ForkContextRequest {
  parentGrantId?: string;
  parentContextId?: string;
  parentInvocationId?: string;
  principalId: string;
  agentLabel?: string;
  compartment?: string;
  scopes?: string[];
  sensitivities?: string[];
  tools?: string[];
  canWrite?: boolean;
  canDelegate?: boolean;
  maxDepth?: number;
  ttlSec?: number;
  metadata?: Record<string, unknown>;
}

export interface OpenContextResponse {
  context: MemoryContextRecord;
  invocation: MemoryInvocationRecord;
  captureOwner?: CaptureOwnerRecord;
  grant: IssuedMemoryGrant;
}

export interface ChildContextResponse {
  context: MemoryContextRecord;
  invocation: MemoryInvocationRecord;
  grant: IssuedMemoryGrant;
}

export interface ContextLineageResponse {
  context: MemoryContextRecord;
  invocations: MemoryInvocationRecord[];
  captureOwner?: CaptureOwnerRecord;
  contexts: MemoryContextRecord[];
}

export type GrantResolveErrorCode =
  | 'GRANT_REVOKED'
  | 'GRANT_EXPIRED'
  | 'GRANT_GENERATION_MISMATCH'
  | 'GRANT_UNKNOWN';

export type GrantResolveResult =
  | { ok: true; grant: MemoryGrantRecord; auth: AuthContext }
  | { ok: false; code: GrantResolveErrorCode; error: string };
