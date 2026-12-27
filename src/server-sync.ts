import { normalizeCompartment } from './sensitivity.js';
import {
  assertSupportedCriticalExtensions,
  assertValidSensitivity,
  type AuthContext,
  type EventInput,
  type IngestMode,
  MemoryError,
} from './types.js';

export function parseIngestMode(raw: unknown, fieldName: string): IngestMode | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (raw === 'live' || raw === 'backfill') return raw;
  throw new MemoryError('INVALID_PARAM', `Parameter "${fieldName}" must be "live" or "backfill"`, 400);
}

export function parseIntParam(raw: string | null, fallback: number, name: string, min = 0): number {
  if (raw === null) return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) throw new MemoryError('INVALID_PARAM', `Parameter "${name}" must be a non-negative integer`, 400);
  const val = Number(trimmed);
  if (!Number.isSafeInteger(val) || val < min) throw new MemoryError('INVALID_PARAM', `Parameter "${name}" out of range`, 400);
  return val;
}

export function validateSyncEvent(ev: unknown, idx: number, auth: AuthContext): EventInput {
  if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
    throw new MemoryError('INVALID_EVENT', `events[${idx}] must be an object`, 400);
  }
  const r = ev as Record<string, unknown>;
  for (const f of ['sourceEventId', 'kind', 'actor', 'occurredAt'] as const) {
    if (typeof r[f] !== 'string' || r[f].length === 0) {
      throw new MemoryError('INVALID_EVENT', `events[${idx}].${f} must be a non-empty string`, 400);
    }
  }
  if (typeof r.body !== 'string') throw new MemoryError('INVALID_EVENT', `events[${idx}].body must be a string`, 400);
  const strictHarness = auth.role === 'harness-client' || Boolean(auth.grant);
  if (strictHarness) {
    if (r.body.trim().length === 0) throw new MemoryError('INVALID_EVENT', `events[${idx}].body must not be whitespace-only`, 400);
    if (Number.isNaN(Date.parse(r.occurredAt as string))) {
      throw new MemoryError('INVALID_EVENT', `events[${idx}].occurredAt must be a valid ISO timestamp`, 400);
    }
  }
  const parsedSens = assertValidSensitivity(r.sensitivity as string | undefined);
  assertSupportedCriticalExtensions(r.criticalExtensions as Record<string, unknown> | undefined);
  const evMode = parseIngestMode(r.ingest_mode ?? r.ingestMode, `events[${idx}].ingest_mode`);
  if (r.context !== undefined && r.context !== null) {
    if (typeof r.context !== 'object' || Array.isArray(r.context)) {
      throw new MemoryError('INVALID_EVENT', `events[${idx}].context must be an object`, 400);
    }
    const ctxObj = r.context as Record<string, unknown>;
    for (const lf of ['rootSessionId', 'contextId', 'invocationId', 'captureRole'] as const) {
      if (ctxObj[lf] !== undefined && ctxObj[lf] !== null && typeof ctxObj[lf] !== 'string') {
        throw new MemoryError('INVALID_EVENT', `events[${idx}].context.${lf} must be a string`, 400);
      }
    }
  }
  const baseEv: EventInput = evMode ? { ...(ev as EventInput), ingestMode: evMode } : { ...(ev as EventInput) };
  if (auth.allowedSensitivities !== undefined && auth.allowedSensitivities.length === 0) {
    throw new MemoryError('FORBIDDEN', 'Caller has empty allowedSensitivities', 403);
  }
  if (!auth.grant) return baseEv;
  if (auth.allowedSensitivities !== undefined && (!parsedSens || !auth.allowedSensitivities.includes(parsedSens))) {
    throw new MemoryError('FORBIDDEN', `events[${idx}].sensitivity exceeds grant allowedSensitivities`, 403);
  }
  const scopes = auth.grant.allowedScopes;
  const ctx = { ...(baseEv.context ?? {}) };
  if (!scopes.includes('*')) {
    if (ctx.workId !== undefined) {
      const comp = normalizeCompartment(ctx.workId);
      const ok = comp === null ? (scopes.includes('global') || scopes.includes('main')) : scopes.includes(comp);
      if (!ok) throw new MemoryError('FORBIDDEN', `events[${idx}].context.workId is outside grant allowedScopes`, 403);
    } else {
      ctx.workId = auth.workId ?? scopes[0] ?? 'main';
    }
  }
  ctx.rootSessionId = auth.grant.rootSessionId;
  ctx.contextId = auth.grant.contextId;
  ctx.invocationId = auth.grant.invocationId;
  ctx.captureRole = auth.grant.mode;
  return { ...baseEv, context: ctx };
}
