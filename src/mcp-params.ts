import { randomUUID } from 'node:crypto';
import { effectiveAllowedSensitivities, normalizeCompartment } from './sensitivity.js';
import {
  assertSupportedCriticalExtensions,
  assertValidSensitivity,
  type AuthContext,
  type EventInput,
  MemoryError,
} from './types.js';

export class McpParamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpParamError';
  }
}

export function reqString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== 'string' || val.length === 0) throw new McpParamError(`Parameter "${key}" must be a non-empty string`);
  return val;
}

export function optString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== 'string') throw new McpParamError(`Parameter "${key}" must be a string`);
  return val;
}

export function reqInt(args: Record<string, unknown>, key: string): number {
  const val = args[key];
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 1) {
    throw new McpParamError(`Parameter "${key}" must be a positive integer`);
  }
  return val;
}

export function optNumber(args: Record<string, unknown>, key: string): number | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== 'number' || !Number.isFinite(val)) throw new McpParamError(`Parameter "${key}" must be a finite number`);
  return val;
}

export function optBool(args: Record<string, unknown>, key: string): boolean | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== 'boolean') throw new McpParamError(`Parameter "${key}" must be a boolean`);
  return val;
}

export function reqEnum<T extends string>(args: Record<string, unknown>, key: string, allowed: readonly T[]): T {
  const val = reqString(args, key);
  if (!allowed.includes(val as T)) throw new McpParamError(`Parameter "${key}" must be one of: ${allowed.join(', ')}`);
  return val as T;
}

export function optEnum<T extends string>(args: Record<string, unknown>, key: string, allowed: readonly T[]): T | undefined {
  const val = optString(args, key);
  if (val === undefined) return undefined;
  if (!allowed.includes(val as T)) throw new McpParamError(`Parameter "${key}" must be one of: ${allowed.join(', ')}`);
  return val as T;
}

export function reqStringArray(args: Record<string, unknown>, key: string): string[] {
  const val = args[key];
  if (!Array.isArray(val) || !val.every((v) => typeof v === 'string' && v.length > 0)) {
    throw new McpParamError(`Parameter "${key}" must be an array of non-empty strings`);
  }
  return val as string[];
}

export function optRecord(args: Record<string, unknown>, key: string): Record<string, unknown> | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'object' || Array.isArray(val)) {
    throw new McpParamError(`Parameter "${key}" must be a JSON object`);
  }
  return val as Record<string, unknown>;
}

const MAX_RECORD_BATCH = 50;

function parseOneEvent(
  raw: Record<string, unknown>,
  auth: AuthContext,
  label: string
): { event: EventInput; requestedCaptureRole?: string } {
  const body = optString(raw, 'body');
  if (typeof body !== 'string' || body.trim().length === 0) {
    throw new McpParamError(`${label}.body must be a non-empty string`);
  }
  const effAllowed = effectiveAllowedSensitivities(auth.role, auth.allowedSensitivities);
  if (effAllowed.length === 0) {
    throw new MemoryError('FORBIDDEN', 'Caller has empty effective allowedSensitivities', 403);
  }
  const actor = optString(raw, 'actor') ?? 'assistant';
  const kind = optString(raw, 'kind') ?? 'assistant_note';
  const sourceEventId = optString(raw, 'source_event_id') ?? `mcp:${randomUUID()}`;
  const occurredAt = optString(raw, 'occurred_at') ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(occurredAt))) {
    throw new McpParamError(`${label}.occurred_at must be a valid ISO timestamp`);
  }
  const sensitivityRaw = optString(raw, 'sensitivity');
  let sensitivity: EventInput['sensitivity'];
  try {
    const defaultSens = auth.grant && auth.allowedSensitivities !== undefined && !auth.allowedSensitivities.includes('private')
      ? auth.allowedSensitivities[0]
      : 'private';
    sensitivity = assertValidSensitivity(sensitivityRaw) ?? defaultSens;
  } catch (err) {
    throw new McpParamError(err instanceof Error ? err.message : String(err));
  }
  if (auth.grant && auth.allowedSensitivities !== undefined && (!sensitivity || !auth.allowedSensitivities.includes(sensitivity))) {
    throw new MemoryError('FORBIDDEN', `Sensitivity "${sensitivity}" exceeds grant allowedSensitivities`, 403);
  }
  const extensions = optRecord(raw, 'extensions');
  const criticalExtensions = optRecord(raw, 'critical_extensions');
  try {
    assertSupportedCriticalExtensions(criticalExtensions);
  } catch (err) {
    throw new McpParamError(err instanceof Error ? err.message : String(err));
  }
  const reqWorkId = optString(raw, 'work_id');
  let workId = reqWorkId ?? 'main';
  if (auth.grant) {
    const scopes = auth.grant.allowedScopes;
    if (!scopes.includes('*')) {
      if (reqWorkId !== undefined) {
        const reqComp = normalizeCompartment(reqWorkId);
        const ok = reqComp === null ? (scopes.includes('global') || scopes.includes('main')) : scopes.includes(reqComp);
        if (!ok) throw new MemoryError('FORBIDDEN', `work_id "${reqWorkId}" is outside grant allowedScopes`, 403);
        workId = reqWorkId;
      } else {
        workId = auth.workId ?? scopes[0] ?? 'main';
      }
    }
  }
  const requestedCaptureRole = optString(raw, 'capture_role');
  const trustedLineage = auth.grant
    ? {
        rootSessionId: auth.grant.rootSessionId,
        contextId: auth.grant.contextId,
        invocationId: auth.grant.invocationId,
        captureRole: auth.grant.mode === 'root' && requestedCaptureRole === 'human_utterance'
          ? 'human_utterance'
          : auth.grant.mode,
      }
    : {};
  const event: EventInput = {
    sourceEventId,
    kind,
    actor,
    body,
    occurredAt,
    sensitivity,
    context: {
      conversationId: optString(raw, 'conversation_id'),
      turnId: optString(raw, 'turn_id'),
      originMessageId: optString(raw, 'origin_message_id'),
      workId,
      originScope: optString(raw, 'origin_scope') ?? auth.sourceId ?? 'main',
      ...(requestedCaptureRole ? { captureRole: requestedCaptureRole } : {}),
      ...trustedLineage,
    },
    ...(optRecord(raw, 'metadata') ? { metadata: optRecord(raw, 'metadata') } : {}),
    ...(extensions ? { extensions } : {}),
    ...(criticalExtensions ? { criticalExtensions } : {}),
  };
  return { event, requestedCaptureRole };
}

export function parseRecordEventsWithMeta(
  args: Record<string, unknown>,
  auth: AuthContext
): { events: EventInput[]; requestedCaptureRoles: Array<string | undefined> } {
  if (args.events !== undefined) {
    if (!Array.isArray(args.events) || args.events.length === 0) {
      throw new McpParamError('Parameter "events" must be a non-empty array');
    }
    if (args.events.length > MAX_RECORD_BATCH) {
      throw new McpParamError(`Parameter "events" exceeds max batch size of ${MAX_RECORD_BATCH}`);
    }
    const parsed = args.events.map((item, idx) => {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new McpParamError(`events[${idx}] must be a JSON object`);
      }
      return parseOneEvent(item as Record<string, unknown>, auth, `events[${idx}]`);
    });
    return {
      events: parsed.map((p) => p.event),
      requestedCaptureRoles: parsed.map((p) => p.requestedCaptureRole),
    };
  }
  if (args.body === undefined) {
    throw new McpParamError('Provide either "body" for a single event or non-empty "events" array');
  }
  const single = parseOneEvent(args, auth, 'event');
  return { events: [single.event], requestedCaptureRoles: [single.requestedCaptureRole] };
}

export function parseRecordEventsInput(args: Record<string, unknown>, auth: AuthContext): EventInput[] {
  return parseRecordEventsWithMeta(args, auth).events;
}
