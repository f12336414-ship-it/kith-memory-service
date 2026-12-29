import {
  McpParamError, optBool, optEnum, optNumber, optString,
  parseRecordEventsWithMeta, reqEnum, reqInt, reqString, reqStringArray,
} from './mcp-params.js';
import {
  assertMcpRecordEventsAuthority,
  assertRevisionAuthority,
  hasRevisionAuthority,
  resolveMcpCorrectionBasis,
} from './provenance-policy.js';
import { clampSidecarBudgetMs, DEFAULT_RECALL_SIDECAR_BUDGET_MS, runSidecarWithBudget } from './query-helpers.js';
import { canReadEventRecord, canReadMemoryRecord } from './query-access.js';
import type { MemoryQueryEngine } from './query.js';
import type { SidecarCallStatus, SidecarEngineAdapter, SidecarTelemetryTracker } from './sidecar.js';
import type { MemoryCoreStore } from './store.js';
import { type AuthContext, type ForgetResult, MemoryError, type SidecarCandidate } from './types.js';

export { McpParamError };

export interface McpToolDef {
  name: string;
  description: string;
  roles: readonly AuthContext['role'][];
  inputSchema: Record<string, unknown>;
  run: (args: Record<string, unknown>, auth: AuthContext) => unknown | Promise<unknown>;
}

const WRITE_TOOLS = new Set(['memory_record_event', 'memory_correct', 'memory_forget']);

export function isToolAllowedForAuth(tool: McpToolDef, auth: AuthContext): boolean {
  if (tool.name === 'memory_correct' && !hasRevisionAuthority(auth)) return false;
  if (!auth.grant) return tool.roles.includes(auth.role);
  if (tool.name === 'memory_forget') return false;
  if (!auth.grant.allowedTools.includes(tool.name)) return false;
  if (WRITE_TOOLS.has(tool.name)) return auth.grant.canWrite === true;
  if (tool.name === 'memory_reflect' && auth.role === 'work-scoped-reader') return false;
  return true;
}

const SINGLE_EVENT_PROPS = {
  body: { type: 'string' },
  actor: { type: 'string' },
  kind: { type: 'string' },
  source_event_id: { type: 'string' },
  occurred_at: { type: 'string' },
  conversation_id: { type: 'string' },
  turn_id: { type: 'string' },
  origin_message_id: { type: 'string' },
  work_id: { type: 'string' },
  origin_scope: { type: 'string' },
  capture_role: { type: 'string' },
  sensitivity: { type: 'string', enum: ['public', 'private', 'sensitive'] },
  metadata: { type: 'object' },
  extensions: { type: 'object' },
  critical_extensions: { type: 'object' },
};

export function buildMcpTools(opts: {
  store: MemoryCoreStore;
  query: MemoryQueryEngine;
  sidecar?: SidecarEngineAdapter;
  sidecarTelemetry?: SidecarTelemetryTracker;
  onForget?: (ownerId: string, result: ForgetResult) => void | Promise<void>;
}): McpToolDef[] {
  const { store, query, sidecar, sidecarTelemetry, onForget } = opts;
  return [
    {
      name: 'memory_recall',
      description: 'Search authorized long-term memories and evidence with bitemporal filtering and lag tail merge.',
      roles: ['supervisor-reader', 'work-scoped-reader', 'harness-client', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        required: ['query'],
        properties: {
          query: { type: 'string' }, work_hint: { type: 'string' }, as_of: { type: 'string' },
          known_at: { type: 'string' }, occurred_from: { type: 'string' }, occurred_to: { type: 'string' },
          prefer_task_events: { type: 'boolean' },
          limit: { type: 'number' }, max_chars: { type: 'number' },
          include_playbook_history: { type: 'boolean' }, sidecar_budget_ms: { type: 'number' },
        },
      },
      run: async (args, auth) => {
        const occurredFrom = optString(args, 'occurred_from');
        const occurredTo = optString(args, 'occurred_to');
        const req = {
          query: occurredFrom || occurredTo ? (optString(args, 'query') ?? '') : reqString(args, 'query'),
          workHint: optString(args, 'work_hint'),
          asOf: optString(args, 'as_of'),
          knownAt: optString(args, 'known_at'),
          occurredFrom,
          occurredTo,
          preferTaskEvents: optBool(args, 'prefer_task_events') === true,
          limit: optNumber(args, 'limit'),
          maxChars: optNumber(args, 'max_chars'),
          includePlaybookHistory: optBool(args, 'include_playbook_history') === true,
        };
        const budgetMs = clampSidecarBudgetMs(optNumber(args, 'sidecar_budget_ms'), DEFAULT_RECALL_SIDECAR_BUDGET_MS);
        const state = store.getEngineState(auth.ownerId);
        let candidates: SidecarCandidate[] = [];
        let sidecarStatus: SidecarCallStatus = sidecar ? 'ok' : 'disabled';
        let sidecarLatencyMs: number | undefined;
        if (!sidecar) {
          sidecarStatus = 'disabled';
        } else if (state.engineStatus === 'quarantined' || state.engineStatus === 'offline') {
          sidecarStatus = 'quarantined';
          sidecarTelemetry?.recordSkipped('quarantined');
        } else if (auth.restrictedNoPrivate || budgetMs === 0 || req.query.trim() === '') {
          sidecarStatus = 'disabled';
        } else {
          const r = await runSidecarWithBudget(
            (callOpts) => sidecar.recall(auth.ownerId, req.query, Math.max(10, Math.trunc((req.limit ?? 5) * 3)), callOpts),
            budgetMs,
            sidecarTelemetry
          );
          sidecarStatus = r.status;
          sidecarLatencyMs = r.latencyMs;
          if (r.ok && r.value) candidates = r.value;
        }
        const sidecarFailed = sidecarStatus === 'timeout' || sidecarStatus === 'error';
        return query.recall(req, auth, candidates, { sidecarFailed, sidecarStatus, sidecarLatencyMs });
      },
    },
    {
      name: 'memory_timeline',
      description: 'Browse authorized events by occurred_at timeline order with snapshot-bound cursor pagination.',
      roles: ['supervisor-reader', 'work-scoped-reader', 'harness-client', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        properties: {
          work_hint: { type: 'string' }, conversation_id: { type: 'string' }, from_iso: { type: 'string' },
          to_iso: { type: 'string' }, order: { type: 'string', enum: ['asc', 'desc'] },
          limit: { type: 'number' }, cursor: { type: 'string' }, include_playbook_history: { type: 'boolean' },
        },
      },
      run: (args, auth) => query.timeline({
        workHint: optString(args, 'work_hint'),
        conversationId: optString(args, 'conversation_id'),
        fromIso: optString(args, 'from_iso'),
        toIso: optString(args, 'to_iso'),
        order: optEnum(args, 'order', ['asc', 'desc'] as const) ?? 'desc',
        limit: optNumber(args, 'limit'),
        cursor: optString(args, 'cursor'),
        includePlaybookHistory: optBool(args, 'include_playbook_history') === true,
      }, auth),
    },
    {
      name: 'memory_source',
      description: 'Read authorized verbatim event, memory, or artifact metadata.',
      roles: ['supervisor-reader', 'work-scoped-reader', 'harness-client', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        required: ['target_kind', 'target_id'],
        properties: {
          target_kind: { type: 'string', enum: ['event', 'memory', 'artifact'] },
          target_id: { type: 'string' }, offset: { type: 'number' }, max_chars: { type: 'number' },
        },
      },
      run: (args, auth) => query.source({
        targetKind: reqEnum(args, 'target_kind', ['event', 'memory', 'artifact'] as const),
        targetId: reqString(args, 'target_id'),
        offset: optNumber(args, 'offset'),
        maxChars: optNumber(args, 'max_chars'),
      }, auth),
    },
    {
      name: 'memory_reflect',
      description: 'Synthesize cited reflection from authorized canonical evidence (model_inferred, never persisted).',
      roles: ['supervisor-reader', 'harness-client', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        required: ['query'],
        properties: {
          query: { type: 'string' }, work_hint: { type: 'string' }, as_of: { type: 'string' },
          known_at: { type: 'string' }, limit: { type: 'number' }, max_chars: { type: 'number' },
          include_playbook_history: { type: 'boolean' }, sidecar_budget_ms: { type: 'number' },
        },
      },
      run: (args, auth) => query.reflect({
        query: reqString(args, 'query'),
        workHint: optString(args, 'work_hint'),
        asOf: optString(args, 'as_of'),
        knownAt: optString(args, 'known_at'),
        limit: optNumber(args, 'limit'),
        maxChars: optNumber(args, 'max_chars'),
        includePlaybookHistory: optBool(args, 'include_playbook_history') === true,
        sidecarBudgetMs: optNumber(args, 'sidecar_budget_ms'),
      }, auth, sidecar, sidecarTelemetry),
    },
    {
      name: 'memory_record_event',
      description: 'Record one or more conversation turns, answers, decisions, or work events into canonical long-term memory (single event via body or batch via events).',
      roles: ['harness-client', 'sync-writer', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        properties: {
          ...SINGLE_EVENT_PROPS,
          events: {
            type: 'array',
            items: { type: 'object', required: ['body'], properties: SINGLE_EVENT_PROPS },
          },
        },
      },
      run: (args, auth) => {
        const { events, requestedCaptureRoles } = parseRecordEventsWithMeta(args, auth);
        const sourceId = auth.sourceId ?? 'mcp_client';
        assertMcpRecordEventsAuthority(store.db, auth, sourceId, events, requestedCaptureRoles);
        const results = store.appendEvents(auth.ownerId, sourceId, events, {
          materializeConstraints: false,
          trustedSyncWriter: false,
        });
        return { ok: true, sourceId, ...store.getDatasetInfo(), committedSeq: store.currentSeq(auth.ownerId), results };
      },
    },
    {
      name: 'memory_correct',
      description: 'Create a new revision superseding an existing memory.',
      roles: ['harness-client', 'mutator', 'admin'],
      inputSchema: {
        type: 'object',
        required: ['memory_id', 'expected_revision', 'value', 'source_event_ids'],
        properties: {
          memory_id: { type: 'string' }, expected_revision: { type: 'number' }, value: { type: 'string' },
          basis: { type: 'string', enum: ['user_explicit', 'verified_receipt', 'model_inferred'] },
          effective_from: { type: 'string' }, retroactive: { type: 'boolean' },
          source_event_ids: { type: 'array', items: { type: 'string' } },
        },
      },
      run: (args, auth) => {
        assertRevisionAuthority(auth);
        const memoryId = reqString(args, 'memory_id');
        const sourceEventIds = reqStringArray(args, 'source_event_ids');
        const current = store.getMemoryById(auth.ownerId, memoryId);
        if (current && current.status === 'quarantined') {
          throw new MemoryError('MEMORY_QUARANTINED', 'Memory is quarantined pending regeneration', 409);
        }
        if (current && !canReadMemoryRecord(auth, current)) {
          throw new MemoryError('FORBIDDEN', 'Access denied', 403);
        }
        const loadedEvents = sourceEventIds.map((evId) => {
          const ev = store.getEventById(auth.ownerId, evId);
          if (ev && !canReadEventRecord(auth, ev)) {
            throw new MemoryError('FORBIDDEN', 'Access denied', 403);
          }
          return ev;
        });
        const requestedBasis = optEnum(args, 'basis', ['user_explicit', 'verified_receipt', 'model_inferred'] as const);
        const basis = resolveMcpCorrectionBasis(auth, loadedEvents, requestedBasis);
        return store.correctMemory(auth.ownerId, {
          memoryId,
          expectedRevision: reqInt(args, 'expected_revision'),
          value: reqString(args, 'value'),
          basis,
          effectiveFrom: optString(args, 'effective_from') ?? new Date().toISOString(),
          retroactive: optBool(args, 'retroactive') === true,
          sourceEventIds,
        });
      },
    },
    {
      name: 'memory_forget',
      description: 'Delete/tombstone a source event, memory, or artifact with cascade cleanup.',
      roles: ['mutator', 'admin'],
      inputSchema: {
        type: 'object',
        required: ['target_kind', 'target_id', 'operation_id'],
        properties: {
          target_kind: { type: 'string', enum: ['event', 'memory', 'artifact'] },
          target_id: { type: 'string' }, operation_id: { type: 'string' },
          expected_revision: { type: 'number' }, reason: { type: 'string' },
        },
      },
      run: async (args, auth) => {
        const rawRev = optNumber(args, 'expected_revision');
        if (rawRev !== undefined && (!Number.isSafeInteger(rawRev) || rawRev < 1)) {
          throw new McpParamError('expected_revision must be a positive integer');
        }
        const result = store.forgetSource(auth.ownerId, {
          targetKind: reqEnum(args, 'target_kind', ['event', 'memory', 'artifact'] as const),
          targetId: reqString(args, 'target_id'),
          operationId: reqString(args, 'operation_id'),
          ...(rawRev !== undefined ? { expectedRevision: rawRev } : {}),
          reason: optString(args, 'reason'),
        });
        if (onForget) await onForget(auth.ownerId, result);
        return result;
      },
    },
  ];
}
