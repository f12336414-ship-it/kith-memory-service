import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  CANONICAL_SCHEMA_VERSION_STR,
  type CanonicalArchiveManifest,
  encodeCanonicalRow,
  isPlainObject,
  parseJsonObjectField,
} from './archive-codec.js';
import { readJsonl, writeJsonl } from './archive-helpers.js';
import type { MemoryCoreStore } from './store.js';
import { sha256Hex } from './tokenizer.js';

export const DELEGATION_EXT_NS = 'delegation.v1';
export const DELEGATION_ARCHIVE_FILES = ['contexts.jsonl', 'invocations.jsonl', 'capture_owners.jsonl'] as const;
export const FORBIDDEN_GRANT_ARCHIVE_FILES = ['memory_grants.jsonl', 'grants.jsonl'] as const;

export interface EventDelegationFields {
  rootSessionId: string | null;
  contextId: string | null;
  invocationId: string | null;
  captureRole: string | null;
  cleanExtensionsJson: string | null;
}

function nonEmptyStr(val: unknown): string | null {
  return typeof val === 'string' && val.length > 0 ? val : null;
}

export function encodeEventWithDelegation(
  ev: Record<string, unknown>,
  artifactIds: readonly string[],
  rowMeta: { datasetId: string; epoch: number }
): Record<string, unknown> {
  const {
    root_session_id: rootSessionId,
    context_id: contextId,
    invocation_id: invocationId,
    capture_role: captureRole,
    ...baseEv
  } = ev;
  let extJson = typeof baseEv.extensions_json === 'string' ? baseEv.extensions_json : null;
  const hasLineage = Boolean(
    nonEmptyStr(rootSessionId) || nonEmptyStr(contextId) || nonEmptyStr(invocationId) || nonEmptyStr(captureRole)
  );
  if (!baseEv.deleted_at && hasLineage) {
    const parsed = parseJsonObjectField(extJson, 'extensions_json', 'export') ?? {};
    const delegationPayload: Record<string, string> = {};
    if (nonEmptyStr(rootSessionId)) delegationPayload.root_session_id = String(rootSessionId);
    if (nonEmptyStr(contextId)) delegationPayload.context_id = String(contextId);
    if (nonEmptyStr(invocationId)) delegationPayload.invocation_id = String(invocationId);
    if (nonEmptyStr(captureRole)) delegationPayload.capture_role = String(captureRole);
    parsed[DELEGATION_EXT_NS] = delegationPayload;
    extJson = JSON.stringify(parsed);
  }
  return encodeCanonicalRow(
    { ...baseEv, extensions_json: extJson, artifact_ids_json: JSON.stringify(artifactIds) },
    rowMeta
  );
}

export function extractEventDelegation(
  ev: Record<string, unknown>,
  extensionsJson: string | null,
  deleted: boolean
): EventDelegationFields {
  let rootSessionId = nonEmptyStr(ev.root_session_id);
  let contextId = nonEmptyStr(ev.context_id);
  let invocationId = nonEmptyStr(ev.invocation_id);
  let captureRole = nonEmptyStr(ev.capture_role);
  let cleanExtensionsJson = deleted ? null : extensionsJson;

  if (!deleted && extensionsJson) {
    const parsed = parseJsonObjectField(extensionsJson, 'extensions_json', 'import');
    if (parsed && isPlainObject(parsed[DELEGATION_EXT_NS])) {
      const del = parsed[DELEGATION_EXT_NS] as Record<string, unknown>;
      rootSessionId = nonEmptyStr(del.root_session_id) ?? rootSessionId;
      contextId = nonEmptyStr(del.context_id) ?? contextId;
      invocationId = nonEmptyStr(del.invocation_id) ?? invocationId;
      captureRole = nonEmptyStr(del.capture_role) ?? captureRole;
      delete parsed[DELEGATION_EXT_NS];
      cleanExtensionsJson = Object.keys(parsed).length > 0 ? JSON.stringify(parsed) : null;
    }
  }
  return { rootSessionId, contextId, invocationId, captureRole, cleanExtensionsJson };
}

function tableExists(db: DatabaseSync, name: string): boolean {
  return Boolean(db.prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?`).get(name));
}

export function exportDelegationTables(
  snap: DatabaseSync,
  stageDir: string,
  rowMeta: { datasetId: string; epoch: number }
): { contexts: number; invocations: number; captureOwners: number } {
  const contexts = tableExists(snap, 'memory_contexts')
    ? (snap.prepare('SELECT * FROM memory_contexts ORDER BY created_at ASC, context_id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const invocations = tableExists(snap, 'memory_invocations')
    ? (snap.prepare('SELECT * FROM memory_invocations ORDER BY created_at ASC, invocation_id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const captureOwners = tableExists(snap, 'capture_owners')
    ? (snap.prepare('SELECT * FROM capture_owners ORDER BY created_at ASC, capture_owner_id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const stamp = (r: Record<string, unknown>) => ({
    schema_version: CANONICAL_SCHEMA_VERSION_STR,
    dataset_id: rowMeta.datasetId,
    epoch: rowMeta.epoch,
    ...r,
  });
  writeJsonl(path.join(stageDir, 'contexts.jsonl'), contexts.map(stamp));
  writeJsonl(path.join(stageDir, 'invocations.jsonl'), invocations.map(stamp));
  writeJsonl(path.join(stageDir, 'capture_owners.jsonl'), captureOwners.map(stamp));
  return { contexts: contexts.length, invocations: invocations.length, captureOwners: captureOwners.length };
}

export function importDelegationTables(store: MemoryCoreStore, resolvedArchiveDir: string): void {
  for (const co of readJsonl<Record<string, unknown>>(path.join(resolvedArchiveDir, 'capture_owners.jsonl'))) {
    store.db.prepare(
      `INSERT OR REPLACE INTO capture_owners (capture_owner_id, owner_id, stream_key, principal_id, root_session_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(
      String(co.capture_owner_id), String(co.owner_id), String(co.stream_key),
      String(co.principal_id), nonEmptyStr(co.root_session_id), String(co.created_at)
    );
  }
  for (const ctx of readJsonl<Record<string, unknown>>(path.join(resolvedArchiveDir, 'contexts.jsonl'))) {
    store.db.prepare(
      `INSERT OR REPLACE INTO memory_contexts (context_id, owner_id, root_session_id, parent_context_id, mode, compartment, capture_owner_id, created_by_principal, created_at, closed_at, metadata_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      String(ctx.context_id), String(ctx.owner_id), String(ctx.root_session_id), nonEmptyStr(ctx.parent_context_id),
      String(ctx.mode), nonEmptyStr(ctx.compartment), nonEmptyStr(ctx.capture_owner_id),
      String(ctx.created_by_principal), String(ctx.created_at), nonEmptyStr(ctx.closed_at),
      typeof ctx.metadata_json === 'string' ? ctx.metadata_json : null
    );
  }
  for (const inv of readJsonl<Record<string, unknown>>(path.join(resolvedArchiveDir, 'invocations.jsonl'))) {
    store.db.prepare(
      `INSERT OR REPLACE INTO memory_invocations (invocation_id, owner_id, root_session_id, context_id, parent_invocation_id, mode, principal_id, agent_label, created_at, closed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      String(inv.invocation_id), String(inv.owner_id), String(inv.root_session_id), String(inv.context_id),
      nonEmptyStr(inv.parent_invocation_id), String(inv.mode), String(inv.principal_id),
      nonEmptyStr(inv.agent_label), String(inv.created_at), nonEmptyStr(inv.closed_at)
    );
  }
}

export function verifyNoGrantLeakInArchive(
  resolvedArchiveDir: string,
  fileSet: ReadonlySet<string>,
  errors: string[]
): void {
  for (const forbidden of FORBIDDEN_GRANT_ARCHIVE_FILES) {
    if (fileSet.has(forbidden) || fs.existsSync(path.join(resolvedArchiveDir, forbidden))) {
      errors.push(`Short-lived operational grant file must never be exported: ${forbidden}`);
    }
  }
}

export function verifySnapshotMirror(
  resolved: string,
  manifest: CanonicalArchiveManifest,
  errors: string[],
  warnings: string[]
): boolean {
  const snapPath = path.join(resolved, 'snapshot.db');
  if (!fs.existsSync(snapPath)) {
    warnings.push('Optional snapshot.db mirror missing; verified canonical JSONL + blobs');
    return false;
  }
  if (manifest.mirror) {
    const buf = fs.readFileSync(snapPath);
    if (buf.byteLength !== manifest.mirror.bytes) errors.push(`Size mismatch: snapshot.db (expected ${manifest.mirror.bytes}, got ${buf.byteLength})`);
    else if (sha256Hex(buf) !== manifest.mirror.sha256) errors.push('Checksum mismatch: snapshot.db');
  }
  if (errors.length === 0) {
    const events = readJsonl<Record<string, unknown>>(path.join(resolved, 'events.jsonl'));
    const memories = readJsonl<Record<string, unknown>>(path.join(resolved, 'memories.jsonl'));
    const snap = new DatabaseSync(snapPath, { readOnly: true });
    try {
      const tables = new Set((snap.prepare(`SELECT name FROM sqlite_master WHERE type='table'`).all() as Array<{ name: string }>).map((t) => t.name));
      for (const forbidden of ['events_fts', 'memories_fts', 'jobs', 'memory_grants']) {
        if (tables.has(forbidden)) errors.push(`Excluded operational/rebuildable table leaked into snapshot.db: ${forbidden}`);
      }
      const evCnt = Number((snap.prepare('SELECT COUNT(*) AS c FROM events').get() as { c: number }).c);
      const memCnt = Number((snap.prepare('SELECT COUNT(*) AS c FROM memories').get() as { c: number }).c);
      if (evCnt !== events.length) errors.push(`Event count mismatch between jsonl (${events.length}) and snapshot.db (${evCnt})`);
      if (memCnt !== memories.length) errors.push(`Memory count mismatch between jsonl (${memories.length}) and snapshot.db (${memCnt})`);
    } finally { snap.close(); }
  }
  return true;
}
