import { randomUUID } from 'node:crypto';
import type {
  CognitionMetadata,
  ConsolidationReport,
  DigestCategory,
  DigestRecord,
} from './cognition-types.js';
import { mapMemoryRow } from './row-mappers.js';
import {
  type ClaimAccessSource,
  deriveClaimAccess,
  normalizeCompartment,
  normalizeSensitivity,
  type Sensitivity,
} from './sensitivity.js';
import type { MemoryCoreStore } from './store.js';
import type { MemoryRecord } from './types.js';

const GOAL_CUE_RE = /(?:目标|长期|愿景|里程碑|今年要|计划成为|致力于|\b(?:goal|milestone|long[- ]term)\b)/i;

function dedup(ids: string[]): string[] {
  return [...new Set(ids.filter(Boolean))];
}

function parseMeta(m: MemoryRecord): CognitionMetadata {
  return (m.metadata ?? {}) as CognitionMetadata;
}

function deriveDigestAccess(
  store: MemoryCoreStore,
  ownerId: string,
  memories: readonly MemoryRecord[]
): { sensitivity: Sensitivity; compartment: string | null } {
  const sources: ClaimAccessSource[] = [];
  const evIds = new Set<string>();
  for (const m of memories) {
    sources.push({
      sensitivity: normalizeSensitivity(m.sensitivity),
      compartment: normalizeCompartment(m.appliesTo),
    });
    for (const eid of m.sourceEventIds) evIds.add(eid);
  }
  const evStmt = store.db.prepare(
    'SELECT e.sensitivity, c.work_id FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.event_id = ?'
  );
  for (const eid of evIds) {
    const row = evStmt.get(ownerId, eid) as { sensitivity?: unknown; work_id?: string | null } | undefined;
    if (!row) continue;
    sources.push({
      sensitivity: normalizeSensitivity(row.sensitivity),
      compartment: normalizeCompartment(row.work_id),
    });
  }
  return deriveClaimAccess(sources);
}

function upsertDigest(
  store: MemoryCoreStore,
  ownerId: string,
  category: DigestCategory,
  scopeKey: string,
  title: string,
  summary: string,
  memories: readonly MemoryRecord[],
  nowIso: string
): string {
  const existing = store.db.prepare(
    'SELECT digest_id FROM memory_digests WHERE owner_id = ? AND category = ? AND scope_key = ?'
  ).get(ownerId, category, scopeKey) as { digest_id: string } | undefined;
  const digestId = existing ? String(existing.digest_id) : `dig_${randomUUID()}`;
  const memoryIds = dedup(memories.map((m) => m.memoryId));
  const sourceEventIds = dedup(memories.flatMap((m) => m.sourceEventIds));
  const access = deriveDigestAccess(store, ownerId, memories);
  store.db.prepare(
    `INSERT INTO memory_digests (digest_id, owner_id, category, scope_key, title, summary, memory_ids_json, source_event_ids_json, sensitivity, compartment, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(owner_id, category, scope_key) DO UPDATE SET
       title = excluded.title,
       summary = excluded.summary,
       memory_ids_json = excluded.memory_ids_json,
       source_event_ids_json = excluded.source_event_ids_json,
       sensitivity = excluded.sensitivity,
       compartment = excluded.compartment,
       updated_at = excluded.updated_at`
  ).run(
    digestId,
    ownerId,
    category,
    scopeKey,
    title.slice(0, 160),
    summary.slice(0, 2000),
    JSON.stringify(memoryIds),
    JSON.stringify(sourceEventIds),
    access.sensitivity,
    access.compartment,
    nowIso
  );
  return digestId;
}

function domainOfSubjectKey(subjectKey: string): string {
  const parts = subjectKey.split(':');
  if (parts.length >= 2 && parts[1]) return parts[1];
  return 'general';
}

export function consolidateOwnerMemory(store: MemoryCoreStore, ownerId: string): ConsolidationReport {
  const nowIso = new Date().toISOString();
  const rows = store.db.prepare(
    `SELECT * FROM memories WHERE owner_id = ? AND status IN ('active', 'superseded') AND sensitivity != 'sensitive' ORDER BY seq ASC, revision ASC`
  ).all(ownerId) as Array<Record<string, unknown>>;
  const allMems = rows.map(mapMemoryRow);

  const byCategory: Record<DigestCategory, number> = {
    viewpoint_evolution: 0,
    decision_ledger: 0,
    project_evolution: 0,
    long_term_goals: 0,
  };
  const digestIds: string[] = [];

  store.tx(() => {
    const byMemId = new Map<string, MemoryRecord[]>();
    for (const m of allMems) {
      const list = byMemId.get(m.memoryId) ?? [];
      list.push(m);
      byMemId.set(m.memoryId, list);
    }
    for (const [memId, chain] of byMemId) {
      if (chain.length < 2) continue;
      chain.sort((a, b) => (Date.parse(a.validFrom) || 0) - (Date.parse(b.validFrom) || 0) || a.revision - b.revision);
      const latest = chain[chain.length - 1];
      const steps = chain.map((c) => `r${c.revision}(${c.status}): ${c.value}`).join(' -> ');
      const id = upsertDigest(
        store, ownerId, 'viewpoint_evolution', memId,
        `${latest.subject} 演变 (${chain.length} 个版本)`,
        steps, chain, nowIso
      );
      byCategory.viewpoint_evolution += 1;
      digestIds.push(id);
    }

    const activeDecisions = allMems.filter((m) => m.status === 'active' && m.kind === 'decision');
    const decGroups = new Map<string, MemoryRecord[]>();
    for (const d of activeDecisions) {
      const meta = parseMeta(d);
      const domain = domainOfSubjectKey(d.subjectKey);
      const target = meta.targetObject && meta.targetObject.trim() ? meta.targetObject.trim() : 'default';
      const scopeKey = `${domain}:${target}`;
      const list = decGroups.get(scopeKey) ?? [];
      list.push(d);
      decGroups.set(scopeKey, list);
    }
    for (const [scopeKey, list] of decGroups) {
      const summary = list.map((d) => {
        const meta = parseMeta(d);
        const rat = meta.rationale ? `（理由：${meta.rationale}）` : '';
        return `${d.subject}[${d.appliesTo}]: ${d.value}${rat}`;
      }).join('\n');
      const id = upsertDigest(
        store, ownerId, 'decision_ledger', scopeKey,
        `决策台账：${list[0].subject} (${scopeKey})`,
        summary, list, nowIso
      );
      byCategory.decision_ledger += 1;
      digestIds.push(id);
    }

    const byWork = new Map<string, MemoryRecord[]>();
    for (const m of allMems) {
      const comp = normalizeCompartment(m.appliesTo);
      if (!comp) continue;
      const list = byWork.get(comp) ?? [];
      list.push(m);
      byWork.set(comp, list);
    }
    for (const [workId, list] of byWork) {
      const activeCnt = list.filter((m) => m.status === 'active').length;
      const lines = list.slice(-10).map((m) => `[${m.kind}/${m.status}] ${m.subject}: ${m.value}`);
      const id = upsertDigest(
        store, ownerId, 'project_evolution', workId,
        `项目演变：${workId} (${activeCnt} 条生效)`,
        lines.join('\n'), list, nowIso
      );
      byCategory.project_evolution += 1;
      digestIds.push(id);
    }

    const goals = allMems.filter(
      (m) => m.status === 'active' && (m.kind === 'goal' || (m.kind === 'preference' && GOAL_CUE_RE.test(m.value)))
    );
    if (goals.length > 0) {
      const summary = goals.map((g) => `- ${g.subject}: ${g.value}`).join('\n');
      const id = upsertDigest(
        store, ownerId, 'long_term_goals', 'goals',
        `长期目标 (${goals.length})`,
        summary, goals, nowIso
      );
      byCategory.long_term_goals += 1;
      digestIds.push(id);
    }

    if (digestIds.length === 0) {
      store.db.prepare('DELETE FROM memory_digests WHERE owner_id = ?').run(ownerId);
    } else {
      const ph = digestIds.map(() => '?').join(', ');
      store.db.prepare(`DELETE FROM memory_digests WHERE owner_id = ? AND digest_id NOT IN (${ph})`)
        .run(ownerId, ...digestIds);
    }

    store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
      .run(ownerId, 'memory_consolidated', JSON.stringify({ digestsUpserted: digestIds.length, byCategory }), nowIso);
  });

  return { ownerId, digestsUpserted: digestIds.length, byCategory, digestIds, updatedAt: nowIso };
}

export function listDigests(store: MemoryCoreStore, ownerId: string, category?: DigestCategory): DigestRecord[] {
  const rows = category
    ? store.db.prepare('SELECT * FROM memory_digests WHERE owner_id = ? AND category = ? ORDER BY updated_at DESC, scope_key ASC').all(ownerId, category)
    : store.db.prepare('SELECT * FROM memory_digests WHERE owner_id = ? ORDER BY category ASC, updated_at DESC, scope_key ASC').all(ownerId);
  return (rows as Array<Record<string, unknown>>).map((r) => ({
    digestId: String(r.digest_id),
    ownerId: String(r.owner_id),
    category: String(r.category) as DigestCategory,
    scopeKey: String(r.scope_key),
    title: String(r.title),
    summary: String(r.summary),
    memoryIds: JSON.parse(String(r.memory_ids_json)) as string[],
    sourceEventIds: JSON.parse(String(r.source_event_ids_json)) as string[],
    sensitivity: normalizeSensitivity(r.sensitivity),
    compartment: typeof r.compartment === 'string' && r.compartment.trim() ? r.compartment.trim() : null,
    updatedAt: String(r.updated_at),
  }));
}
