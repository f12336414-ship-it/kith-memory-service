import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  extractConstraintSummary, loadCandidateWorks, resolveDirectiveTargets,
  resolveTargetScopesForDirective, type CandidateWorksMap,
} from './constraint-scopes.js';
import {
  classifyActionCategory, classifyEnforcement, extractTopicTokens, hasTopicOverlap,
  isDirectiveEvent, isPermissiveStatement, resolveDirectivePolarity, scopesCompatible,
} from './directives.js';
import { canEventMaterializeConstraint } from './provenance-policy.js';
import {
  canRoleReadAccess, effectiveAllowedSensitivities, isPrivilegedSensitivityRole,
  normalizeCompartment, normalizeSensitivity, type Sensitivity,
} from './sensitivity.js';
import type {
  AuthContext, ConstraintActionCategory, ConstraintEnforcement, ConstraintRecord,
  EntityKind, IngestMode, RecallItem,
} from './types.js';

export { extractConstraintSummary, loadCandidateWorks, resolveDirectiveTargets, resolveTargetScopesForDirective };
export type { CandidateWorksMap };

interface MemoryCoreStore {
  readonly db: DatabaseSync;
  nextSeq(ownerId: string): number;
  recordChange(ownerId: string, seq: number, targetKind: EntityKind, targetId: string, operation: string, revision: number | null, tombstoneKeyHash: string | null, nowIso: string): void;
}

const ENFORCEMENT_RANK: Readonly<Record<ConstraintEnforcement, number>> = { allow: 1, require_approval: 2, forbid: 3 };

function enforcementRank(raw: unknown, polarity?: unknown): number {
  if (raw === 'forbid' || raw === 'require_approval' || raw === 'allow') return ENFORCEMENT_RANK[raw];
  return polarity === 'allow' ? 1 : 3;
}

export function compareOccurredAt(a: string, b: string): number {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb;
  return a < b ? -1 : (a > b ? 1 : 0);
}

export function isOccurredAfter(newerAt: string, newerSeq: number, olderAt: string, olderSeq: number): boolean {
  const cmp = compareOccurredAt(newerAt, olderAt);
  return cmp > 0 || (cmp === 0 && newerSeq > olderSeq);
}

function parseExcludedScopes(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : [];
  } catch { return []; }
}

function mapConstraintRow(r: Record<string, unknown>): ConstraintRecord {
  const polarity = r.polarity === 'forbid' ? 'forbid' : 'allow';
  const rawEnf = typeof r.enforcement === 'string' ? r.enforcement : '';
  const enforcement: ConstraintEnforcement =
    rawEnf === 'forbid' || rawEnf === 'require_approval' || rawEnf === 'allow'
      ? rawEnf
      : (polarity === 'allow' ? 'allow' : 'forbid');
  return {
    constraintId: String(r.constraint_id),
    ownerId: String(r.owner_id),
    sourceEventId: String(r.source_event_id),
    originWorkId: typeof r.origin_work_id === 'string' ? r.origin_work_id : null,
    appliesTo: String(r.applies_to),
    actionKey: String(r.action_key),
    actionCategory: (typeof r.action_category === 'string' ? r.action_category : 'general') as ConstraintActionCategory,
    polarity,
    enforcement,
    excludedScopes: parseExcludedScopes(r.excluded_scopes_json),
    summary: String(r.summary),
    status: String(r.status) as ConstraintRecord['status'],
    version: Number(r.version),
    seq: Number(r.seq),
    occurredAt: String(r.occurred_at),
    recordedAt: String(r.recorded_at),
  };
}

export interface MaterializeConstraintOpts {
  actor?: string; ingestMode?: IngestMode; captureRole?: string; taskId?: string; trustedSyncWriter?: boolean;
}

export function materializeConstraintsInTx(
  store: MemoryCoreStore, ownerId: string, eventId: string, workId: string | undefined | null,
  kind: string, body: string, seq: number, occurredAt: string, nowIso: string, opts?: MaterializeConstraintOpts
): void {
  if (!canEventMaterializeConstraint(
    { actor: opts?.actor ?? 'user', kind, context: { workId: workId ?? undefined, captureRole: opts?.captureRole, taskId: opts?.taskId } },
    { allowConstraints: true, ingestMode: opts?.ingestMode ?? 'live', trustedSyncWriter: opts?.trustedSyncWriter !== false }
  )) return;
  if (!isDirectiveEvent(kind, body)) return;
  const polarity = resolveDirectivePolarity(body);
  if (!polarity) return;
  const summary = extractConstraintSummary(body, polarity);
  const tokens = extractTopicTokens(summary);
  const actionCategory = classifyActionCategory(summary);
  if (tokens.size === 0 && actionCategory === 'general') return;

  const enforcement = classifyEnforcement(summary, polarity);
  const newRank = enforcementRank(enforcement, polarity);
  const actionKey = [...tokens].sort().slice(0, 6).join('|') || actionCategory;
  const { targets, excludedScopes } = resolveDirectiveTargets(store.db, ownerId, workId, body);
  for (const appliesTo of targets) {
    const existing = store.db.prepare(
      `SELECT constraint_id, summary, action_category, version, occurred_at, enforcement, polarity FROM constraints WHERE owner_id = ? AND status = 'active' AND applies_to = ?`
    ).all(ownerId, appliesTo) as Array<{
      constraint_id: string; summary: string; action_category: string;
      version: number; occurred_at: string; enforcement: string; polarity: string;
    }>;
    const overlapping = existing.filter((row) => {
      if (actionCategory !== 'general' && row.action_category !== 'general' && row.action_category !== actionCategory) return false;
      return (actionCategory !== 'general' && row.action_category === actionCategory)
        || hasTopicOverlap(extractTopicTokens(row.summary), tokens);
    });
    const blockedByNewerOrStricter = overlapping.some((prev) => {
      const cmp = compareOccurredAt(occurredAt, prev.occurred_at);
      if (cmp < 0) return true;
      if (cmp === 0) return newRank <= enforcementRank(prev.enforcement, prev.polarity);
      return false;
    });
    if (blockedByNewerOrStricter) continue;
    let nextVersion = 1;
    for (const prev of overlapping) {
      nextVersion = Math.max(nextVersion, Number(prev.version) + 1);
      store.db.prepare(`UPDATE constraints SET status = 'superseded' WHERE owner_id = ? AND constraint_id = ?`)
        .run(ownerId, prev.constraint_id);
    }
    store.db.prepare(
      `INSERT INTO constraints (constraint_id, owner_id, source_event_id, origin_work_id, applies_to, action_key, action_category, polarity, enforcement, excluded_scopes_json, summary, status, version, seq, occurred_at, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`
    ).run(
      `cst_${randomUUID()}`, ownerId, eventId, workId ?? null, appliesTo, actionKey,
      actionCategory, polarity, enforcement, JSON.stringify(excludedScopes),
      summary, nextVersion, seq, occurredAt, nowIso
    );
    const changeSeq = store.nextSeq(ownerId);
    store.recordChange(ownerId, changeSeq, 'event', eventId, 'constraint_updated', nextVersion, null, nowIso);
  }
  for (const excluded of excludedScopes) {
    const prevRows = store.db.prepare(
      `SELECT constraint_id, summary, action_category, occurred_at FROM constraints WHERE owner_id = ? AND status = 'active' AND polarity = 'forbid' AND applies_to = ?`
    ).all(ownerId, excluded) as Array<{ constraint_id: string; summary: string; action_category: string; occurred_at: string }>;
    for (const prev of prevRows) {
      if (compareOccurredAt(occurredAt, prev.occurred_at) <= 0) continue;
      if (actionCategory !== 'general' && prev.action_category !== 'general' && prev.action_category !== actionCategory) continue;
      if ((actionCategory !== 'general' && prev.action_category === actionCategory) || hasTopicOverlap(extractTopicTokens(prev.summary), tokens)) {
        store.db.prepare(`UPDATE constraints SET status = 'superseded' WHERE owner_id = ? AND constraint_id = ?`).run(ownerId, prev.constraint_id);
      }
    }
  }
}

function canReadConstraintOrigin(auth: AuthContext, originComp: string | null, srcSens: Sensitivity): boolean {
  const scopes = auth.grant?.allowedScopes;
  if (scopes && !scopes.includes('*')) {
    if (!effectiveAllowedSensitivities(auth.role, auth.allowedSensitivities).includes(srcSens)) return false;
    if (originComp === null) {
      if (isPrivilegedSensitivityRole(auth.role) && (scopes.includes('global') || scopes.includes('main'))) return true;
      return srcSens === 'public';
    }
    return scopes.includes(originComp);
  }
  const effRole = auth.role === 'sync-writer' ? 'admin' : auth.role;
  return canRoleReadAccess(effRole, auth.workId, auth.allowedSensitivities, auth.restrictedNoPrivate, originComp ?? 'global', srcSens);
}

export function listApplicableActiveConstraints(
  store: MemoryCoreStore,
  ownerId: string,
  auth: AuthContext,
  workHint?: string,
  opts?: { limit?: number; asOf?: string; knownAt?: string }
): ConstraintRecord[] {
  if (auth.restrictedNoPrivate) return [];
  const grantScopes = auth.grant && !auth.grant.allowedScopes.includes('*') ? auth.grant.allowedScopes : null;
  const callerWork = auth.role === 'work-scoped-reader' ? auth.workId : workHint;
  const isScoped = !grantScopes && (auth.role === 'work-scoped-reader' || Boolean(workHint));
  const scopeClause = isScoped
    ? (callerWork && callerWork !== 'global' ? `AND c.applies_to IN ('global', ?)` : `AND c.applies_to = 'global'`)
    : '';
  const params = isScoped && callerWork && callerWork !== 'global' ? [ownerId, callerWork] : [ownerId];
  const rows = store.db.prepare(
    `SELECT c.*, e.sensitivity AS source_sensitivity, ec.work_id AS event_work_id FROM constraints c
     LEFT JOIN events e ON e.owner_id = c.owner_id AND e.event_id = c.source_event_id
     LEFT JOIN event_context ec ON ec.owner_id = c.owner_id AND ec.event_id = c.source_event_id
     WHERE c.owner_id = ? AND c.status = 'active' AND (e.event_id IS NULL OR e.deleted_at IS NULL) ${scopeClause}
     ORDER BY c.occurred_at DESC, c.seq DESC`
  ).all(...params) as Array<Record<string, unknown>>;
  const allowedRows = rows.filter((r) => {
    const originComp = normalizeCompartment(typeof r.origin_work_id === 'string' ? r.origin_work_id : null)
      ?? normalizeCompartment(typeof r.event_work_id === 'string' ? r.event_work_id : null);
    return canReadConstraintOrigin(auth, originComp, normalizeSensitivity(r.source_sensitivity));
  });
  const effWork = callerWork ?? workHint;
  const filtered = allowedRows.map(mapConstraintRow).filter((c) => {
    if (opts?.asOf && compareOccurredAt(c.occurredAt, opts.asOf) > 0) return false;
    if (opts?.knownAt && compareOccurredAt(c.recordedAt, opts.knownAt) > 0) return false;
    if (c.appliesTo === 'global' && effWork && c.excludedScopes.includes(effWork)) return false;
    if (grantScopes) {
      if (c.appliesTo !== 'global' && !grantScopes.includes(c.appliesTo)) return false;
      return !workHint || c.appliesTo === 'global' || c.appliesTo === workHint;
    }
    if (auth.role === 'work-scoped-reader') return c.appliesTo === 'global' || Boolean(auth.workId && c.appliesTo === auth.workId);
    return !workHint || c.appliesTo === 'global' || c.appliesTo === workHint;
  });
  const limit = opts?.limit;
  return limit !== undefined && limit > 0 && filtered.length > limit ? filtered.slice(0, limit) : filtered;
}

export function constraintConflictsWithStatement(
  constraint: ConstraintRecord,
  scope: string | undefined | null,
  occurredAt: string,
  seq: number,
  text: string,
  statementTargets?: readonly string[],
  queryWorkScope?: string
): boolean {
  if (constraint.polarity !== 'forbid' || !isOccurredAfter(constraint.occurredAt, constraint.seq, occurredAt, seq)) return false;
  const effScope = scope ?? 'global';
  if (constraint.appliesTo === 'global' && (
    constraint.excludedScopes.includes(effScope)
    || Boolean(statementTargets?.length && statementTargets.every((t) => constraint.excludedScopes.includes(t)))
  )) return false;
  const scopeHit = scopesCompatible(constraint.appliesTo, effScope)
    || Boolean((effScope === 'main' || effScope === 'global') && statementTargets?.includes(constraint.appliesTo))
    || Boolean(queryWorkScope && constraint.appliesTo === queryWorkScope && statementTargets?.includes('global'));
  if (!scopeHit) return false;
  if (!isPermissiveStatement(text)) return false;
  if (constraint.actionCategory !== 'general' && classifyActionCategory(text) === constraint.actionCategory) return true;
  return hasTopicOverlap(extractTopicTokens(constraint.summary), extractTopicTokens(text));
}

export function matchForbidConstraints(
  forbidConstraints: readonly ConstraintRecord[],
  scope: string | undefined | null,
  occurredAt: string,
  seq: number,
  text: string,
  triggeredIds?: Set<string>,
  statementTargets?: readonly string[],
  queryWorkScope?: string
): boolean {
  let hit = false;
  for (const c of forbidConstraints) {
    if (constraintConflictsWithStatement(c, scope, occurredAt, seq, text, statementTargets, queryWorkScope)) {
      triggeredIds?.add(c.constraintId);
      hit = true;
    }
  }
  return hit;
}

export function constraintRelevantToRecall(
  c: ConstraintRecord,
  query: string,
  triggeredConstraintIds: ReadonlySet<string>,
  recalledItems: readonly RecallItem[]
): boolean {
  if (triggeredConstraintIds.has(c.constraintId)) return true;
  if (c.actionCategory !== 'general' && classifyActionCategory(query) === c.actionCategory) return true;
  const cTokens = extractTopicTokens(c.summary);
  if (cTokens.size > 0 && hasTopicOverlap(cTokens, extractTopicTokens(query))) return true;
  for (const item of recalledItems) {
    if (c.actionCategory !== 'general' && classifyActionCategory(item.text) === c.actionCategory) return true;
    if (cTokens.size > 0 && hasTopicOverlap(cTokens, extractTopicTokens(item.text))) return true;
  }
  return false;
}

export function withdrawConstraintsForEvents(store: MemoryCoreStore, ownerId: string, eventIds: readonly string[]): void {
  const stmt = store.db.prepare(`UPDATE constraints SET status = 'withdrawn', action_key = 'deleted', summary = '[deleted]' WHERE owner_id = ? AND source_event_id = ?`);
  for (const eid of eventIds) stmt.run(ownerId, eid);
}
