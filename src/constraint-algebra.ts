import type { DatabaseSync } from 'node:sqlite';
import { resolveDirectiveTargets, type CandidateWorksMap } from './constraint-scopes.js';
import {
  classifyActionCategory, classifyEnforcement, extractTopicTokens, hasTopicOverlap,
  isPermissiveStatement, resolveDirectivePolarity,
} from './directives.js';
import type { ConstraintActionCategory, ConstraintEnforcement, ConstraintRecord, EventRecord } from './types.js';

export interface PolicyRule {
  id: string;
  appliesTo: string;
  excludedScopes: readonly string[];
  actionCategory: ConstraintActionCategory;
  tokens: ReadonlySet<string>;
  polarity: 'forbid' | 'allow';
  enforcement: ConstraintEnforcement;
  occurredAt: string;
  recordedAt: string;
  seq: number;
  summary: string;
  version: number;
  record?: ConstraintRecord;
}

const ENFORCEMENT_RANK: Readonly<Record<ConstraintEnforcement, number>> = { allow: 1, require_approval: 2, forbid: 3 };

export function enforcementRank(raw: unknown, polarity?: unknown): number {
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

export function ruleCoversScope(rule: Pick<PolicyRule, 'appliesTo' | 'excludedScopes'>, scope: string): boolean {
  if (rule.appliesTo === scope) return true;
  if (rule.appliesTo === 'global') {
    return scope === 'global' || scope === 'main' || !rule.excludedScopes.includes(scope);
  }
  return false;
}

export function rulesOverlapAction(
  a: Pick<PolicyRule, 'actionCategory' | 'tokens'>,
  b: Pick<PolicyRule, 'actionCategory' | 'tokens'>,
): boolean {
  if (a.actionCategory !== 'general' && b.actionCategory !== 'general') {
    return a.actionCategory === b.actionCategory;
  }
  return (a.actionCategory !== 'general' && a.actionCategory === b.actionCategory)
    || hasTopicOverlap(a.tokens, b.tokens);
}

export function compareRulePrecedence(a: PolicyRule, b: PolicyRule): number {
  const timeCmp = compareOccurredAt(a.occurredAt, b.occurredAt);
  if (timeCmp !== 0) return timeCmp;
  const rankCmp = enforcementRank(a.enforcement, a.polarity) - enforcementRank(b.enforcement, b.polarity);
  if (rankCmp !== 0) return rankCmp;
  return a.seq - b.seq;
}

export function constraintRecordToPolicyRule(c: ConstraintRecord): PolicyRule {
  return {
    id: c.constraintId,
    appliesTo: c.appliesTo,
    excludedScopes: c.excludedScopes,
    actionCategory: c.actionCategory,
    tokens: extractTopicTokens(c.summary),
    polarity: c.polarity,
    enforcement: c.enforcement,
    occurredAt: c.occurredAt,
    recordedAt: c.recordedAt,
    seq: c.seq,
    summary: c.summary,
    version: c.version,
    record: c,
  };
}

export function directiveEventsToPolicyRules(
  db: DatabaseSync,
  ownerId: string,
  directives: readonly EventRecord[],
  cachedWorks?: CandidateWorksMap,
): PolicyRule[] {
  const rules: PolicyRule[] = [];
  for (const d of directives) {
    const body = d.body ?? '';
    if (!body.trim()) continue;
    const polarity = resolveDirectivePolarity(body);
    if (!polarity) continue;
    const tokens = extractTopicTokens(body);
    const actionCategory = classifyActionCategory(body);
    if (tokens.size === 0 && actionCategory === 'general') continue;
    const enforcement = classifyEnforcement(body, polarity);
    const { targets, excludedScopes } = resolveDirectiveTargets(db, ownerId, d.context?.workId, body, cachedWorks);
    for (const appliesTo of targets) {
      rules.push({
        id: `dir:${d.eventId}:${appliesTo}`,
        appliesTo,
        excludedScopes,
        actionCategory,
        tokens,
        polarity,
        enforcement,
        occurredAt: d.occurredAt,
        recordedAt: d.recordedAt,
        seq: d.seq,
        summary: body.trim().slice(0, 160),
        version: 1,
      });
    }
  }
  return rules;
}

function filterRulesByTime(
  rules: readonly PolicyRule[],
  asOf?: string,
  knownAt?: string,
): PolicyRule[] {
  return rules.filter((r) => {
    if (asOf && compareOccurredAt(r.occurredAt, asOf) > 0) return false;
    if (knownAt && compareOccurredAt(r.recordedAt, knownAt) > 0) return false;
    return true;
  });
}

export function resolveEffectiveRules(
  rules: readonly PolicyRule[],
  opts: { targetScope?: string; asOf?: string; knownAt?: string } = {},
): PolicyRule[] {
  const inTime = filterRulesByTime(rules, opts.asOf, opts.knownAt);
  const target = opts.targetScope;
  let surviving: PolicyRule[];

  if (target) {
    const covering = inTime.filter((r) => ruleCoversScope(r, target));
    const carveOuts = inTime.filter((other) =>
      other.appliesTo === 'global' && other.polarity === 'forbid' && other.excludedScopes.includes(target)
    );
    surviving = covering.filter((r) => {
      const overriddenByCovering = covering.some((other) => {
        if (other === r || !rulesOverlapAction(r, other)) return false;
        if (other.appliesTo === r.appliesTo) return compareRulePrecedence(other, r) > 0;
        const cmp = compareOccurredAt(other.occurredAt, r.occurredAt);
        return (cmp > 0 && enforcementRank(other.enforcement, other.polarity) !== enforcementRank(r.enforcement, r.polarity))
          || (cmp === 0 && enforcementRank(other.enforcement, other.polarity) > enforcementRank(r.enforcement, r.polarity));
      });
      if (overriddenByCovering) return false;
      return !carveOuts.some((other) =>
        r.polarity === 'forbid' && rulesOverlapAction(r, other) && compareOccurredAt(other.occurredAt, r.occurredAt) > 0
      );
    });
  } else {
    surviving = inTime.filter((r) => !inTime.some((other) => {
      if (other === r || !rulesOverlapAction(r, other)) return false;
      if (other.appliesTo === r.appliesTo) return compareRulePrecedence(other, r) > 0;
      if (other.appliesTo !== 'global') return false;
      const cmp = compareOccurredAt(other.occurredAt, r.occurredAt);
      if (!other.excludedScopes.includes(r.appliesTo)) {
        return (cmp > 0 && enforcementRank(other.enforcement, other.polarity) !== enforcementRank(r.enforcement, r.polarity))
          || (cmp === 0 && enforcementRank(other.enforcement, other.polarity) > enforcementRank(r.enforcement, r.polarity));
      }
      return cmp > 0 && other.polarity === 'forbid' && r.polarity === 'forbid';
    }));
  }

  return surviving.sort((a, b) => compareOccurredAt(b.occurredAt, a.occurredAt) || b.seq - a.seq);
}

export interface StatementCheckInput {
  scope: string;
  targets: readonly string[];
  occurredAt: string;
  seq: number;
  text: string;
}

export interface StatementSuppressionOpts {
  queryWorkScope?: string;
  asOf?: string;
  knownAt?: string;
  triggeredIds?: Set<string>;
}

function resolveCheckScopes(stmt: StatementCheckInput, queryWorkScope?: string): string[] {
  if (queryWorkScope) {
    const hitsScope = stmt.targets.includes(queryWorkScope)
      || stmt.targets.includes('global')
      || stmt.scope === queryWorkScope
      || stmt.scope === 'global'
      || stmt.scope === 'main';
    return hitsScope ? [queryWorkScope] : [];
  }
  const concrete = stmt.targets.filter((t) => t !== 'main');
  return concrete.length > 0 ? concrete : [stmt.scope || 'global'];
}

export function isStatementSuppressedByRules(
  rules: readonly PolicyRule[],
  stmt: StatementCheckInput,
  opts: StatementSuppressionOpts = {},
): boolean {
  if (!isPermissiveStatement(stmt.text)) return false;
  const checkScopes = resolveCheckScopes(stmt, opts.queryWorkScope);
  if (checkScopes.length === 0) return false;

  const stmtAction = {
    actionCategory: classifyActionCategory(stmt.text),
    tokens: extractTopicTokens(stmt.text),
  };
  const inTime = filterRulesByTime(rules, opts.asOf, opts.knownAt);
  const winningIds: string[] = [];

  for (const scope of checkScopes) {
    const effective = resolveEffectiveRules(inTime, { targetScope: scope });
    const candidates = effective.filter((r) => {
      if (!rulesOverlapAction(r, stmtAction)) return false;
      const cmp = compareOccurredAt(r.occurredAt, stmt.occurredAt);
      return cmp > 0 || (cmp === 0 && (r.polarity === 'forbid' || r.seq > stmt.seq));
    });
    let winner: PolicyRule | undefined;
    for (const cand of candidates) {
      if (!winner || compareRulePrecedence(cand, winner) > 0) winner = cand;
    }
    if (!winner || winner.polarity !== 'forbid') return false;
    winningIds.push(winner.id);
  }

  if (opts.triggeredIds) {
    for (const id of winningIds) opts.triggeredIds.add(id);
  }
  return true;
}
