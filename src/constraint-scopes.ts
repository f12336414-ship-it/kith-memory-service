import type { DatabaseSync } from 'node:sqlite';
import {
  isGlobalScopeStatement, isPermissiveStatement, isRestrictiveDirective,
  PLATFORM_ALIASES, splitExclusionClause, textMentionsAlias,
} from './directives.js';

const GENERIC_SCOPE_TOKENS = new Set([
  'work', 'ws', 'ops', 'default', 'main', 'global', 'project', 'task',
  '内容', '运营', '热点', '雷达', '管理', '助手',
]);

export function extractConstraintSummary(body: string, polarity: 'forbid' | 'allow'): string {
  const { excludedText } = splitExclusionClause(body);
  const clauses = body.split(/[，,。；;！!\r\n]+/).map((c) => c.trim()).filter(Boolean);
  const matcher = polarity === 'forbid' ? isRestrictiveDirective : isPermissiveStatement;
  const matched = clauses.filter((c) => matcher(c));
  let text = (matched.length > 0 ? matched.join('；') : body.trim()).replace(/\s+/g, ' ');
  if (excludedText && !text.includes(excludedText)) text = `除了 ${excludedText}，${text}`;
  return text.slice(0, 160);
}

function scopeTokensFor(workId: string, alias?: string | null, title?: string | null): string[] {
  const raw = [workId, alias ?? '', title ?? ''].join(' ').toLowerCase();
  const parts = raw.split(/[:_\-\s/]+/).map((p) => p.trim());
  const out = new Set<string>();
  for (const p of parts) {
    if (!p || GENERIC_SCOPE_TOKENS.has(p)) continue;
    if (p.length >= 2 || p === 'x') out.add(p);
  }
  return [...out];
}

export type CandidateWorksMap = Map<string, { alias?: string | null; title?: string | null }>;

export function loadCandidateWorks(db: DatabaseSync, ownerId: string): CandidateWorksMap {
  const candidates: CandidateWorksMap = new Map();
  const addWork = (wid: unknown, alias?: unknown, title?: unknown) => {
    const id = typeof wid === 'string' ? wid.trim() : '';
    if (!id || id === 'main' || id === 'global') return;
    if (!candidates.has(id)) {
      candidates.set(id, { alias: typeof alias === 'string' ? alias : null, title: typeof title === 'string' ? title : null });
    }
  };
  for (const r of db.prepare('SELECT work_id, alias, title FROM works WHERE owner_id = ?').all(ownerId) as Array<Record<string, unknown>>) {
    addWork(r.work_id, r.alias, r.title);
  }
  for (const r of db.prepare('SELECT DISTINCT work_id, origin_scope FROM event_context WHERE owner_id = ?').all(ownerId) as Array<Record<string, unknown>>) {
    addWork(r.work_id, r.origin_scope, null);
  }
  for (const r of db.prepare('SELECT DISTINCT applies_to FROM memories WHERE owner_id = ?').all(ownerId) as Array<Record<string, unknown>>) {
    addWork(r.applies_to, null, null);
  }
  return candidates;
}

function matchScopesInText(
  fragment: string,
  candidates: Map<string, { alias?: string | null; title?: string | null }>
): string[] {
  const matched = new Set<string>();
  const matchedPlatforms = new Set<string>();
  for (const [wid, meta] of candidates) {
    const tokens = scopeTokensFor(wid, meta.alias, meta.title);
    const hitDirect = tokens.some((tok) => textMentionsAlias(fragment, tok));
    const hitPlatform = Object.entries(PLATFORM_ALIASES).some(([plat, aliases]) => {
      if (!tokens.includes(plat)) return false;
      const mentioned = aliases.some((a) => textMentionsAlias(fragment, a));
      if (mentioned) matchedPlatforms.add(plat);
      return mentioned;
    });
    if (hitDirect || hitPlatform) matched.add(wid);
  }
  for (const [plat, aliases] of Object.entries(PLATFORM_ALIASES)) {
    if (matchedPlatforms.has(plat) || plat === 'email') continue;
    if (aliases.some((a) => textMentionsAlias(fragment, a))) matched.add(`ws:${plat}-ops`);
  }
  return [...matched];
}

export function resolveDirectiveTargets(
  db: DatabaseSync,
  ownerId: string,
  originWorkId: string | undefined | null,
  body: string,
  preloadedWorks?: CandidateWorksMap
): { targets: string[]; excludedScopes: string[] } {
  const origin = originWorkId?.trim();
  const candidates = preloadedWorks ?? loadCandidateWorks(db, ownerId);
  const { excludedText, mainText } = splitExclusionClause(body);
  const excludedScopes = excludedText ? matchScopesInText(excludedText, candidates) : [];
  const excludedSet = new Set(excludedScopes);

  const explicitInMain = matchScopesInText(mainText, candidates).filter((s) => !excludedSet.has(s));
  if (excludedScopes.length > 0) {
    return {
      targets: explicitInMain.length > 0 && !isGlobalScopeStatement(mainText) && !/其他|其余/.test(mainText)
        ? explicitInMain : ['global'],
      excludedScopes,
    };
  }
  if (isGlobalScopeStatement(mainText)) return { targets: ['global'], excludedScopes: [] };
  if (explicitInMain.length > 0) return { targets: explicitInMain, excludedScopes: [] };
  if (origin && origin !== 'main' && origin !== 'global') return { targets: [origin], excludedScopes: [] };
  return { targets: ['global'], excludedScopes: [] };
}

export function resolveTargetScopesForDirective(
  db: DatabaseSync,
  ownerId: string,
  originWorkId: string | undefined | null,
  body: string
): string[] {
  return resolveDirectiveTargets(db, ownerId, originWorkId, body).targets;
}
