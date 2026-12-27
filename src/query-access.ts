import type { EngineEgressPolicy } from './egress-policy.js';
import {
  ALL_SENSITIVITIES,
  canRoleReadAccess,
  effectiveAllowedSensitivities,
  isPrivilegedSensitivityRole,
  normalizeCompartment,
  normalizeSensitivity,
  normalizeSensitivityList,
  type Sensitivity,
} from './sensitivity.js';
import type { MemoryCoreStore } from './store.js';
import type { AuthContext, EventRecord, MemoryRecord } from './types.js';

export function isPrivilegedReader(auth: AuthContext): boolean {
  return isPrivilegedSensitivityRole(auth.role);
}

export function getEffectiveSensitivities(auth: AuthContext): Sensitivity[] {
  return effectiveAllowedSensitivities(auth.role, auth.allowedSensitivities);
}

export function canReadSensitivity(
  auth: AuthContext,
  sensitivity: Sensitivity | 'work' | undefined | null
): boolean {
  return getEffectiveSensitivities(auth).includes(normalizeSensitivity(sensitivity));
}

export function canReadWork(auth: AuthContext, scope: string | undefined | null, sensitivity: Sensitivity = 'private'): boolean {
  if (auth.restrictedNoPrivate) return false;
  const scopes = auth.grant?.allowedScopes;
  if (!scopes || scopes.includes('*')) {
    return canRoleReadAccess(auth.role, auth.workId, auth.allowedSensitivities, auth.restrictedNoPrivate, scope, sensitivity);
  }
  const sens = normalizeSensitivity(sensitivity);
  if (!getEffectiveSensitivities(auth).includes(sens)) return false;
  const recComp = normalizeCompartment(scope);
  if (recComp === null) {
    if (isPrivilegedReader(auth) && (scopes.includes('global') || scopes.includes('main'))) return true;
    return sens === 'public';
  }
  return scopes.includes(recComp);
}

export function canReadEvent(
  auth: AuthContext,
  eventId: string,
  workId: string | undefined | null,
  sensitivity: Sensitivity = 'private'
): boolean {
  if (auth.restrictedNoPrivate) return false;
  if (!canReadSensitivity(auth, sensitivity)) return false;
  if (auth.grantedEventIds?.includes(eventId)) return true;
  return canReadWork(auth, workId, sensitivity);
}

export function canReadMemoryRecord(auth: AuthContext, m: Pick<MemoryRecord, 'appliesTo' | 'sensitivity'>): boolean {
  return canReadWork(auth, m.appliesTo, m.sensitivity);
}

export function canReadEventRecord(auth: AuthContext, ev: EventRecord): boolean {
  return canReadEvent(auth, ev.eventId, ev.context?.workId, ev.sensitivity);
}

export function buildMemoryScopeClause(auth: AuthContext, workHint?: string): { sql: string; params: string[] } {
  const hintComp = normalizeCompartment(workHint);
  const scopes = auth.grant?.allowedScopes;
  if (scopes && !scopes.includes('*')) {
    const allowedComps = [...new Set(scopes.map(normalizeCompartment).filter((c): c is string => c !== null))];
    const allowGlobalPriv = isPrivilegedReader(auth) && (scopes.includes('global') || scopes.includes('main'));
    const globalSql = allowGlobalPriv
      ? "m.applies_to IN ('global', 'main')"
      : "(m.applies_to IN ('global', 'main') AND m.sensitivity = 'public')";
    if (workHint) {
      if (hintComp === null) return { sql: `AND ${globalSql}`, params: [] };
      if (allowedComps.includes(hintComp)) return { sql: `AND (${globalSql} OR m.applies_to = ?)`, params: [hintComp] };
      return { sql: `AND ${globalSql}`, params: [] };
    }
    if (allowedComps.length > 0) {
      const ph = allowedComps.map(() => '?').join(', ');
      return { sql: `AND (${globalSql} OR m.applies_to IN (${ph}))`, params: allowedComps };
    }
    return { sql: `AND ${globalSql}`, params: [] };
  }
  if (isPrivilegedReader(auth)) {
    if (!workHint) return { sql: '', params: [] };
    if (hintComp === null) return { sql: "AND m.applies_to IN ('global', 'main')", params: [] };
    return { sql: "AND m.applies_to IN ('global', 'main', ?)", params: [hintComp] };
  }
  const authComp = normalizeCompartment(auth.workId);
  const publicGlobal = "(m.applies_to IN ('global', 'main') AND m.sensitivity = 'public')";
  if (authComp && (!workHint || hintComp === authComp)) {
    return { sql: `AND (${publicGlobal} OR m.applies_to = ?)`, params: [authComp] };
  }
  return { sql: `AND ${publicGlobal}`, params: [] };
}

export function buildEventScopeClause(auth: AuthContext, workHint?: string): { sql: string; params: string[] } {
  let baseSql = '';
  const baseParams: string[] = [];
  const hintComp = normalizeCompartment(workHint);
  const publicNull = "((c.work_id IS NULL OR c.work_id IN ('', 'main', 'global')) AND e.sensitivity = 'public')";
  const scopes = auth.grant?.allowedScopes;

  if (scopes && !scopes.includes('*')) {
    const allowedComps = [...new Set(scopes.map(normalizeCompartment).filter((c): c is string => c !== null))];
    const allowGlobalPriv = isPrivilegedReader(auth) && (scopes.includes('global') || scopes.includes('main'));
    const globalSql = allowGlobalPriv ? "(c.work_id IS NULL OR c.work_id IN ('', 'main', 'global'))" : publicNull;
    if (workHint) {
      if (hintComp === null) baseSql = globalSql;
      else if (allowedComps.includes(hintComp)) { baseSql = 'c.work_id = ?'; baseParams.push(hintComp); }
      else baseSql = '0';
    } else if (allowedComps.length > 0) {
      const ph = allowedComps.map(() => '?').join(', ');
      baseSql = `(${globalSql} OR c.work_id IN (${ph}))`;
      baseParams.push(...allowedComps);
    } else {
      baseSql = globalSql;
    }
  } else if (isPrivilegedReader(auth)) {
    if (workHint) {
      baseSql = hintComp === null ? "(c.work_id IS NULL OR c.work_id IN ('', 'main', 'global'))" : 'c.work_id = ?';
      if (hintComp !== null) baseParams.push(hintComp);
    } else {
      return { sql: '', params: [] };
    }
  } else {
    const authComp = normalizeCompartment(auth.workId);
    if (workHint) {
      if (hintComp === null) baseSql = publicNull;
      else if (authComp && hintComp === authComp) { baseSql = 'c.work_id = ?'; baseParams.push(authComp); }
      else baseSql = '0';
    } else if (authComp) {
      baseSql = `(${publicNull} OR c.work_id = ?)`;
      baseParams.push(authComp);
    } else {
      baseSql = publicNull;
    }
  }

  const granted = [...new Set((auth.grantedEventIds ?? []).filter((id) => typeof id === 'string' && id.length > 0))];
  if (granted.length === 0) return { sql: `AND (${baseSql})`, params: baseParams };
  const placeholders = granted.map(() => '?').join(', ');
  if (baseSql === '0') return { sql: `AND e.event_id IN (${placeholders})`, params: granted };
  return { sql: `AND (${baseSql} OR e.event_id IN (${placeholders}))`, params: [...baseParams, ...granted] };
}

export function canReadArtifact(
  auth: AuthContext,
  artifactId: string,
  ownerId: string,
  store: MemoryCoreStore,
  artifactSensitivity?: Sensitivity | 'work' | null
): boolean {
  if (auth.restrictedNoPrivate) return false;
  const eff = getEffectiveSensitivities(auth);
  if (eff.length === 0) return false;
  const artSens = artifactSensitivity !== undefined ? normalizeSensitivity(artifactSensitivity) : undefined;
  if (artSens !== undefined && !eff.includes(artSens)) return false;
  const linked = store.db.prepare(
    `SELECT e.event_id, e.sensitivity, c.work_id FROM relations r
     JOIN events e ON r.from_kind = 'event' AND e.event_id = r.from_id AND e.deleted_at IS NULL
     LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE r.owner_id = ? AND r.to_kind = 'artifact' AND r.to_id = ?`
  ).all(ownerId, artifactId) as Array<{ event_id: string; sensitivity: string | null; work_id: string | null }>;
  if (linked.length > 0 && !linked.every((l) => eff.includes(normalizeSensitivity(l.sensitivity)))) {
    return false;
  }
  const hasScopedGrant = Boolean(auth.grant && !auth.grant.allowedScopes.includes('*'));
  if (isPrivilegedReader(auth) && !hasScopedGrant) return true;
  if (auth.grantedArtifactIds?.includes(artifactId)) return true;
  if (linked.length === 0) {
    return artSens === 'public' && eff.includes('public');
  }
  return linked.some((l) => canReadEvent(auth, l.event_id, l.work_id, normalizeSensitivity(l.sensitivity)));
}

export function canUseSidecarReflect(
  store: MemoryCoreStore,
  auth: AuthContext,
  sidecarEgressPolicy?: EngineEgressPolicy
): boolean {
  if (auth.restrictedNoPrivate || !isPrivilegedReader(auth)) return false;
  if (auth.grant && !auth.grant.allowedScopes.includes('*')) return false;
  const callerSens = getEffectiveSensitivities(auth);
  if (callerSens.length === 0) return false;
  const sidecarSens = normalizeSensitivityList(sidecarEgressPolicy?.allowedSensitivities) ?? [...ALL_SENSITIVITIES];
  if (sidecarSens.every((s) => callerSens.includes(s))) return true;
  if (auth.allowedSensitivities !== undefined) return false;
  const ph = callerSens.map(() => '?').join(', ');
  const hasEv = store.db.prepare(
    `SELECT 1 FROM events WHERE owner_id = ? AND deleted_at IS NULL AND sensitivity NOT IN (${ph}) LIMIT 1`
  ).get(auth.ownerId, ...callerSens);
  if (hasEv) return false;
  const hasMem = store.db.prepare(
    `SELECT 1 FROM memories WHERE owner_id = ? AND status IN ('active', 'superseded') AND sensitivity NOT IN (${ph}) LIMIT 1`
  ).get(auth.ownerId, ...callerSens);
  return !hasMem;
}

export function sameCompartmentOrGlobal(workHint: string | undefined, scope: string | undefined | null): boolean {
  if (!workHint) return true;
  const hintComp = normalizeCompartment(workHint);
  const recComp = normalizeCompartment(scope);
  return recComp === null || recComp === hintComp;
}
