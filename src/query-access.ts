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
  return canRoleReadAccess(auth.role, auth.workId, auth.allowedSensitivities, auth.restrictedNoPrivate, scope, sensitivity);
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
  return canRoleReadAccess(auth.role, auth.workId, auth.allowedSensitivities, auth.restrictedNoPrivate, m.appliesTo, m.sensitivity);
}

export function canReadEventRecord(auth: AuthContext, ev: EventRecord): boolean {
  return canReadEvent(auth, ev.eventId, ev.context?.workId, ev.sensitivity);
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
  if (isPrivilegedReader(auth)) return true;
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
  const callerSens = getEffectiveSensitivities(auth);
  const sidecarSens = normalizeSensitivityList(sidecarEgressPolicy?.allowedSensitivities) ?? [...ALL_SENSITIVITIES];
  if (sidecarSens.every((s) => callerSens.includes(s))) return true;
  // Explicit allowlist narrowing always skips sidecar.reflect (fail closed).
  if (auth.allowedSensitivities?.length) return false;
  // For default privileged roles (e.g. supervisor-reader without explicit 'sensitive' grant),
  // block sidecar.reflect whenever the owner has any live record outside callerSens.
  if (callerSens.length === 0) return false;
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
