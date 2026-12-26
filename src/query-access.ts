import type { MemoryCoreStore } from './store.js';
import type { AuthContext, EventRecord, MemoryRecord, Sensitivity } from './types.js';

export function isPrivilegedReader(auth: AuthContext): boolean {
  return (
    auth.role === 'supervisor-reader' ||
    auth.role === 'harness-client' ||
    auth.role === 'admin' ||
    auth.role === 'mutator'
  );
}

export function canReadSensitivity(
  auth: AuthContext,
  sensitivity: Sensitivity | undefined | null
): boolean {
  if (!auth.allowedSensitivities || auth.allowedSensitivities.length === 0) return true;
  return auth.allowedSensitivities.includes(sensitivity ?? 'private');
}

export function canReadWork(auth: AuthContext, scope: string | undefined | null): boolean {
  if (auth.restrictedNoPrivate) return false;
  if (isPrivilegedReader(auth)) return true;
  if (!scope || scope === 'main') return false;
  return scope === 'global' || Boolean(auth.workId && scope === auth.workId);
}

export function canReadEvent(
  auth: AuthContext,
  eventId: string,
  workId: string | undefined | null
): boolean {
  return !auth.restrictedNoPrivate && (Boolean(auth.grantedEventIds?.includes(eventId)) || canReadWork(auth, workId));
}

export function canReadMemoryRecord(auth: AuthContext, m: MemoryRecord): boolean {
  return canReadWork(auth, m.appliesTo) && canReadSensitivity(auth, m.sensitivity);
}

export function canReadEventRecord(auth: AuthContext, ev: EventRecord): boolean {
  return canReadEvent(auth, ev.eventId, ev.context?.workId) && canReadSensitivity(auth, ev.sensitivity);
}

export function canReadArtifact(
  auth: AuthContext,
  artifactId: string,
  ownerId: string,
  store: MemoryCoreStore,
  artifactSensitivity?: Sensitivity | null
): boolean {
  if (auth.restrictedNoPrivate) return false;
  if (artifactSensitivity !== undefined && !canReadSensitivity(auth, artifactSensitivity)) return false;
  if (isPrivilegedReader(auth) && !auth.allowedSensitivities?.length) return true;
  if (auth.grantedArtifactIds?.includes(artifactId) && !auth.allowedSensitivities?.length) return true;
  const linked = store.db.prepare(
    `SELECT e.event_id, e.sensitivity, c.work_id FROM relations r
     JOIN events e ON r.from_kind = 'event' AND e.event_id = r.from_id AND e.deleted_at IS NULL
     LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE r.owner_id = ? AND r.to_kind = 'artifact' AND r.to_id = ?`
  ).all(ownerId, artifactId) as Array<{ event_id: string; sensitivity: Sensitivity | null; work_id: string | null }>;
  if (auth.allowedSensitivities?.length && linked.length > 0 && !linked.every((l) => canReadSensitivity(auth, l.sensitivity))) {
    return false;
  }
  if (isPrivilegedReader(auth)) return true;
  if (auth.grantedArtifactIds?.includes(artifactId)) return true;
  return linked.some((l) => canReadEvent(auth, l.event_id, l.work_id) && canReadSensitivity(auth, l.sensitivity));
}
