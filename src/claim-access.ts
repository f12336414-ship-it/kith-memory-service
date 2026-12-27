import type { DatabaseSync } from 'node:sqlite';
import {
  type ClaimAccessSource,
  deriveClaimAccess,
  maxSensitivity,
  normalizeCompartment,
  normalizeSensitivity,
  reconcileClaimAccess,
  type Sensitivity,
} from './sensitivity.js';
import type { MemoryRecord } from './types.js';

export function resolveClaimAccessInTx(
  db: DatabaseSync,
  ownerId: string,
  sourceEventIds: readonly string[],
  artifactIds: readonly string[],
  requestedAppliesTo: string,
  requestedSensitivity: Sensitivity | undefined,
  existingClaim?: Pick<MemoryRecord, 'appliesTo' | 'sensitivity'>
): { appliesTo: string; sensitivity: Sensitivity } {
  const sources: ClaimAccessSource[] = [];
  if (existingClaim) {
    sources.push({
      sensitivity: normalizeSensitivity(existingClaim.sensitivity),
      compartment: normalizeCompartment(existingClaim.appliesTo),
    });
  }
  const evStmt = db.prepare(
    `SELECT e.sensitivity, c.work_id FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.event_id = ?`
  );
  for (const eid of sourceEventIds) {
    const row = evStmt.get(ownerId, eid) as { sensitivity?: unknown; work_id?: string | null } | undefined;
    if (!row) continue;
    sources.push({
      sensitivity: normalizeSensitivity(row.sensitivity),
      compartment: normalizeCompartment(row.work_id),
    });
  }
  const artStmt = db.prepare('SELECT sensitivity FROM artifacts WHERE owner_id = ? AND artifact_id = ?');
  const linkedStmt = db.prepare(
    `SELECT e.sensitivity, c.work_id FROM relations r
     JOIN events e ON r.from_kind = 'event' AND e.event_id = r.from_id
     LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE r.owner_id = ? AND r.to_kind = 'artifact' AND r.to_id = ?`
  );
  let unlinkedArtFloor: Sensitivity | null = null;
  for (const aid of artifactIds) {
    const art = artStmt.get(ownerId, aid) as { sensitivity?: unknown } | undefined;
    if (!art) continue;
    const artSens = normalizeSensitivity(art.sensitivity);
    const linked = linkedStmt.all(ownerId, aid) as Array<{ sensitivity?: unknown; work_id?: string | null }>;
    if (linked.length > 0) {
      for (const l of linked) {
        sources.push({
          sensitivity: maxSensitivity(artSens, normalizeSensitivity(l.sensitivity)),
          compartment: normalizeCompartment(l.work_id),
        });
      }
    } else {
      unlinkedArtFloor = unlinkedArtFloor ? maxSensitivity(unlinkedArtFloor, artSens) : artSens;
    }
  }
  if (unlinkedArtFloor) {
    if (sources.length === 0) {
      sources.push({ sensitivity: unlinkedArtFloor, compartment: null });
    } else {
      sources[0] = { ...sources[0], sensitivity: maxSensitivity(sources[0].sensitivity, unlinkedArtFloor) };
    }
  }
  if (sources.length === 0) {
    return {
      appliesTo: requestedAppliesTo || 'global',
      sensitivity: requestedSensitivity ?? 'private',
    };
  }
  const derived = deriveClaimAccess(sources);
  const reconciled = reconcileClaimAccess(derived, requestedAppliesTo, requestedSensitivity);
  return { appliesTo: reconciled.appliesTo, sensitivity: reconciled.sensitivity };
}
