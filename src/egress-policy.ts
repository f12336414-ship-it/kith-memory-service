import { normalizeSensitivity, normalizeSensitivityList, type Sensitivity } from './sensitivity.js';

export interface EngineEgressPolicy {
  trustZone: 'local' | 'cloud';
  allowedSensitivities: Sensitivity[];
  allowedScopes?: string[];
  denyDeleted: true;
}

export interface EgressItem {
  sensitivity?: Sensitivity | 'work';
  scope?: string | null;
  deleted?: boolean;
}

export interface EgressDecision {
  allowed: boolean;
  reason?: string;
}

export const DEFAULT_LOCAL_EGRESS_POLICY: EngineEgressPolicy = Object.freeze({
  trustZone: 'local',
  allowedSensitivities: Object.freeze(['public', 'private', 'sensitive']) as unknown as Sensitivity[],
  denyDeleted: true,
});

export const DEFAULT_CLOUD_EGRESS_POLICY: EngineEgressPolicy = Object.freeze({
  trustZone: 'cloud',
  allowedSensitivities: Object.freeze(['public']) as unknown as Sensitivity[],
  denyDeleted: true,
});

export function evaluateEgress(policy: EngineEgressPolicy, item: EgressItem): EgressDecision {
  if (item.deleted === true && policy.denyDeleted) {
    return { allowed: false, reason: 'deleted' };
  }
  const sensitivity: Sensitivity = normalizeSensitivity(item.sensitivity);
  const allowed = normalizeSensitivityList(policy.allowedSensitivities) ?? [];
  if (!allowed.includes(sensitivity)) {
    return { allowed: false, reason: `sensitivity_${sensitivity}_denied_${policy.trustZone}` };
  }
  if (policy.allowedScopes !== undefined) {
    if (!item.scope || !policy.allowedScopes.includes(item.scope)) {
      return { allowed: false, reason: `scope_${item.scope ?? 'none'}_denied` };
    }
  }
  return { allowed: true };
}
