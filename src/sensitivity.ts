export type Sensitivity = 'public' | 'private' | 'sensitive';
export type SensitivityRole =
  | 'sync-writer'
  | 'supervisor-reader'
  | 'work-scoped-reader'
  | 'harness-client'
  | 'mutator'
  | 'admin';

export const SENSITIVITY_LEVELS: ReadonlySet<string> = new Set<Sensitivity>(['public', 'private', 'sensitive']);
export const ALL_SENSITIVITIES: readonly Sensitivity[] = Object.freeze(['public', 'private', 'sensitive']);

const SENSITIVITY_RANK: Readonly<Record<Sensitivity, number>> = {
  public: 0,
  private: 1,
  sensitive: 2,
};

export interface ClaimAccessSource {
  sensitivity: Sensitivity;
  compartment: string | null;
}

export interface ClaimAccess {
  compartment: string | null;
  sensitivity: Sensitivity;
}

export interface RoleSensitivityCeiling {
  hardCeiling: readonly Sensitivity[];
  defaultAllowed: readonly Sensitivity[];
}

export function parseSensitivityInput(raw: unknown): { ok: true; value: Sensitivity | undefined } | { ok: false } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (raw === 'public' || raw === 'private' || raw === 'sensitive') return { ok: true, value: raw };
  if (raw === 'work') return { ok: true, value: 'private' };
  return { ok: false };
}

export function normalizeSensitivity(raw: unknown): Sensitivity {
  if (raw === 'public' || raw === 'private' || raw === 'sensitive') return raw;
  if (raw === 'work') return 'private';
  return 'private';
}

export function normalizeSensitivityList(values: readonly string[] | undefined): Sensitivity[] | undefined {
  if (values === undefined) return undefined;
  const out: Sensitivity[] = [];
  for (const v of values) {
    const parsed = parseSensitivityInput(v);
    if (parsed.ok && parsed.value && !out.includes(parsed.value)) {
      out.push(parsed.value);
    }
  }
  return out;
}

export function sensitivityRank(s: Sensitivity | 'work' | null | undefined): number {
  return SENSITIVITY_RANK[normalizeSensitivity(s)];
}

export function maxSensitivity(...values: ReadonlyArray<Sensitivity | null | undefined>): Sensitivity {
  let best: Sensitivity | null = null;
  for (const v of values) {
    if (!v) continue;
    const norm = normalizeSensitivity(v);
    if (best === null || SENSITIVITY_RANK[norm] > SENSITIVITY_RANK[best]) {
      best = norm;
    }
  }
  return best ?? 'private';
}

export function normalizeCompartment(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === 'main' || trimmed === 'global') return null;
  return trimmed;
}

export function compartmentToAppliesTo(compartment: string | null): string {
  return compartment ?? 'global';
}

export function deriveClaimAccess(sources: ReadonlyArray<ClaimAccessSource>): ClaimAccess {
  if (sources.length === 0) {
    return { compartment: null, sensitivity: 'private' };
  }
  let best: Sensitivity = 'public';
  const compartments = new Set<string | null>();
  for (const src of sources) {
    const s = normalizeSensitivity(src.sensitivity);
    if (SENSITIVITY_RANK[s] > SENSITIVITY_RANK[best]) best = s;
    compartments.add(normalizeCompartment(src.compartment));
  }
  if (compartments.size === 1) {
    const [only] = compartments;
    return { compartment: only, sensitivity: best };
  }
  // Cross-compartment invariant: Visible(Derived) ⊆ ⋂ Visible(Sources).
  // Never widen A:public + B:public (or null + A) into null:public.
  return {
    compartment: null,
    sensitivity: maxSensitivity(best, 'private'),
  };
}

export function reconcileClaimAccess(
  derived: ClaimAccess,
  requestedAppliesTo: string | null | undefined,
  requestedSensitivity?: Sensitivity | 'work' | null
): { appliesTo: string; compartment: string | null; sensitivity: Sensitivity } {
  const reqSens = requestedSensitivity ? normalizeSensitivity(requestedSensitivity) : undefined;
  const baseSens = reqSens ? maxSensitivity(derived.sensitivity, reqSens) : derived.sensitivity;
  const reqComp = normalizeCompartment(requestedAppliesTo);
  const rawAppliesTo = typeof requestedAppliesTo === 'string' && requestedAppliesTo.trim()
    ? requestedAppliesTo.trim()
    : 'global';

  if (derived.compartment === null) {
    if (derived.sensitivity === 'public' && reqComp !== null) {
      return { appliesTo: reqComp, compartment: reqComp, sensitivity: baseSens };
    }
    if (reqComp !== null && baseSens === 'private') {
      return { appliesTo: 'global', compartment: null, sensitivity: 'private' };
    }
    const appliesTo = reqComp === null ? rawAppliesTo : 'global';
    return { appliesTo, compartment: null, sensitivity: baseSens };
  }

  const c = derived.compartment;
  if (reqComp === c || reqComp === null) {
    return { appliesTo: c, compartment: c, sensitivity: baseSens };
  }
  return {
    appliesTo: 'global',
    compartment: null,
    sensitivity: maxSensitivity(baseSens, 'private'),
  };
}

export function roleSensitivityCeiling(role: SensitivityRole | string): RoleSensitivityCeiling {
  if (role === 'work-scoped-reader') {
    return {
      hardCeiling: ['public', 'private'],
      defaultAllowed: ['public', 'private'],
    };
  }
  if (role === 'supervisor-reader' || role === 'harness-client') {
    return {
      hardCeiling: ['public', 'private', 'sensitive'],
      defaultAllowed: ['public', 'private'],
    };
  }
  if (role === 'admin' || role === 'mutator' || role === 'sync-writer') {
    return {
      hardCeiling: ['public', 'private', 'sensitive'],
      defaultAllowed: ['public', 'private', 'sensitive'],
    };
  }
  return {
    hardCeiling: ['public'],
    defaultAllowed: ['public'],
  };
}

export function effectiveAllowedSensitivities(
  role: SensitivityRole | string,
  allowedSensitivities?: readonly string[]
): Sensitivity[] {
  const { hardCeiling, defaultAllowed } = roleSensitivityCeiling(role);
  if (allowedSensitivities === undefined) {
    return [...defaultAllowed];
  }
  const normalized = normalizeSensitivityList(allowedSensitivities) ?? [];
  return normalized.filter((s) => hardCeiling.includes(s));
}

export function isPrivilegedSensitivityRole(role: SensitivityRole | string): boolean {
  return (
    role === 'supervisor-reader'
    || role === 'harness-client'
    || role === 'admin'
    || role === 'mutator'
  );
}

export function canRoleReadAccess(
  role: SensitivityRole | string,
  authWorkId: string | undefined | null,
  allowedSensitivities: readonly string[] | undefined,
  restrictedNoPrivate: boolean | undefined,
  recordScope: string | undefined | null,
  recordSensitivity: string | undefined | null
): boolean {
  if (restrictedNoPrivate) return false;
  const eff = effectiveAllowedSensitivities(role, allowedSensitivities);
  const sens = normalizeSensitivity(recordSensitivity);
  if (!eff.includes(sens)) return false;
  if (isPrivilegedSensitivityRole(role)) return true;
  if (role !== 'work-scoped-reader') return false;
  const recComp = normalizeCompartment(recordScope);
  if (recComp === null) {
    return sens === 'public';
  }
  const callerComp = normalizeCompartment(authWorkId);
  return Boolean(callerComp && callerComp === recComp);
}
