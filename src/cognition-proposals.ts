import { randomUUID } from 'node:crypto';
import type { ExtractedMemoryCandidate } from './cognition-types.js';
import { isNonUserOrNoteEvent, isTrustedReceiptEvent } from './provenance-policy.js';
import { deriveClaimAccess, normalizeCompartment, reconcileClaimAccess } from './sensitivity.js';
import type { MemoryCoreStore } from './store.js';
import type { EventRecord, MemoryBasis } from './types.js';

export function parseMetadataCandidates(ev: EventRecord): ExtractedMemoryCandidate[] {
  const raw = ev.metadata?.extractedMemories;
  if (!Array.isArray(raw)) return [];
  const nonUserOrNote = isNonUserOrNoteEvent(ev);
  const trustedReceiptEv = isTrustedReceiptEvent(ev);
  const out: ExtractedMemoryCandidate[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const kind = String(r.kind ?? '');
    if (!['rule', 'schedule', 'decision', 'preference', 'fact', 'viewpoint', 'goal'].includes(kind)) continue;
    if (typeof r.subjectKey !== 'string' || typeof r.subject !== 'string' || typeof r.value !== 'string') continue;
    const appliesTo = typeof r.appliesTo === 'string' && r.appliesTo.trim()
      ? r.appliesTo.trim()
      : (ev.context?.workId && ev.context.workId !== 'main' ? ev.context.workId : 'global');
    let basis: MemoryBasis;
    let proposalStatus: ExtractedMemoryCandidate['proposalStatus'];
    let proposalReason: string | undefined;
    let trustedReceipt = false;
    if (nonUserOrNote) {
      if (trustedReceiptEv && r.basis === 'verified_receipt') {
        basis = 'verified_receipt';
        trustedReceipt = true;
      } else {
        basis = 'model_inferred';
        proposalStatus = 'shadow';
        proposalReason = 'assistant_note_proposal_only';
      }
    } else if (r.basis === 'verified_receipt') {
      basis = trustedReceiptEv ? 'verified_receipt' : 'model_inferred';
      trustedReceipt = trustedReceiptEv;
    } else if (r.basis === 'model_inferred') {
      basis = 'model_inferred';
    } else {
      basis = 'user_explicit';
    }
    out.push({
      kind: kind as ExtractedMemoryCandidate['kind'],
      subjectKey: r.subjectKey.trim(),
      subject: r.subject.trim().slice(0, 120),
      value: r.value.trim().slice(0, 500),
      appliesTo,
      basis,
      generatorVersion: typeof r.generatorVersion === 'string' ? r.generatorVersion : 'metadata-v1',
      validFrom: typeof r.validFrom === 'string' ? r.validFrom : ev.occurredAt,
      ...(!nonUserOrNote && r.operation === 'withdraw' ? { operation: 'withdraw' } : {}),
      ...(trustedReceipt ? { trustedReceipt: true } : {}),
      ...(proposalStatus ? { proposalStatus, proposalReason, metadata: { verificationStatus: 'shadow' } } : {}),
    });
  }
  return out;
}

export function insertCognitionProposal(
  store: MemoryCoreStore,
  ownerId: string,
  event: EventRecord,
  cand: ExtractedMemoryCandidate,
  status: 'shadow' | 'shadow_conflict' | 'rejected',
  reason: string | null,
  conflictMemoryId: string | null,
  nowIso: string
): string {
  const proposalId = `prop_${randomUUID()}`;
  const derived = deriveClaimAccess([{
    sensitivity: event.sensitivity,
    compartment: normalizeCompartment(event.context?.workId),
  }]);
  const reconciled = reconcileClaimAccess(derived, cand.appliesTo, cand.sensitivity);
  store.db.prepare(
    `INSERT INTO cognition_proposals (proposal_id, owner_id, source_event_id, kind, subject_key, subject, value, applies_to, basis, generator_version, status, reason, conflict_memory_id, metadata_json, recorded_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    proposalId, ownerId, event.eventId, cand.kind, cand.subjectKey, cand.subject, cand.value,
    reconciled.appliesTo, cand.basis, cand.generatorVersion, status, reason, conflictMemoryId,
    cand.metadata ? JSON.stringify(cand.metadata) : null, nowIso
  );
  const action = status === 'shadow_conflict'
    ? 'cognition_proposal_deferred'
    : status === 'rejected'
      ? 'cognition_proposal_rejected'
      : 'cognition_proposal_shadow';
  store.db.prepare('INSERT INTO audit_log (owner_id, action, detail_json, recorded_at) VALUES (?, ?, ?, ?)')
    .run(ownerId, action, JSON.stringify({ proposalId, eventId: event.eventId, subjectKey: cand.subjectKey, status, reason, conflictMemoryId }), nowIso);
  return proposalId;
}
