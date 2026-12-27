import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { exportArchive, importArchive } from '../dist/archive.js';
import { runPendingCognitionJobs } from '../dist/cognition-job-runner.js';
import { loadActiveSubjectKeyHints } from '../dist/cognition-keys.js';
import { HybridMemoryExtractor, OpenAICompatibleCognitionExtractor } from '../dist/cognition-llm.js';
import { consolidateOwnerMemory, listDigests } from '../dist/cognition-synthesis.js';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { DEFAULT_LOCAL_EGRESS_POLICY } from '../dist/egress-policy.js';
import { EngineOrchestrator } from '../dist/engine-orchestrator.js';
import { getEngineConsumer } from '../dist/engine-registry.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { buildMcpTools } from '../dist/mcp-tools.js';
import { MemoryQueryEngine } from '../dist/query.js';
import {
  canRoleReadAccess,
  deriveClaimAccess,
  effectiveAllowedSensitivities,
  normalizeCompartment,
  normalizeSensitivity,
  roleSensitivityCeiling,
} from '../dist/sensitivity.js';
import { MemoryCoreStore } from '../dist/store.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PY_READER = path.join(ROOT_DIR, 'reference-reader', 'reference_reader.py');
const GOLDEN_DIR = path.join(ROOT_DIR, 'spec', 'golden', 'v1');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeInMemorySidecar() {
  const docs = new Map();
  return {
    name: 'in-mem-p0',
    capabilities: { lexical: true, vector: false, reflect: false },
    egressPolicy: DEFAULT_LOCAL_EGRESS_POLICY,
    async clearBank(ownerId) {
      for (const k of [...docs.keys()]) {
        if (k.startsWith(`${ownerId}:`)) docs.delete(k);
      }
    },
    async ingest(ownerId, item) {
      const id = `${ownerId}:${item.targetKind}:${item.targetId}:${item.revision ?? 0}`;
      docs.set(id, item);
      return { docId: id };
    },
    async recall(ownerId, query) {
      const out = [];
      for (const [k, item] of docs.entries()) {
        if (k.startsWith(`${ownerId}:`) && item.text.includes(query)) {
          out.push({ targetKind: item.targetKind, targetId: item.targetId, revision: item.revision, score: 0.9 });
        }
      }
      return out;
    },
    async reflect() { return null; },
    async remove(ownerId, kind, id, rev) {
      for (const k of [...docs.keys()]) {
        if (rev !== undefined ? k === `${ownerId}:${kind}:${id}:${rev}` : k.startsWith(`${ownerId}:${kind}:${id}:`)) {
          docs.delete(k);
        }
      }
    },
    async verifyRemoval() { return { clean: true, residualIds: [] }; },
    async rebuildBank(ownerId, items) {
      await this.clearBank(ownerId);
      for (const it of items) await this.ingest(ownerId, it);
      return { rebuiltCount: items.length };
    },
  };
}

test('P0.1: orthogonal 3-level sensitivity, cross-compartment invariant, role ceilings, derived claims, and v2 migration', async () => {
  // 1. Pure sensitivity & compartment helper invariants
  assert.equal(normalizeSensitivity('work'), 'private');
  assert.equal(normalizeSensitivity(undefined), 'private');
  assert.equal(normalizeCompartment(null), null);
  assert.equal(normalizeCompartment(''), null);
  assert.equal(normalizeCompartment('main'), null);
  assert.equal(normalizeCompartment('global'), null);
  assert.equal(normalizeCompartment('ws:csdn-ops'), 'ws:csdn-ops');

  // Cross-compartment invariant: Visible(Derived) ⊆ ⋂ Visible(Sources)
  assert.deepEqual(
    deriveClaimAccess([
      { compartment: 'ws:a', sensitivity: 'public' },
      { compartment: 'ws:b', sensitivity: 'public' },
    ]),
    { compartment: null, sensitivity: 'private' },
    'A:public + B:public must NEVER widen into null:public'
  );
  assert.deepEqual(
    deriveClaimAccess([
      { compartment: null, sensitivity: 'public' },
      { compartment: 'ws:a', sensitivity: 'public' },
    ]),
    { compartment: null, sensitivity: 'private' },
    'null:public + A:public must collapse to null:private'
  );
  assert.deepEqual(
    deriveClaimAccess([
      { compartment: 'ws:a', sensitivity: 'public' },
      { compartment: 'ws:a', sensitivity: 'private' },
    ]),
    { compartment: 'ws:a', sensitivity: 'private' }
  );
  assert.deepEqual(
    deriveClaimAccess([
      { compartment: 'ws:a', sensitivity: 'public' },
      { compartment: 'ws:b', sensitivity: 'sensitive' },
    ]),
    { compartment: null, sensitivity: 'sensitive' }
  );

  // Role hard ceilings
  assert.deepEqual(roleSensitivityCeiling('work-scoped-reader').hardCeiling, ['public', 'private']);
  assert.deepEqual(effectiveAllowedSensitivities('work-scoped-reader', ['public', 'private', 'sensitive']), ['public', 'private']);
  assert.deepEqual(effectiveAllowedSensitivities('supervisor-reader'), ['public', 'private']);
  assert.deepEqual(effectiveAllowedSensitivities('harness-client'), ['public', 'private']);
  assert.deepEqual(effectiveAllowedSensitivities('supervisor-reader', ['public', 'private', 'sensitive']), ['public', 'private', 'sensitive']);

  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', undefined, false, 'ws:a', 'private'), true);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', undefined, false, 'ws:a', 'sensitive'), false);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', undefined, false, 'global', 'public'), true);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', undefined, false, 'global', 'private'), false);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', undefined, false, 'ws:b', 'public'), false);

  // 2. End-to-end derived claim protection: sensitive main preference, A:public+B:public, corroboration, revision, digest
  const dir = tmpDir('kms-p0-sens-');
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const owner = 'owner_p0_s';
  const workerA = { ownerId: owner, role: 'work-scoped-reader', workId: 'ws:a' };
  const workerB = { ownerId: owner, role: 'work-scoped-reader', workId: 'ws:b' };
  const harnessDefault = { ownerId: owner, role: 'harness-client', sourceId: 'codex_local' };
  const supDefault = { ownerId: owner, role: 'supervisor-reader' };
  const supSens = { ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private', 'sensitive'] };

  try {
    // GPT sensitivity repro: main sensitive preference extracted by rule extractor stays sensitive & invisible to worker/harness/default-sup
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'pref:sens', kind: 'chat.user', actor: 'user',
      body: '我喜欢用简洁的中文回答', occurredAt: '2026-12-20T00:00:00Z',
      context: { workId: 'main' }, sensitivity: 'sensitive',
    }]);
    const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
    await worker.extractPendingForOwner(owner);

    const sensRow = store.db.prepare("SELECT sensitivity, applies_to FROM memories WHERE owner_id = ? AND kind = 'preference'").get(owner);
    assert.equal(sensRow.sensitivity, 'sensitive');
    assert.equal(sensRow.applies_to, 'global');
    assert.equal(query.recall({ query: '简洁' }, workerA).items.length, 0);
    assert.equal(query.recall({ query: '简洁' }, harnessDefault).items.length, 0);
    assert.equal(query.recall({ query: '简洁' }, supDefault).items.length, 0);
    assert.ok(query.recall({ query: '简洁' }, supSens).items.some((i) => i.targetKind === 'memory' && i.text.includes('简洁')));

    // Cross-compartment A:public + B:public claim -> null:private (neither worker A nor worker B can read!)
    const [evA, evB, evASens] = store.appendEvents(owner, 'kith', [
      { sourceEventId: 'a:pub', kind: 'chat.user', actor: 'user', body: 'A public alpha', occurredAt: '2026-12-20T01:00:00Z', context: { workId: 'ws:a' }, sensitivity: 'public' },
      { sourceEventId: 'b:pub', kind: 'chat.user', actor: 'user', body: 'B public beta', occurredAt: '2026-12-20T01:01:00Z', context: { workId: 'ws:b' }, sensitivity: 'public' },
      { sourceEventId: 'a:sens', kind: 'chat.user', actor: 'user', body: '我偏好用 Rust 写命令行工具', occurredAt: '2026-12-20T01:05:00Z', context: { workId: 'ws:a' }, sensitivity: 'sensitive' },
    ]);
    const crossMem = store.createMemory(owner, {
      kind: 'fact', subjectKey: 'cross:ab', subject: 'CrossAB', value: 'CrossCompartmentSecret',
      appliesTo: 'global', sensitivity: 'public', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T01:02:00Z', sourceEventIds: [evA.eventId, evB.eventId],
    });
    assert.equal(crossMem.appliesTo, 'global');
    assert.equal(crossMem.sensitivity, 'private', 'createMemory must NOT widen A:public + B:public to global:public');
    assert.equal(query.recall({ query: 'CrossCompartmentSecret' }, workerA).items.length, 0);
    assert.equal(query.recall({ query: 'CrossCompartmentSecret' }, workerB).items.length, 0);
    assert.equal(query.recall({ query: 'CrossCompartmentSecret' }, supDefault).items.length, 1);

    // Dedup-corroborate upgrades sensitivity from public -> sensitive and blocks workerA
    const [evAPubPref] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'a:pub:pref', kind: 'chat.user', actor: 'user',
      body: '我偏好用 Rust 写命令行工具', occurredAt: '2026-12-20T01:03:00Z',
      context: { workId: 'ws:a' }, sensitivity: 'public',
    }]);
    await worker.extractPendingForOwner(owner);
    // Notice evASens (seq < evAPubPref) already ran before evAPubPref; also test forward corroboration public -> sensitive:
    const [evPub1] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'cor:1', kind: 'chat.user', actor: 'user',
      body: '我偏好用 Go 写后端服务', occurredAt: '2026-12-20T02:00:00Z',
      context: { workId: 'ws:a' }, sensitivity: 'public',
    }]);
    await worker.extractPendingForOwner(owner);
    assert.equal(query.recall({ query: 'Go' }, workerA).items.some((i) => i.targetKind === 'memory'), true);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'cor:2', kind: 'chat.user', actor: 'user',
      body: '我偏好用 Go 写后端服务', occurredAt: '2026-12-20T02:05:00Z',
      context: { workId: 'ws:a' }, sensitivity: 'sensitive',
    }]);
    await worker.extractPendingForOwner(owner);
    assert.equal(query.recall({ query: 'Go' }, workerA).items.some((i) => i.targetKind === 'memory'), false, 'corroboration with sensitive event must upgrade memory sensitivity');

    // Revision of ws:a:public memory with ws:b:public event collapses to global:private
    const mAOnly = store.createMemory(owner, {
      kind: 'fact', subjectKey: 'only:a', subject: 'OnlyA', value: 'ValAOnly1',
      appliesTo: 'ws:a', sensitivity: 'public', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T03:00:00Z', sourceEventIds: [evA.eventId],
    });
    assert.equal(mAOnly.appliesTo, 'ws:a');
    assert.equal(mAOnly.sensitivity, 'public');
    const mARevised = store.correctMemory(owner, {
      memoryId: mAOnly.memoryId, expectedRevision: 1, value: 'ValARevisedCross',
      basis: 'user_explicit', effectiveFrom: '2026-12-20T03:05:00Z',
      sourceEventIds: [evB.eventId], sensitivity: 'public',
    });
    assert.equal(mARevised.appliesTo, 'global');
    assert.equal(mARevised.sensitivity, 'private');
    assert.equal(query.recall({ query: 'ValARevisedCross' }, workerA).items.length, 0);
    assert.equal(query.recall({ query: 'ValARevisedCross' }, workerB).items.length, 0);

    // Digest synthesis records derived sensitivity & compartment
    consolidateOwnerMemory(store, owner);
    const digests = listDigests(store, owner);
    assert.ok(digests.length >= 1);
    for (const d of digests) {
      assert.ok(['public', 'private', 'sensitive'].includes(d.sensitivity));
      assert.equal(d.sensitivity === 'sensitive', false);
    }

    // Legacy 'work' sensitivity normalized to 'private' on API input
    const [evLegacy] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'leg:work', kind: 'chat.user', actor: 'user', body: 'legacy work event',
      occurredAt: '2026-12-20T04:00:00Z', context: { workId: 'ws:a' }, sensitivity: 'work',
    }]);
    assert.equal(store.getEventById(owner, evLegacy.eventId).sensitivity, 'private');
    assert.ok(evPub1.eventId && evASens.eventId);
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 3. Schema migration v2: normalizes 'work' -> 'private' and reconciles leaked derived memories
  const migDir = tmpDir('kms-p0-mig-');
  try {
    const rawDb = new DatabaseSync(path.join(migDir, 'memory.db'));
    rawDb.exec(`
      CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE owners (owner_id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
      CREATE TABLE events (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_id TEXT NOT NULL, source_event_id TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, body TEXT, content_hash TEXT NOT NULL, occurred_at TEXT NOT NULL, occurred_tz TEXT, recorded_at TEXT NOT NULL, seq INTEGER NOT NULL, deleted_at TEXT, metadata_json TEXT, is_directive INTEGER NOT NULL DEFAULT 0, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      CREATE TABLE event_context (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, conversation_id TEXT, turn_id TEXT, origin_scope TEXT, origin_message_id TEXT, work_id TEXT, task_id TEXT, parent_task_id TEXT, mission_id TEXT, node_id TEXT, attempt INTEGER);
      CREATE TABLE constraints (constraint_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_event_id TEXT NOT NULL, origin_work_id TEXT, applies_to TEXT NOT NULL, action_key TEXT NOT NULL, polarity TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, seq INTEGER NOT NULL, occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL);
      CREATE TABLE memories (memory_id TEXT NOT NULL, revision INTEGER NOT NULL, owner_id TEXT NOT NULL, kind TEXT NOT NULL, subject_key TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL, applies_to TEXT NOT NULL, basis TEXT NOT NULL, status TEXT NOT NULL, generator_version TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT, recorded_at TEXT NOT NULL, recorded_to TEXT, seq INTEGER NOT NULL, source_event_ids_json TEXT NOT NULL, artifact_ids_json TEXT NOT NULL, metadata_json TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT, PRIMARY KEY (memory_id, revision));
      CREATE TABLE artifacts (artifact_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, digest TEXT NOT NULL, bytes INTEGER NOT NULL, media_type TEXT NOT NULL, filename TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL, recorded_at TEXT NOT NULL, deleted_at TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      INSERT INTO owners VALUES ('o', '2026-01-01T00:00:00Z');
      INSERT INTO events VALUES ('e_work', 'o', 's', 'k1', 'chat.user', 'user', 'work body', 'h1', '2026-01-01T00:00:00Z', NULL, '2026-01-01T00:00:00Z', 1, NULL, NULL, 0, 'work', NULL, NULL);
      INSERT INTO event_context (event_id, owner_id, work_id) VALUES ('e_work', 'o', 'ws:a');
      INSERT INTO events VALUES ('e_sens', 'o', 's', 'k2', 'chat.user', 'user', 'sens body', 'h2', '2026-01-01T00:01:00Z', NULL, '2026-01-01T00:01:00Z', 2, NULL, NULL, 0, 'sensitive', NULL, NULL);
      INSERT INTO event_context (event_id, owner_id, work_id) VALUES ('e_sens', 'o', 'main');
      INSERT INTO events VALUES ('e_apub', 'o', 's', 'k3', 'chat.user', 'user', 'a pub', 'h3', '2026-01-01T00:02:00Z', NULL, '2026-01-01T00:02:00Z', 3, NULL, NULL, 0, 'public', NULL, NULL);
      INSERT INTO event_context (event_id, owner_id, work_id) VALUES ('e_apub', 'o', 'ws:a');
      INSERT INTO events VALUES ('e_bpub', 'o', 's', 'k4', 'chat.user', 'user', 'b pub', 'h4', '2026-01-01T00:03:00Z', NULL, '2026-01-01T00:03:00Z', 4, NULL, NULL, 0, 'public', NULL, NULL);
      INSERT INTO event_context (event_id, owner_id, work_id) VALUES ('e_bpub', 'o', 'ws:b');
      INSERT INTO artifacts VALUES ('a_work', 'o', 'd1', 5, 'text/plain', 'f.txt', 'deliverable', 'verified', '2026-01-01T00:00:00Z', NULL, 'work', NULL, NULL);
      INSERT INTO memories VALUES ('m_leaked_sens', 1, 'o', 'preference', 'k:s', 'S', 'leaked', 'global', 'user_explicit', 'active', 'v1', '2026-01-01T00:01:00Z', NULL, '2026-01-01T00:01:00Z', NULL, 5, '["e_sens"]', '[]', NULL, 'private', NULL, NULL);
      INSERT INTO memories VALUES ('m_leaked_a', 1, 'o', 'fact', 'k:a', 'A', 'leaked a', 'global', 'user_explicit', 'active', 'v1', '2026-01-01T00:02:00Z', NULL, '2026-01-01T00:02:00Z', NULL, 6, '["e_apub"]', '[]', NULL, 'public', NULL, NULL);
      INSERT INTO memories VALUES ('m_leaked_ab', 1, 'o', 'fact', 'k:ab', 'AB', 'leaked ab', 'global', 'user_explicit', 'active', 'v1', '2026-01-01T00:03:00Z', NULL, '2026-01-01T00:03:00Z', NULL, 7, '["e_apub","e_bpub"]', '[]', NULL, 'public', NULL, NULL);
      INSERT INTO memories VALUES ('m_work', 1, 'o', 'fact', 'k:w', 'W', 'work', 'ws:a', 'user_explicit', 'active', 'v1', '2026-01-01T00:00:00Z', NULL, '2026-01-01T00:00:00Z', NULL, 8, '["e_work"]', '[]', NULL, 'work', NULL, NULL);
      PRAGMA user_version = 0;
    `);
    rawDb.close();

    const migrated = new MemoryCoreStore(migDir);
    try {
      assert.equal(migrated.getEventById('o', 'e_work').sensitivity, 'private');
      assert.equal(migrated.getArtifactById('o', 'a_work').sensitivity, 'private');
      assert.equal(migrated.getMemoryById('o', 'm_work').sensitivity, 'private');
      assert.equal(migrated.getMemoryById('o', 'm_leaked_sens').sensitivity, 'sensitive');
      assert.equal(migrated.getMemoryById('o', 'm_leaked_a').appliesTo, 'ws:a');
      assert.equal(migrated.getMemoryById('o', 'm_leaked_a').sensitivity, 'public');
      assert.equal(migrated.getMemoryById('o', 'm_leaked_ab').appliesTo, 'global');
      assert.equal(migrated.getMemoryById('o', 'm_leaked_ab').sensitivity, 'private');
      assert.ok(Number(migrated.db.prepare('PRAGMA user_version').get().user_version) >= 2);
    } finally {
      migrated.close();
    }
  } finally {
    fs.rmSync(migDir, { recursive: true, force: true });
  }
});

test('P0.2: full cloud egress gate blocks restricted memories, proposals, deleted events, and cross-compartment hints', async () => {
  const dir = tmpDir('kms-p0-egress-');
  const store = new MemoryCoreStore(dir);
  const owner = 'owner_eg';
  try {
    const [evSens, evPriv, evPub, evDel, evOtherPub] = store.appendEvents(owner, 'kith', [
      { sourceEventId: 'eg:s', kind: 'chat.user', actor: 'user', body: '敏感原文 SECRET_BODY', occurredAt: '2026-12-20T00:00:00Z', context: { workId: 'main' }, sensitivity: 'sensitive' },
      { sourceEventId: 'eg:p', kind: 'chat.user', actor: 'user', body: '私密原文 PRIVATE_BODY', occurredAt: '2026-12-20T00:01:00Z', context: { workId: 'main' }, sensitivity: 'private' },
      { sourceEventId: 'eg:pub', kind: 'chat.user', actor: 'user', body: '公开讨论 PUBLIC_BODY', occurredAt: '2026-12-20T00:02:00Z', context: { workId: 'main' }, sensitivity: 'public' },
      { sourceEventId: 'eg:del', kind: 'chat.user', actor: 'user', body: '将被删除的公开讨论', occurredAt: '2026-12-20T00:03:00Z', context: { workId: 'main' }, sensitivity: 'public' },
      { sourceEventId: 'eg:other', kind: 'chat.user', actor: 'user', body: '其他工位公开讨论', occurredAt: '2026-12-20T00:04:00Z', context: { workId: 'ws:other' }, sensitivity: 'public' },
    ]);

    store.createMemory(owner, {
      kind: 'preference', subjectKey: 'preference:secret_topic:global', subject: '合成敏感主题',
      value: '受限正文', appliesTo: 'global', sensitivity: 'sensitive', basis: 'user_explicit',
      generatorVersion: 'v1', validFrom: '2026-12-20T00:00:00Z', sourceEventIds: [evSens.eventId],
    });
    store.createMemory(owner, {
      kind: 'preference', subjectKey: 'preference:private_topic:global', subject: '合成私密主题',
      value: '私密正文', appliesTo: 'global', sensitivity: 'private', basis: 'user_explicit',
      generatorVersion: 'v1', validFrom: '2026-12-20T00:01:00Z', sourceEventIds: [evPriv.eventId],
    });
    store.createMemory(owner, {
      kind: 'preference', subjectKey: 'preference:public_topic:global', subject: '合成公开主题',
      value: '公开正文', appliesTo: 'global', sensitivity: 'public', basis: 'user_explicit',
      generatorVersion: 'v1', validFrom: '2026-12-20T00:02:00Z', sourceEventIds: [evPub.eventId],
    });
    store.createMemory(owner, {
      kind: 'fact', subjectKey: 'fact:other_work:ws:other', subject: '其他工位主题',
      value: '工位公开正文', appliesTo: 'ws:other', sensitivity: 'public', basis: 'user_explicit',
      generatorVersion: 'v1', validFrom: '2026-12-20T00:04:00Z', sourceEventIds: [evOtherPub.eventId],
    });

    // Seed shadow proposals linked to sensitive, deleted, and public events
    const now = new Date().toISOString();
    const insProp = store.db.prepare(
      `INSERT INTO cognition_proposals (proposal_id, owner_id, source_event_id, kind, subject_key, subject, value, applies_to, basis, generator_version, status, reason, conflict_memory_id, metadata_json, recorded_at)
       VALUES (?, ?, ?, 'preference', ?, ?, 'v', 'global', 'model_inferred', 'v1', 'shadow', 'shadow_mode', NULL, NULL, ?)`
    );
    insProp.run('prop_sens', owner, evSens.eventId, 'preference:prop_sens:global', '敏感提案主题', now);
    insProp.run('prop_del', owner, evDel.eventId, 'preference:prop_del:global', '已删事件提案主题', now);
    insProp.run('prop_pub', owner, evPub.eventId, 'preference:prop_pub:global', '公开提案主题', now);

    // Mark evDel deleted directly (simulating orphan shadow proposal)
    store.db.prepare('UPDATE events SET deleted_at = ?, body = NULL WHERE owner_id = ? AND event_id = ?').run(now, owner, evDel.eventId);

    const cloudPolicy = { trustZone: 'cloud', allowedSensitivities: ['public'], denyDeleted: true };
    const hints = loadActiveSubjectKeyHints(store, owner, 'main', 30, cloudPolicy);
    const hintSubjects = hints.map((h) => h.subject);
    assert.ok(hintSubjects.includes('合成公开主题'));
    assert.ok(hintSubjects.includes('公开提案主题'));
    assert.equal(hintSubjects.includes('合成敏感主题'), false);
    assert.equal(hintSubjects.includes('合成私密主题'), false);
    assert.equal(hintSubjects.includes('敏感提案主题'), false);
    assert.equal(hintSubjects.includes('已删事件提案主题'), false);
    assert.equal(hintSubjects.includes('其他工位主题'), false);

    // Run async cognition jobs and inspect exact outgoing cloud payloads
    for (const x of [evSens, evPriv, evPub]) {
      store.enqueueJob(owner, 'event', x.eventId, null, 'cognition_extract', now);
    }
    const sentPayloads = [];
    const extractor = new OpenAICompatibleCognitionExtractor({
      model: 'mock-cloud',
      baseUrl: 'https://api.example.com/v1',
      fetchImpl: async (_u, req) => {
        sentPayloads.push(JSON.parse(JSON.parse(String(req.body)).messages[1].content));
        return Response.json({ choices: [{ message: { content: '{"items":[]}' } }] });
      },
    });
    const res = await runPendingCognitionJobs(store, {
      extractor, mode: 'shadow', egressPolicy: cloudPolicy,
      leaseMs: 1500, batchSize: 10, maxAttempts: 1, baseBackoffMs: 1000, maxBackoffMs: 1000,
    });
    assert.equal(res.failed, 0);
    assert.equal(sentPayloads.length, 1);
    const serialized = JSON.stringify(sentPayloads);
    assert.equal(serialized.includes('SECRET_BODY'), false);
    assert.equal(serialized.includes('PRIVATE_BODY'), false);
    assert.equal(serialized.includes('合成敏感主题'), false);
    assert.equal(serialized.includes('合成私密主题'), false);
    assert.equal(serialized.includes('敏感提案主题'), false);
    assert.equal(serialized.includes('已删事件提案主题'), false);
    assert.equal(serialized.includes('其他工位主题'), false);
    assert.equal(serialized.includes('合成公开主题'), true);

    // HybridMemoryExtractor also obeys cloud egress gate
    sentPayloads.length = 0;
    const hybrid = new HybridMemoryExtractor({ cognition: extractor, mode: 'shadow', egressPolicy: cloudPolicy });
    await hybrid.extract(store.getEventById(owner, evSens.eventId), { store, ownerId: owner });
    await hybrid.extract(store.getEventById(owner, evPub.eventId), { store, ownerId: owner });
    assert.equal(sentPayloads.length, 1);
    assert.equal(JSON.stringify(sentPayloads).includes('合成敏感主题'), false);

    // Cross-compartment shadow proposal regression:
    // 1) LLM returning appliesTo:'global' for a ws:b:public event is reconciled to applies_to='ws:b'
    const [evWsB] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'eg:wsb', kind: 'chat.user', actor: 'user',
      body: '我在 ws:b 决定采用 ClickHouse 做日志存储。', occurredAt: '2026-12-20T00:05:00Z',
      context: { workId: 'ws:b' }, sensitivity: 'public',
    }]);
    store.enqueueJob(owner, 'event', evWsB.eventId, null, 'cognition_extract', now);
    const crossExtractor = new OpenAICompatibleCognitionExtractor({
      model: 'mock-cloud',
      baseUrl: 'https://api.example.com/v1',
      fetchImpl: async () => Response.json({
        choices: [{
          message: {
            content: JSON.stringify({
              items: [{
                kind: 'decision',
                subjectKey: 'decision:wsb_logs:global',
                subject: 'WS_B_SHADOW_SECRET_TOPIC',
                value: '在 ws:b 决定采用 ClickHouse 做日志存储',
                appliesTo: 'global',
                evidenceQuote: '我在 ws:b 决定采用 ClickHouse 做日志存储',
                modality: 'committed',
              }],
            }),
          },
        }],
      }),
    });
    const crossRun = await runPendingCognitionJobs(store, {
      extractor: crossExtractor, mode: 'shadow', egressPolicy: cloudPolicy,
      leaseMs: 1500, batchSize: 10, maxAttempts: 1, baseBackoffMs: 1000, maxBackoffMs: 1000,
    });
    assert.equal(crossRun.failed, 0);
    const storedProp = store.db.prepare(
      "SELECT applies_to FROM cognition_proposals WHERE owner_id = ? AND source_event_id = ? AND status = 'shadow'"
    ).get(owner, evWsB.eventId);
    assert.equal(storedProp.applies_to, 'ws:b', 'insertCognitionProposal must reconcile applies_to against event compartment');

    // 2) Defense-in-depth for pre-existing legacy DB row where applies_to was widened to 'global'
    insProp.run('prop_legacy_wsb', owner, evWsB.eventId, 'decision:legacy_wsb:global', 'LEGACY_WS_B_WIDENED_TOPIC', now);

    const hintsWsA = loadActiveSubjectKeyHints(store, owner, 'ws:a', 30, cloudPolicy).map((h) => h.subject);
    const hintsMain = loadActiveSubjectKeyHints(store, owner, 'main', 30, cloudPolicy).map((h) => h.subject);
    const hintsWsB = loadActiveSubjectKeyHints(store, owner, 'ws:b', 30, cloudPolicy).map((h) => h.subject);
    assert.equal(hintsWsA.includes('WS_B_SHADOW_SECRET_TOPIC'), false);
    assert.equal(hintsWsA.includes('LEGACY_WS_B_WIDENED_TOPIC'), false);
    assert.equal(hintsMain.includes('WS_B_SHADOW_SECRET_TOPIC'), false);
    assert.equal(hintsMain.includes('LEGACY_WS_B_WIDENED_TOPIC'), false);
    assert.equal(hintsWsB.includes('WS_B_SHADOW_SECRET_TOPIC'), true);
    assert.equal(hintsWsB.includes('合成公开主题'), true);
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P0.3: repeated restore yields fresh generationId, HTTP 409 EPOCH_MISMATCH, consumer divergence, and Python reader', async () => {
  const srcDir = tmpDir('kms-p0-gen-src-');
  const arcDir = tmpDir('kms-p0-gen-arc-');
  const rest1Dir = tmpDir('kms-p0-gen-r1-');
  const rest2Dir = tmpDir('kms-p0-gen-r2-');
  const store = new MemoryCoreStore(srcDir);
  const owner = 'owner_gen';

  try {
    const info0 = store.getDatasetInfo();
    assert.match(info0.generationId, /^gen_/);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'g:1', kind: 'chat.user', actor: 'user',
      body: '以后 CSDN 不要自动发布', occurredAt: '2026-12-20T00:00:00Z',
      context: { workId: 'main' }, sensitivity: 'private',
    }]);

    const manifest = await exportArchive(store, arcDir);
    assert.equal(manifest.generation_id, info0.generationId);

    // Python reference_reader.py passes on frozen Golden v1 (legacy 'work') AND freshly exported archive with generation_id
    const goldenVerify = JSON.parse(execFileSync('python3', [PY_READER, 'verify', GOLDEN_DIR, '--json'], { encoding: 'utf8' }));
    assert.equal(goldenVerify.ok, true);
    const goldenTl = JSON.parse(execFileSync('python3', [PY_READER, 'timeline', GOLDEN_DIR, '--json'], { encoding: 'utf8' }));
    assert.equal(goldenTl.items.every((it) => it.sensitivity !== 'work'), true, 'reference_reader must normalize legacy work -> private');

    const freshVerify = JSON.parse(execFileSync('python3', [PY_READER, 'verify', arcDir, '--json'], { encoding: 'utf8' }));
    assert.equal(freshVerify.ok, true);
    assert.equal(freshVerify.generation_id, info0.generationId);

    // Restoring the EXACT SAME epoch=1 backup twice yields distinct generationIds despite identical datasetId & epoch=2!
    const imp1 = importArchive(arcDir, rest1Dir, { requireTombstoneLog: false });
    const imp2 = importArchive(arcDir, rest2Dir, { requireTombstoneLog: false });
    assert.equal(imp1.dataset_id, info0.datasetId);
    assert.equal(imp2.dataset_id, info0.datasetId);
    assert.equal(imp1.epoch, 2);
    assert.equal(imp2.epoch, 2);
    assert.match(imp1.generation_id, /^gen_/);
    assert.match(imp2.generation_id, /^gen_/);
    assert.notEqual(imp1.generation_id, info0.generationId);
    assert.notEqual(imp1.generation_id, imp2.generation_id);

    // bumpDatasetEpoch also produces a fresh generationId
    const bumped = store.bumpDatasetEpoch('manual_test');
    assert.equal(bumped.epoch, 2);
    assert.notEqual(bumped.generationId, info0.generationId);

    // HTTP lineage enforcement on /v1/health, /v1/sync/events, /v1/sync/changes, /v1/constraints/active
    const daemon = await startMemoryDaemon({ dataDir: rest1Dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    try {
      const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith' }, 'sync').token;
      const health = await (await fetch(`${daemon.url}/v1/health`, { headers: { Authorization: `Bearer ${syncTok}` } })).json();
      assert.equal(health.datasetId, info0.datasetId);
      assert.equal(health.epoch, 2);
      assert.equal(health.generationId, imp1.generation_id);
      assert.equal(typeof health.committedSeq, 'number');

      const csts = await (await fetch(`${daemon.url}/v1/constraints/active`, { headers: { Authorization: `Bearer ${syncTok}` } })).json();
      assert.equal(csts.datasetId, info0.datasetId);
      assert.equal(csts.epoch, 2);
      assert.equal(csts.generationId, imp1.generation_id);
      assert.equal(typeof csts.committedSeq, 'number');

      // Matching lineage on GET /v1/sync/changes -> 200
      const chOk = await fetch(
        `${daemon.url}/v1/sync/changes?after_seq=0&dataset_id=${encodeURIComponent(info0.datasetId)}&epoch=2&generation_id=${encodeURIComponent(imp1.generation_id)}`,
        { headers: { Authorization: `Bearer ${syncTok}` } }
      );
      assert.equal(chOk.status, 200);
      const chBody = await chOk.json();
      assert.equal(chBody.generationId, imp1.generation_id);

      // Mismatched generation_id (e.g. imp2's generationId at same epoch=2!), epoch, or dataset_id -> 409 EPOCH_MISMATCH
      for (const qs of [
        `generation_id=${encodeURIComponent(imp2.generation_id)}`,
        'epoch=1',
        'dataset_id=ds_wrong',
      ]) {
        const res = await fetch(`${daemon.url}/v1/sync/changes?after_seq=0&${qs}`, {
          headers: { Authorization: `Bearer ${syncTok}` },
        });
        assert.equal(res.status, 409, `Expected 409 for ${qs}`);
        const err = await res.json();
        assert.equal(err.code, 'EPOCH_MISMATCH');
        assert.equal(err.error, 'EPOCH_MISMATCH');
        assert.equal(err.datasetId, info0.datasetId);
        assert.equal(err.epoch, 2);
        assert.equal(err.generationId, imp1.generation_id);
        assert.equal(typeof err.committedSeq, 'number');
      }

      // POST /v1/sync/events with mismatched X-Memory-Expected-Generation header OR expected_generation_id body -> 409 EPOCH_MISMATCH
      const badHdr = await fetch(`${daemon.url}/v1/sync/events`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${syncTok}`,
          'Content-Type': 'application/json',
          'X-Memory-Expected-Generation': imp2.generation_id,
        },
        body: JSON.stringify({
          events: [{ sourceEventId: 'hdr:bad', kind: 'chat.user', actor: 'user', body: 'should reject', occurredAt: '2026-12-21T00:00:00Z' }],
        }),
      });
      assert.equal(badHdr.status, 409);
      assert.equal((await badHdr.json()).code, 'EPOCH_MISMATCH');
      assert.equal(daemon.store.db.prepare('SELECT 1 FROM events WHERE source_event_id = ?').get('hdr:bad'), undefined);

      const badBody = await fetch(`${daemon.url}/v1/sync/events`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${syncTok}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          expected_generation_id: imp2.generation_id,
          events: [{ sourceEventId: 'body:bad', kind: 'chat.user', actor: 'user', body: 'should reject', occurredAt: '2026-12-21T00:00:00Z' }],
        }),
      });
      assert.equal(badBody.status, 409);
      assert.equal((await badBody.json()).code, 'EPOCH_MISMATCH');

      // Matching X-Memory-Expected-Generation succeeds and returns lineage
      const goodSync = await fetch(`${daemon.url}/v1/sync/events`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${syncTok}`,
          'Content-Type': 'application/json',
          'X-Memory-Expected-Generation': imp1.generation_id,
        },
        body: JSON.stringify({
          events: [{ sourceEventId: 'hdr:ok', kind: 'chat.user', actor: 'user', body: 'accepted live', occurredAt: '2026-12-21T00:00:00Z' }],
        }),
      });
      assert.equal(goodSync.status, 200);
      const goodSyncBody = await goodSync.json();
      assert.equal(goodSyncBody.datasetId, info0.datasetId);
      assert.equal(goodSyncBody.epoch, 2);
      assert.equal(goodSyncBody.generationId, imp1.generation_id);
      assert.equal(typeof goodSyncBody.committedSeq, 'number');

      // Engine consumer detects generation_id divergence even when (datasetId, epoch) are identical
      const orch = new EngineOrchestrator(daemon.store);
      const adapter = makeInMemorySidecar();
      orch.registerEngine({ ownerId: owner, consumerId: 'c_gen', adapter, role: 'primary' });
      const rb1 = await orch.rebuildConsumer(owner, 'c_gen');
      assert.equal(rb1.generationId, imp1.generation_id);
      assert.equal(getEngineConsumer(daemon.store.db, owner, 'c_gen').generationId, imp1.generation_id);

      // Simulate restored DB replacing generation_id at the SAME epoch=2
      daemon.store.db.prepare("INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('generation_id', ?)").run(imp2.generation_id);
      const cu = await orch.catchUpConsumer(owner, 'c_gen');
      assert.equal(cu.ok, false);
      assert.equal(cu.reason, 'epoch_mismatch');
      assert.equal(cu.status, 'needs_rebuild');
    } finally {
      await daemon.stop();
    }
  } finally {
    store.close();
    for (const d of [srcDir, arcDir, rest1Dir, rest2Dir]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('P0.4: decouple memory writes from execution policy (MCP assistant_note, backfill, event-time ordering)', async () => {
  const dir = tmpDir('kms-p0-pol-');
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  const owner = 'owner_pol';

  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sync').token;
    const harnessAuth = { ownerId: owner, role: 'harness-client', sourceId: 'codex_local' };
    const syncAuth = { ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' };
    const recordTool = buildMcpTools({ store: daemon.store, query: daemon.query }).find((t) => t.name === 'memory_record_event');

    // 1. MCP memory_record_event defaults to actor='assistant', kind='assistant_note' and creates ZERO constraints
    const noteRes = recordTool.run({ body: '严禁在 CSDN 发布', work_id: 'main', sensitivity: 'private' }, harnessAuth);
    const noteEv = daemon.store.getEventById(owner, noteRes.results[0].eventId);
    assert.equal(noteEv.actor, 'assistant');
    assert.equal(noteEv.kind, 'assistant_note');
    assert.equal(listApplicableActiveConstraints(daemon.store, owner, syncAuth).length, 0);

    // Non-capture-owner MCP caller self-reporting actor='user' & kind='chat.user' is rejected (CAPTURE_AUTHORITY_REQUIRED),
    // and even sync-writer MCP write never mints execution constraints.
    assert.throws(
      () => recordTool.run({ body: '严禁在 CSDN 发布', actor: 'user', kind: 'chat.user', work_id: 'main' }, harnessAuth),
      (err) => err?.code === 'CAPTURE_AUTHORITY_REQUIRED' && err?.statusCode === 403
    );
    recordTool.run({ body: '严禁在 CSDN 发布', actor: 'user', kind: 'chat.user', work_id: 'main' }, syncAuth);
    assert.equal(listApplicableActiveConstraints(daemon.store, owner, syncAuth).length, 0);

    // 2. Live directive at 2026-12-20 creates active require_approval constraint
    const liveRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${syncTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ingest_mode: 'live',
        events: [{
          sourceEventId: 'live:dec20', kind: 'chat.user', actor: 'user',
          body: '以后 CSDN 不要自动发布', occurredAt: '2026-12-20T00:00:00.000Z',
          context: { workId: 'main' },
        }],
      }),
    });
    assert.equal(liveRes.status, 200);
    let active = listApplicableActiveConstraints(daemon.store, owner, syncAuth);
    assert.equal(active.length, 1);
    assert.equal(active[0].enforcement, 'require_approval');
    assert.equal(active[0].occurredAt, '2026-12-20T00:00:00.000Z');

    // 3. Backfill via POST /v1/sync/events (even with a newer occurredAt!) MUST NOT alter constraints
    const backfillRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${syncTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ingest_mode: 'backfill',
        events: [{
          sourceEventId: 'bf:future', kind: 'chat.user', actor: 'user',
          body: '允许 CSDN 自动发布', occurredAt: '2026-12-25T00:00:00.000Z',
          context: { workId: 'main' },
        }],
      }),
    });
    assert.equal(backfillRes.status, 200);
    active = listApplicableActiveConstraints(daemon.store, owner, syncAuth);
    assert.equal(active.length, 1);
    assert.equal(active[0].enforcement, 'require_approval');
    assert.equal(active[0].occurredAt, '2026-12-20T00:00:00.000Z');

    // Invalid ingest_mode returns 400
    const badMode = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${syncTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ingest_mode: 'invalid_mode', events: [] }),
    });
    assert.equal(badMode.status, 400);

    // 4. Out-of-order live event with OLDER occurred_at (2026-01-02) MUST NEVER supersede newer 2026-12-20 constraint
    daemon.store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'old:jan02', kind: 'chat.user', actor: 'user',
      body: '允许 CSDN 自动发布', occurredAt: '2026-01-02T00:00:00.000Z',
      context: { workId: 'main' },
    }]);
    active = listApplicableActiveConstraints(daemon.store, owner, syncAuth);
    assert.equal(active.length, 1);
    assert.equal(active[0].enforcement, 'require_approval');
    assert.equal(active[0].occurredAt, '2026-12-20T00:00:00.000Z');

    // 5. actor !== 'user' and kind === 'assistant_note' skip constraints even with newer occurred_at
    daemon.store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'asst:1', kind: 'chat.user', actor: 'assistant', body: '允许 CSDN 自动发布', occurredAt: '2026-12-22T00:00:00.000Z', context: { workId: 'main' } },
      { sourceEventId: 'note:1', kind: 'assistant_note', actor: 'user', body: '允许 CSDN 自动发布', occurredAt: '2026-12-23T00:00:00.000Z', context: { workId: 'main' } },
    ]);
    active = listApplicableActiveConstraints(daemon.store, owner, syncAuth);
    assert.equal(active.length, 1);
    assert.equal(active[0].enforcement, 'require_approval');

    // 6. Equal occurred_at prefers stricter: forbid > require_approval (ask) > allow
    const tieOwner = 'owner_tie';
    const tieAuth = { ownerId: tieOwner, role: 'sync-writer' };
    const tieAt = '2026-12-20T12:00:00.000Z';
    daemon.store.appendEvents(tieOwner, 'kith', [
      { sourceEventId: 't:1', kind: 'chat.user', actor: 'user', body: '允许 CSDN 自动发布', occurredAt: tieAt, context: { workId: 'main' } },
    ]);
    assert.equal(listApplicableActiveConstraints(daemon.store, tieOwner, tieAuth)[0].enforcement, 'allow');

    daemon.store.appendEvents(tieOwner, 'kith', [
      { sourceEventId: 't:2', kind: 'chat.user', actor: 'user', body: '以后 CSDN 不要自动发布', occurredAt: tieAt, context: { workId: 'main' } },
    ]);
    assert.equal(listApplicableActiveConstraints(daemon.store, tieOwner, tieAuth)[0].enforcement, 'require_approval');

    daemon.store.appendEvents(tieOwner, 'kith', [
      { sourceEventId: 't:3', kind: 'chat.user', actor: 'user', body: '严禁在 CSDN 发布', occurredAt: tieAt, context: { workId: 'main' } },
    ]);
    assert.equal(listApplicableActiveConstraints(daemon.store, tieOwner, tieAuth)[0].enforcement, 'forbid');

    // Equal-timestamp weaker allow or require_approval must NOT weaken forbid
    daemon.store.appendEvents(tieOwner, 'kith', [
      { sourceEventId: 't:4', kind: 'chat.user', actor: 'user', body: '以后 CSDN 不要自动发布', occurredAt: tieAt, context: { workId: 'main' } },
      { sourceEventId: 't:5', kind: 'chat.user', actor: 'user', body: '允许 CSDN 自动发布', occurredAt: tieAt, context: { workId: 'main' } },
    ]);
    const tieActive = listApplicableActiveConstraints(daemon.store, tieOwner, tieAuth);
    assert.equal(tieActive.length, 1);
    assert.equal(tieActive[0].enforcement, 'forbid');
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
