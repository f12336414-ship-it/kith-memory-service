import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { exportArchive, exportTombstoneLog, importArchive, verifyArchive } from '../dist/archive.js';
import { scanChangeFeed } from '../dist/change-stream.js';
import { loadActiveSubjectKeyHints } from '../dist/cognition-keys.js';
import { consolidateOwnerMemory, listDigests } from '../dist/cognition-synthesis.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { buildMcpTools } from '../dist/mcp-tools.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SYNC_SCRIPT = path.join(ROOT_DIR, 'scripts', 'sync-harnesses.mjs');
const PY_READER = path.join(ROOT_DIR, 'reference-reader', 'reference_reader.py');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runPy(args) {
  try {
    const stdout = execFileSync('python3', [PY_READER, ...args], { encoding: 'utf8' });
    return { status: 0, data: JSON.parse(stdout) };
  } catch (err) {
    const raw = err.stdout ? String(err.stdout) : '';
    return { status: err.status ?? 1, data: raw.trim().startsWith('{') ? JSON.parse(raw) : null, stderr: String(err.stderr ?? '') };
  }
}

async function runSyncCli(args, env = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [SYNC_SCRIPT, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    });
    return { status: 0, stdout, stderr };
  } catch (err) {
    return { status: err.code ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? String(err) };
  }
}

function codexMsgLine({ timestamp, role, text, id }) {
  const payload = { type: 'message', role, content: text };
  if (id !== undefined) payload.id = id;
  return JSON.stringify({ timestamp, type: 'response_item', payload });
}

function createInMemorySidecar() {
  const docs = new Map();
  const keyOf = (kind, id, rev) => (kind === 'memory' && rev !== undefined ? `memory:${id}:r${rev}` : `${kind}:${id}`);
  return {
    docs,
    adapter: {
      name: 'mock-sidecar-b2',
      async ingest(_owner, item) {
        const k = keyOf(item.targetKind, item.targetId, item.revision);
        docs.set(k, item);
        return { docId: k };
      },
      async recall(_owner, query) {
        const out = [];
        for (const item of docs.values()) {
          if (item.text.includes(query)) {
            out.push({ targetKind: item.targetKind, targetId: item.targetId, revision: item.revision, score: 0.95 });
          }
        }
        return out;
      },
      async reflect() { return null; },
      async remove(_owner, kind, id, rev) { docs.delete(keyOf(kind, id, rev)); },
      async verifyRemoval(_owner, kind, id, rev) {
        const k = keyOf(kind, id, rev);
        return { clean: !docs.has(k), residualIds: docs.has(k) ? [k] : [] };
      },
      async rebuildBank(_owner, items) {
        docs.clear();
        for (const it of items) docs.set(keyOf(it.targetKind, it.targetId, it.revision), it);
        return { rebuiltCount: items.length };
      },
    },
  };
}

test('P0 #5: multi-source forget immediate quarantine, evidence-only regeneration, archive source-tombstone closure, and Python reader', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const d1 = mk('kms-b2-p05-live-');
  const preArc1 = mk('kms-b2-p05-prearc1-');
  const resDir1 = mk('kms-b2-p05-res1-');
  const reExp1 = mk('kms-b2-p05-reexp1-');
  const preArcCopy = mk('kms-b2-p05-pycopy-');
  const d2 = mk('kms-b2-p05-provable-');
  const preArc2 = mk('kms-b2-p05-prearc2-');
  const resDir2 = mk('kms-b2-p05-res2-');
  const dNoSidecar = mk('kms-b2-p05-noside-');

  const store = new MemoryCoreStore(d1);
  const sidecar = createInMemorySidecar();
  const worker = new MemoryJobWorker({ store, sidecar: sidecar.adapter });
  const query = new MemoryQueryEngine(store);
  const owner = 'owner_p05';
  const sup = { ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private', 'sensitive'] };

  try {
    // --- Part A: Unprovable compound claim (A + B) -> immediate quarantine -> withdrawn on regenerate & restore ---
    const [evA, evB] = store.appendEvents(owner, 'kith_local', [
      {
        sourceEventId: 'p05:a', kind: 'chat.user', actor: 'user',
        body: '绝密项目代号是星尘蓝鲸_SECRET_A', occurredAt: '2026-12-01T00:00:00.000Z',
        context: { workId: 'ws:a' }, sensitivity: 'sensitive',
      },
      {
        sourceEventId: 'p05:b', kind: 'chat.user', actor: 'user',
        body: '团队每周二下午同步站会_SAFE_B', occurredAt: '2026-12-01T01:00:00.000Z',
        context: { workId: 'ws:b' }, sensitivity: 'public',
      },
    ]);
    const compMem = store.createMemory(owner, {
      memoryId: 'mem_compound_ab', kind: 'fact', subjectKey: 'project:summary:global',
      subject: '项目总结', value: '代号星尘蓝鲸_SECRET_A 且 每周二站会_SAFE_B',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'synth-v1',
      validFrom: '2026-12-01T01:00:00.000Z', sourceEventIds: [evA.eventId, evB.eventId],
      metadata: { evidenceQuote: '绝密项目代号是星尘蓝鲸_SECRET_A' },
      extensions: { 'note.v1': { leak: '星尘蓝鲸_SECRET_A' } },
    });
    await worker.tick();
    assert.ok(sidecar.docs.has(`memory:${compMem.memoryId}:r1`));
    consolidateOwnerMemory(store, owner);

    // Export pre-forget archive BEFORE forgetting A.
    await exportArchive(store, preArc1);

    // Forget Event A.
    const fg = store.forgetSource(owner, { targetKind: 'event', targetId: evA.eventId, operationId: 'op_p05_a' });
    assert.deepEqual(fg.updatedMemoryIds, [compMem.memoryId]);

    // Export tombstones right after forget (contains ONLY A's tombstones, NO tombstone for compMem yet!).
    const tombAOnly = path.join(d1, 'tomb-a-only.jsonl');
    exportTombstoneLog(store, tombAOnly);

    // Immediately quarantined BEFORE worker runs:
    const qMem = store.getMemoryById(owner, compMem.memoryId, 1);
    assert.equal(qMem.status, 'quarantined');
    assert.equal(qMem.value, '[quarantined]');
    assert.equal(qMem.metadata, null);
    assert.equal(qMem.extensions, null);
    assert.deepEqual(qMem.sourceEventIds, [evB.eventId]);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS c FROM memories_fts WHERE memory_id = ?').get(compMem.memoryId).c, 0);
    assert.equal(listDigests(store, owner).length, 0);

    // All read paths treat quarantined as invisible:
    assert.equal(query.recall({ query: '星尘蓝鲸_SECRET_A' }, sup, [{ targetKind: 'memory', targetId: compMem.memoryId, revision: 1, score: 0.99 }]).items.length, 0);
    assert.equal(query.recall({ query: '星尘蓝鲸_SECRET_A', asOf: '2026-12-05T00:00:00.000Z' }, sup).items.length, 0);
    assert.equal(query.recall({ query: '星尘蓝鲸_SECRET_A', knownAt: new Date().toISOString() }, sup).items.length, 0);
    assert.throws(() => query.source({ targetKind: 'memory', targetId: compMem.memoryId }, sup), (e) => e.code === 'NOT_FOUND');
    assert.throws(() => store.correctMemory(owner, {
      memoryId: compMem.memoryId, expectedRevision: 1, value: 'overwrite', basis: 'user_explicit',
      effectiveFrom: '2026-12-02T00:00:00.000Z', sourceEventIds: [evB.eventId],
    }), (e) => e.code === 'MEMORY_QUARANTINED');
    assert.equal(loadActiveSubjectKeyHints(store, owner).some((h) => h.subjectKey === compMem.subjectKey), false);
    const feed = scanChangeFeed(store, owner, 0, 100);
    const qEntry = feed.entries.find((e) => e.targetId === compMem.memoryId && e.operation === 'memory_quarantined');
    assert.ok(qEntry && qEntry.deleted === true && qEntry.text === null);

    // Worker tick removes stale sidecar doc, attempts regeneration strictly on [B] -> unprovable -> withdrawn + tombstoned!
    const t1 = await worker.tick();
    assert.deepEqual(t1.quarantinedOwners, []);
    const afterRegen = store.getMemoryById(owner, compMem.memoryId, 1);
    assert.equal(afterRegen.status, 'withdrawn');
    assert.equal(afterRegen.value, '[deleted]');
    assert.deepEqual(afterRegen.sourceEventIds, []);
    assert.ok(afterRegen.recordedTo);
    assert.equal(sidecar.docs.has(`memory:${compMem.memoryId}:r1`), false);
    assert.equal(sidecar.docs.has(`event:${evA.eventId}`), false);
    assert.equal(sidecar.docs.has(`event:${evB.eventId}`), true);

    // Restore OLD pre-forget archive with ONLY A's tombstones -> source-tombstone closure withdraws M & strips A!
    const imp1 = importArchive(preArc1, resDir1, { tombstoneLogPath: tombAOnly });
    assert.equal(imp1.ok, true);
    const restored1 = new MemoryCoreStore(resDir1);
    try {
      const rq1 = new MemoryQueryEngine(restored1);
      const rm1 = restored1.getMemoryById(owner, compMem.memoryId, 1);
      assert.equal(rm1.status, 'withdrawn');
      assert.equal(rm1.value, '[deleted]');
      assert.deepEqual(rm1.sourceEventIds, []);
      assert.equal(rm1.metadata, null);
      assert.equal(rm1.extensions, null);
      assert.equal(rq1.recall({ query: '星尘蓝鲸_SECRET_A' }, sup).items.length, 0);
      assert.equal(rq1.traceProvenance(owner, 'memory', compMem.memoryId).edges.length, 0);

      // Re-export restored store -> zero mention of SECRET_A or evA in memories.jsonl / relations.jsonl & passes verify!
      await exportArchive(restored1, reExp1);
      assert.equal(verifyArchive(reExp1).ok, true);
      const reMemText = fs.readFileSync(path.join(reExp1, 'memories.jsonl'), 'utf8');
      const reRelText = fs.readFileSync(path.join(reExp1, 'relations.jsonl'), 'utf8');
      assert.equal(reMemText.includes('星尘蓝鲸_SECRET_A'), false);
      assert.equal(reMemText.includes(evA.eventId), false);
      assert.equal(reRelText.includes(evA.eventId), false);
      assert.equal(runPy(['verify', reExp1, '--json']).data.ok, true);
    } finally {
      restored1.close();
    }

    // Python reference_reader.py source-tombstone closure on pre-forget archive + external tombstones & in-archive tombstones.jsonl!
    const pyQSecret = runPy(['query', preArc1, '星尘蓝鲸_SECRET_A', '--tombstones', tombAOnly, '--json']);
    assert.equal(pyQSecret.status, 0);
    assert.equal(pyQSecret.data.claims.length, 0);
    assert.equal(pyQSecret.data.events.length, 0);

    const pyQSafe = runPy(['query', preArc1, '站会_SAFE_B', '--tombstones', tombAOnly, '--json']);
    assert.equal(pyQSafe.status, 0);
    assert.equal(pyQSafe.data.claims.length, 0, 'Un-regenerated stale multi-source claim must be excluded by Python reader');
    assert.equal(pyQSafe.data.events.length, 1);

    const pyTraceClaim = runPy(['trace', preArc1, 'claim', compMem.memoryId, '--tombstones', tombAOnly, '--json']);
    assert.notEqual(pyTraceClaim.status, 0);
    assert.equal(pyTraceClaim.data.ok, false);

    // Same closure when tombstones are appended directly inside archive's tombstones.jsonl:
    fs.cpSync(preArc1, preArcCopy, { recursive: true });
    fs.appendFileSync(path.join(preArcCopy, 'tombstones.jsonl'), fs.readFileSync(tombAOnly, 'utf8'));
    const pyDirectQ = runPy(['query', preArcCopy, '站会_SAFE_B', '--json']);
    assert.equal(pyDirectQ.data.claims.length, 0);
    assert.equal(pyDirectQ.data.events.length, 1);
    const pyDirectTrace = runPy(['trace', preArcCopy, 'claim', compMem.memoryId, '--json']);
    assert.equal(pyDirectTrace.data.ok, false);

    // --- Part B: Provable multi-source claim (B alone proves DB decision) -> regenerated cleanly with recomputed access ---
    const store2 = new MemoryCoreStore(d2);
    const side2 = createInMemorySidecar();
    const worker2 = new MemoryJobWorker({ store: store2, sidecar: side2.adapter });
    const q2 = new MemoryQueryEngine(store2);
    try {
      const [eA2, eB2] = store2.appendEvents(owner, 'kith_local', [
        {
          sourceEventId: 'p05b:a', kind: 'chat.user', actor: 'user',
          body: '我决定主库采用 SQLite，因为绝密代号火烈鸟_SECRET_2 需要离线部署', occurredAt: '2026-12-01T00:00:00.000Z',
          context: { workId: 'ws:secret' }, sensitivity: 'sensitive',
        },
        {
          sourceEventId: 'p05b:b', kind: 'chat.user', actor: 'user',
          body: '我决定主库采用 SQLite', occurredAt: '2026-12-02T00:00:00.000Z',
          context: { workId: 'ws:public_app' }, sensitivity: 'public',
        },
      ]);
      const mDb = store2.createMemory(owner, {
        memoryId: 'mem_db_multi', kind: 'decision', subjectKey: 'decision:database:primary:global',
        subject: '主库', value: '火烈鸟_SECRET_2 + 我决定主库采用 SQLite',
        appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'rule-v2',
        validFrom: '2026-12-01T00:00:00.000Z', sourceEventIds: [eA2.eventId, eB2.eventId],
        metadata: { evidenceQuote: '绝密代号火烈鸟_SECRET_2' },
      });
      await worker2.tick();
      await exportArchive(store2, preArc2);

      store2.forgetSource(owner, { targetKind: 'event', targetId: eA2.eventId, operationId: 'op_p05b_a' });
      const tombA2 = path.join(d2, 'tomb-a2.jsonl');
      exportTombstoneLog(store2, tombA2);

      await worker2.tick();
      const regenDb = store2.getMemoryById(owner, mDb.memoryId, 1);
      assert.equal(regenDb.status, 'active');
      assert.equal(regenDb.value, '我决定主库采用 SQLite');
      assert.equal(regenDb.value.includes('火烈鸟_SECRET_2'), false);
      assert.deepEqual(regenDb.sourceEventIds, [eB2.eventId]);
      assert.equal(regenDb.appliesTo, 'ws:public_app', 'appliesTo must be recomputed strictly from remaining B');
      assert.equal(regenDb.sensitivity, 'public', 'sensitivity must be recomputed strictly from remaining B');
      assert.equal(JSON.stringify(regenDb.metadata ?? {}).includes('火烈鸟_SECRET_2'), false);
      assert.equal(q2.recall({ query: '火烈鸟_SECRET_2' }, sup).items.length, 0);
      assert.equal(q2.recall({ query: 'SQLite', workHint: 'ws:public_app' }, { ownerId: owner, role: 'work-scoped-reader', workId: 'ws:public_app', allowedSensitivities: ['public'] }).items.some((i) => i.id === mDb.memoryId), true);
      assert.equal(side2.docs.get(`memory:${mDb.memoryId}:r1`)?.text.includes('火烈鸟_SECRET_2'), false);
      assert.equal(side2.docs.get(`memory:${mDb.memoryId}:r1`)?.text.includes('SQLite'), true);
      assert.ok(store2.db.prepare(`SELECT 1 FROM jobs WHERE target_id = ? AND action = 'upsert_memory'`).get(mDb.memoryId));

      // Archive restore also runs evidence-only regeneration on provable multi-source claim!
      importArchive(preArc2, resDir2, { tombstoneLogPath: tombA2 });
      const restored2 = new MemoryCoreStore(resDir2);
      try {
        const rmDb = restored2.getMemoryById(owner, mDb.memoryId, 1);
        assert.equal(rmDb.status, 'active');
        assert.equal(rmDb.value, '我决定主库采用 SQLite');
        assert.deepEqual(rmDb.sourceEventIds, [eB2.eventId]);
        assert.equal(rmDb.appliesTo, 'ws:public_app');
        assert.equal(rmDb.sensitivity, 'public');
      } finally {
        restored2.close();
      }
    } finally {
      store2.close();
    }

    // --- Part C: Worker WITHOUT sidecar still runs local regenerate_memory jobs ---
    const storeNoSide = new MemoryCoreStore(dNoSidecar);
    const workerNoSide = new MemoryJobWorker({ store: storeNoSide });
    try {
      const [ea, eb] = storeNoSide.appendEvents(owner, 'kith_local', [
        { sourceEventId: 'ns:a', kind: 'chat.user', actor: 'user', body: '我决定主库采用 SQLite，秘密X', occurredAt: '2026-12-01T00:00:00Z', sensitivity: 'sensitive' },
        { sourceEventId: 'ns:b', kind: 'chat.user', actor: 'user', body: '我决定主库采用 SQLite', occurredAt: '2026-12-02T00:00:00Z', sensitivity: 'public' },
      ]);
      const mNs = storeNoSide.createMemory(owner, {
        memoryId: 'mem_noside', kind: 'decision', subjectKey: 'decision:database:primary:global',
        subject: '主库', value: '秘密X + SQLite', appliesTo: 'global', basis: 'user_explicit',
        generatorVersion: 'rule-v2', validFrom: '2026-12-01T00:00:00Z', sourceEventIds: [ea.eventId, eb.eventId],
      });
      storeNoSide.forgetSource(owner, { targetKind: 'event', targetId: ea.eventId, operationId: 'op_ns_a' });
      assert.equal(storeNoSide.getMemoryById(owner, mNs.memoryId, 1).status, 'quarantined');
      await workerNoSide.tick();
      const restoredNs = storeNoSide.getMemoryById(owner, mNs.memoryId, 1);
      assert.equal(restoredNs.status, 'active');
      assert.equal(restoredNs.value, '我决定主库采用 SQLite');
      assert.equal(restoredNs.sensitivity, 'public');
    } finally {
      storeNoSide.close();
    }
  } finally {
    store.close();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('P0 #6: identity hierarchy prevents same-turn over-forgetting and dedup enforces compartment conflict & monotonic sensitivity upgrade', () => {
  const dir = tmpDir('kms-b2-p06-');
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const owner = 'owner_p06';

  try {
    // 1. Explicit originMessageId: 3 distinct notes in same (conv, turn, actor) NEVER cascade-delete or tombstone a 4th note!
    const [n1, n2, n3] = store.appendEvents(owner, 'mcp_client', [
      { sourceEventId: 'n:1', kind: 'assistant_note', actor: 'assistant', body: '第一条同轮笔记 alpha', occurredAt: '2026-12-20T01:00:00.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_1', originMessageId: 'omsg_1', workId: 'main' } },
      { sourceEventId: 'n:2', kind: 'assistant_note', actor: 'assistant', body: '第二条同轮笔记 beta', occurredAt: '2026-12-20T01:00:01.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_1', originMessageId: 'omsg_2', workId: 'main' } },
      { sourceEventId: 'n:3', kind: 'assistant_note', actor: 'assistant', body: '第三条同轮笔记 gamma', occurredAt: '2026-12-20T01:00:02.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_1', originMessageId: 'omsg_3', workId: 'main' } },
    ]);
    assert.equal(n1.status, 'inserted');
    assert.equal(n2.status, 'inserted');
    assert.equal(n3.status, 'inserted');

    const fg1 = store.forgetSource(owner, { targetKind: 'event', targetId: n1.eventId, operationId: 'op_p06_n1' });
    assert.deepEqual(fg1.affectedEventIds, [n1.eventId], 'Forgetting n1 must NOT cascade-delete n2 or n3');
    assert.equal(store.getEventById(owner, n2.eventId).deletedAt, null);
    assert.equal(store.getEventById(owner, n3.eventId).deletedAt, null);

    const [n4] = store.appendEvents(owner, 'mcp_client', [
      { sourceEventId: 'n:4', kind: 'assistant_note', actor: 'assistant', body: '第四条同轮新笔记 delta', occurredAt: '2026-12-20T01:00:03.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_1', originMessageId: 'omsg_4', workId: 'main' } },
    ]);
    assert.equal(n4.status, 'inserted', 'New distinct note in same turn must NOT be tombstoned');

    // Cross-source mirror with SAME originMessageId MUST still be tombstoned!
    const [n1Mirror] = store.appendEvents(owner, 'codex_local', [
      { sourceEventId: 'cx:n1', kind: 'chat.assistant', actor: 'assistant', body: '第一条同轮笔记 alpha', occurredAt: '2026-12-20T01:00:00.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_1', originMessageId: 'omsg_1', workId: 'main' } },
    ]);
    assert.equal(n1Mirror.status, 'tombstoned');

    // Strong originMessageId conflict: even identical body in same turn with DIFFERENT originMessageId must NOT merge!
    const [ok1, ok2] = store.appendEvents(owner, 'mcp_client', [
      { sourceEventId: 'ok:1', kind: 'chat.user', actor: 'user', body: '收到', occurredAt: '2026-12-20T01:05:00.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_ok', originMessageId: 'm_ok_1', workId: 'main' } },
      { sourceEventId: 'ok:2', kind: 'chat.user', actor: 'user', body: '收到', occurredAt: '2026-12-20T01:05:01.000Z', context: { conversationId: 'conv_turn', turnId: 'turn_ok', originMessageId: 'm_ok_2', workId: 'main' } },
    ]);
    assert.equal(ok1.status, 'inserted');
    assert.equal(ok2.status, 'inserted');
    assert.notEqual(ok1.eventId, ok2.eventId);

    // 2. Absent originMessageId: canonical_turn includes body hash so distinct notes in same turn stay isolated, while true mirror deduplicates & propagates forget!
    const [w1, w2] = store.appendEvents(owner, 'mcp_client', [
      { sourceEventId: 'w:1', kind: 'assistant_note', actor: 'assistant', body: '无消息ID笔记一', occurredAt: '2026-12-20T02:00:00.000Z', context: { conversationId: 'conv_weak', turnId: 'turn_w', workId: 'main' } },
      { sourceEventId: 'w:2', kind: 'assistant_note', actor: 'assistant', body: '无消息ID笔记二', occurredAt: '2026-12-20T02:00:01.000Z', context: { conversationId: 'conv_weak', turnId: 'turn_w', workId: 'main' } },
    ]);
    // True cross-source mirror of w2 deduplicates:
    const [w2Mirror] = store.appendEvents(owner, 'codex_local', [
      { sourceEventId: 'cx:w2', kind: 'chat.assistant', actor: 'assistant', body: '无消息ID笔记二', occurredAt: '2026-12-20T02:00:02.000Z', context: { conversationId: 'conv_weak', turnId: 'turn_w', workId: 'main' } },
    ]);
    assert.equal(w2Mirror.status, 'deduplicated');
    assert.equal(w2Mirror.eventId, w2.eventId);

    const fgW1 = store.forgetSource(owner, { targetKind: 'event', targetId: w1.eventId, operationId: 'op_p06_w1' });
    assert.deepEqual(fgW1.affectedEventIds, [w1.eventId]);
    assert.equal(store.getEventById(owner, w2.eventId).deletedAt, null);
    const [w3] = store.appendEvents(owner, 'mcp_client', [
      { sourceEventId: 'w:3', kind: 'assistant_note', actor: 'assistant', body: '无消息ID笔记三', occurredAt: '2026-12-20T02:00:03.000Z', context: { conversationId: 'conv_weak', turnId: 'turn_w', workId: 'main' } },
    ]);
    assert.equal(w3.status, 'inserted');
    const [w1Replay] = store.appendEvents(owner, 'codex_local', [
      { sourceEventId: 'cx:w1', kind: 'chat.assistant', actor: 'assistant', body: '无消息ID笔记一', occurredAt: '2026-12-20T02:00:09.000Z', context: { conversationId: 'conv_weak', turnId: 'turn_w', workId: 'main' } },
    ]);
    assert.equal(w1Replay.status, 'tombstoned');

    // 3. Sensitivity monotonic upgrade on PRIMARY KEY dedup + derived memory reconciliation:
    const [sPub] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'sens:pk:1', kind: 'chat.user', actor: 'user',
      body: '敏感升级测试正文 PK_UPGRADE', occurredAt: '2026-12-20T03:00:00.000Z',
      context: { workId: 'ws:alpha' }, sensitivity: 'public',
    }]);
    const mPk = store.createMemory(owner, {
      memoryId: 'mem_pk_sens', kind: 'fact', subjectKey: 'pk:sens', subject: '测试',
      value: '敏感升级记忆 PK_UPGRADE', appliesTo: 'ws:alpha', sensitivity: 'public',
      basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-20T03:00:00.000Z',
      sourceEventIds: [sPub.eventId],
    });
    assert.equal(mPk.sensitivity, 'public');
    const pubReader = { ownerId: owner, role: 'work-scoped-reader', workId: 'ws:alpha', allowedSensitivities: ['public'] };
    assert.equal(query.recall({ query: 'PK_UPGRADE' }, pubReader).items.length, 2);

    const beforeUpgradeSeq = store.currentSeq(owner);
    const [sUp] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'sens:pk:1', kind: 'chat.user', actor: 'user',
      body: '敏感升级测试正文 PK_UPGRADE', occurredAt: '2026-12-20T03:00:00.000Z',
      context: { workId: 'ws:alpha' }, sensitivity: 'sensitive',
    }]);
    assert.equal(sUp.status, 'deduplicated');
    assert.equal(sUp.eventId, sPub.eventId);
    assert.equal(store.getEventById(owner, sPub.eventId).sensitivity, 'sensitive');
    assert.equal(store.getMemoryById(owner, mPk.memoryId, 1).sensitivity, 'sensitive');
    assert.equal(query.recall({ query: 'PK_UPGRADE' }, pubReader).items.length, 0, 'Upgraded sensitive event & memory must be hidden from public reader');
    const upChanges = store.listChanges(owner, beforeUpgradeSeq, 20);
    assert.ok(upChanges.some((c) => c.targetKind === 'event' && c.targetId === sPub.eventId && c.operation === 'event_reclassified'));
    assert.ok(upChanges.some((c) => c.targetKind === 'memory' && c.targetId === mPk.memoryId && c.operation === 'memory_reclassified'));

    // Re-submitting as public MUST NOT downgrade sensitive!
    const [sDown] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'sens:pk:1', kind: 'chat.user', actor: 'user',
      body: '敏感升级测试正文 PK_UPGRADE', occurredAt: '2026-12-20T03:00:00.000Z',
      context: { workId: 'ws:alpha' }, sensitivity: 'public',
    }]);
    assert.equal(sDown.status, 'deduplicated');
    assert.equal(store.getEventById(owner, sPub.eventId).sensitivity, 'sensitive');

    // 4. Sensitivity monotonic upgrade on CANONICAL DUPLICATE dedup:
    const [cPub] = store.appendEvents(owner, 'mcp_client', [{
      sourceEventId: 'sens:can:1', kind: 'chat.user', actor: 'user',
      body: '跨源敏感升级正文 CAN_UPGRADE', occurredAt: '2026-12-20T04:00:00.000Z',
      context: { conversationId: 'conv_sens', originMessageId: 'om_sens_1', workId: 'ws:alpha' }, sensitivity: 'public',
    }]);
    const mCan = store.createMemory(owner, {
      memoryId: 'mem_can_sens', kind: 'fact', subjectKey: 'can:sens', subject: '跨源',
      value: '跨源记忆 CAN_UPGRADE', appliesTo: 'ws:alpha', sensitivity: 'public',
      basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-20T04:00:00.000Z',
      sourceEventIds: [cPub.eventId],
    });
    const [cUp] = store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'cx:can:1', kind: 'chat.user', actor: 'user',
      body: '跨源敏感升级正文 CAN_UPGRADE', occurredAt: '2026-12-20T04:00:00.000Z',
      context: { conversationId: 'conv_sens', originMessageId: 'om_sens_1', workId: 'ws:alpha' }, sensitivity: 'sensitive',
    }]);
    assert.equal(cUp.status, 'deduplicated');
    assert.equal(cUp.eventId, cPub.eventId);
    assert.equal(store.getEventById(owner, cPub.eventId).sensitivity, 'sensitive');
    assert.equal(store.getMemoryById(owner, mCan.memoryId, 1).sensitivity, 'sensitive');
    assert.equal(query.recall({ query: 'CAN_UPGRADE' }, pubReader).items.length, 0);

    // 5. Compartment mismatch returns conflict (compartment_mismatch) on BOTH primary key and canonical duplicate:
    const [pkCompConflict] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'sens:pk:1', kind: 'chat.user', actor: 'user',
      body: '敏感升级测试正文 PK_UPGRADE', occurredAt: '2026-12-20T03:00:00.000Z',
      context: { workId: 'ws:beta' }, sensitivity: 'sensitive',
    }]);
    assert.equal(pkCompConflict.status, 'conflict');
    assert.equal(pkCompConflict.error, 'compartment_mismatch');

    const [canCompConflict] = store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'cx:can:beta', kind: 'chat.user', actor: 'user',
      body: '跨源敏感升级正文 CAN_UPGRADE', occurredAt: '2026-12-20T04:00:00.000Z',
      context: { conversationId: 'conv_sens', originMessageId: 'om_sens_1', workId: 'ws:beta' }, sensitivity: 'sensitive',
    }]);
    assert.equal(canCompConflict.status, 'conflict');
    assert.equal(canCompConflict.error, 'compartment_mismatch');
    assert.equal(store.getEventById(owner, cPub.eventId).context.workId, 'ws:alpha');
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P1 #7: bitemporal ordering keeps 2025->2026 and 2026->2025 parity, rejects late withdrawals, and enforces INVALID_TEMPORAL_INTERVAL', async () => {
  const dFwd = tmpDir('kms-b2-p17-fwd-');
  const dRev = tmpDir('kms-b2-p17-rev-');
  const d3 = tmpDir('kms-b2-p17-3hop-');
  const sFwd = new MemoryCoreStore(dFwd);
  const sRev = new MemoryCoreStore(dRev);
  const s3 = new MemoryCoreStore(d3);
  const owner = 'owner_p17';
  const sup = { ownerId: owner, role: 'supervisor-reader' };

  const runPair = async (store, order) => {
    const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
    const ev2025Rule = { sourceEventId: 'r:2025', kind: 'chat.user', actor: 'user', body: '允许自动发布', occurredAt: '2025-01-01T00:00:00.000Z', ingestMode: 'backfill', context: { workId: 'main' } };
    const ev2026Rule = { sourceEventId: 'r:2026', kind: 'chat.user', actor: 'user', body: '以后不要自动发布', occurredAt: '2026-12-20T00:00:00.000Z', ingestMode: 'live', context: { workId: 'main' } };
    const ev2025Lang = { sourceEventId: 'l:2025', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T00:00:00.000Z', ingestMode: 'backfill', context: { workId: 'main' } };
    const ev2026Lang = { sourceEventId: 'l:2026', kind: 'chat.user', actor: 'user', body: '我偏好用英文直接风格回复', occurredAt: '2026-12-20T00:00:00.000Z', ingestMode: 'live', context: { workId: 'main' } };

    if (order === 'forward') {
      store.appendEvents(owner, 'kith', [ev2025Rule, ev2025Lang], { ingestMode: 'backfill' });
      await worker.extractPendingForOwner(owner);
      store.appendEvents(owner, 'kith', [ev2026Rule, ev2026Lang], { ingestMode: 'live' });
      await worker.extractPendingForOwner(owner);
    } else {
      store.appendEvents(owner, 'kith', [ev2026Rule, ev2026Lang], { ingestMode: 'live' });
      await worker.extractPendingForOwner(owner);
      store.appendEvents(owner, 'kith', [ev2025Rule, ev2025Lang], { ingestMode: 'backfill' });
      await worker.extractPendingForOwner(owner);
      // Replay older + newer statements via new source events to confirm idempotency:
      store.appendEvents(owner, 'kith_replay', [
        { ...ev2025Rule, sourceEventId: 'r:2025:rep' },
        { ...ev2026Rule, sourceEventId: 'r:2026:rep' },
      ], { ingestMode: 'backfill' });
      await worker.extractPendingForOwner(owner);
    }
    return worker;
  };

  try {
    await runPair(sFwd, 'forward');
    const revWorker = await runPair(sRev, 'reverse');

    const qFwd = new MemoryQueryEngine(sFwd);
    const qRev = new MemoryQueryEngine(sRev);

    // 1. Both ingestion orders yield identical active rule & language preference:
    const activeRuleFwd = sFwd.db.prepare(`SELECT value, valid_from, valid_to FROM memories WHERE owner_id = ? AND kind = 'rule' AND status = 'active'`).get(owner);
    const activeRuleRev = sRev.db.prepare(`SELECT value, valid_from, valid_to FROM memories WHERE owner_id = ? AND kind = 'rule' AND status = 'active'`).get(owner);
    assert.deepEqual({ ...activeRuleRev }, { ...activeRuleFwd });
    assert.match(activeRuleRev.value, /禁止\/需确认/);
    assert.equal(activeRuleRev.valid_from, '2026-12-20T00:00:00.000Z');
    assert.equal(activeRuleRev.valid_to, null);

    const activeLangFwd = sFwd.db.prepare(`SELECT value, valid_from, valid_to FROM memories WHERE owner_id = ? AND kind = 'preference' AND status = 'active'`).get(owner);
    const activeLangRev = sRev.db.prepare(`SELECT value, valid_from, valid_to FROM memories WHERE owner_id = ? AND kind = 'preference' AND status = 'active'`).get(owner);
    assert.deepEqual({ ...activeLangRev }, { ...activeLangFwd });
    assert.match(activeLangRev.value, /英文/);

    // 2. Both ingestion orders yield identical historical point-in-time slices (asOf 2025-06-01 AND asOf 2026-12-25):
    const hist2025Fwd = qFwd.recall({ query: '自动发布', asOf: '2025-06-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
    const hist2025Rev = qRev.recall({ query: '自动发布', asOf: '2025-06-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(hist2025Fwd.length, 1);
    assert.equal(hist2025Rev.length, 1);
    assert.equal(hist2025Rev[0].text, hist2025Fwd[0].text);
    assert.match(hist2025Rev[0].text, /允许/);

    const histLangFwd = qFwd.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
    const histLangRev = qRev.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(histLangFwd.length, 1);
    assert.equal(histLangRev.length, 1);
    assert.match(histLangRev[0].text, /中文/);

    // knownAt-only query after reverse backfill still resolves to the 2026 active claim (not rev 2 historical slice!):
    const knownNowRev = qRev.recall({ query: '风格回复', knownAt: new Date(Date.now() + 5000).toISOString() }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(knownNowRev.length, 1);
    assert.match(knownNowRev[0].text, /英文/);

    // 3. ZERO inverted intervals across ALL memory rows in both stores:
    for (const st of [sFwd, sRev]) {
      const rows = st.db.prepare('SELECT memory_id, revision, valid_from, valid_to FROM memories WHERE owner_id = ?').all(owner);
      assert.ok(rows.length >= 4);
      for (const r of rows) {
        if (r.valid_to !== null) {
          assert.ok(Date.parse(r.valid_to) >= Date.parse(r.valid_from), `Inverted interval on ${r.memory_id}@r${r.revision}: ${r.valid_from} -> ${r.valid_to}`);
        }
      }
    }

    // 4. Subsequent 2027 evolution on reverse-populated store succeeds cleanly (no REVISION_CONFLICT or PK collision):
    sRev.appendEvents(owner, 'kith', [{
      sourceEventId: 'r:2027', kind: 'chat.user', actor: 'user',
      body: '以后允许自动发布', occurredAt: '2027-01-01T00:00:00.000Z', context: { workId: 'main' },
    }]);
    await revWorker.extractPendingForOwner(owner);
    const active2027 = sRev.db.prepare(`SELECT revision, value, valid_from FROM memories WHERE owner_id = ? AND kind = 'rule' AND status = 'active' AND recorded_to IS NULL`).get(owner);
    assert.ok(active2027.revision > 1);
    assert.match(active2027.value, /允许/);

    // 5. Late older withdraw MUST NOT withdraw newer active claim, whereas newer withdraw succeeds:
    sRev.appendEvents(owner, 'kith', [{
      sourceEventId: 'wd:old', kind: 'chat.user', actor: 'user',
      body: '撤销规则', occurredAt: '2025-05-01T00:00:00.000Z',
      metadata: { extractedMemories: [{ kind: 'rule', subjectKey: 'policy:publish:global', subject: 'publish 执行策略', value: '撤销', operation: 'withdraw' }] },
    }], { ingestMode: 'backfill' });
    await revWorker.extractPendingForOwner(owner);
    assert.ok(sRev.db.prepare(`SELECT 1 FROM memories WHERE owner_id = ? AND kind = 'rule' AND status = 'active'`).get(owner), 'Older withdraw must NOT kill newer 2027 active rule');

    sRev.appendEvents(owner, 'kith', [{
      sourceEventId: 'wd:new', kind: 'chat.user', actor: 'user',
      body: '撤销规则', occurredAt: '2027-06-01T00:00:00.000Z',
      metadata: { extractedMemories: [{ kind: 'rule', subjectKey: 'policy:publish:global', subject: 'publish 执行策略', value: '撤销', operation: 'withdraw' }] },
    }]);
    await revWorker.extractPendingForOwner(owner);
    assert.equal(sRev.db.prepare(`SELECT COUNT(*) AS c FROM memories WHERE owner_id = ? AND kind = 'rule' AND status = 'active'`).get(owner).c, 0);

    // 6. 3-hop out-of-order ingestion (2026 -> 2024 -> 2025) produces contiguous non-overlapping history:
    const w3 = new MemoryJobWorker({ store: s3, extractor: new RuleBasedMemoryExtractor() });
    const q3 = new MemoryQueryEngine(s3);
    s3.appendEvents(owner, 'kith', [{ sourceEventId: 'd:2026', kind: 'decision', actor: 'user', body: '我决定主库采用 SQLite', occurredAt: '2026-01-01T00:00:00.000Z' }]);
    await w3.extractPendingForOwner(owner);
    s3.appendEvents(owner, 'kith', [{ sourceEventId: 'd:2024', kind: 'decision', actor: 'user', body: '我决定主库采用 MySQL', occurredAt: '2024-01-01T00:00:00.000Z' }], { ingestMode: 'backfill' });
    await w3.extractPendingForOwner(owner);
    s3.appendEvents(owner, 'kith', [{ sourceEventId: 'd:2025', kind: 'decision', actor: 'user', body: '我决定主库采用 PostgreSQL', occurredAt: '2025-01-01T00:00:00.000Z' }], { ingestMode: 'backfill' });
    await w3.extractPendingForOwner(owner);
    assert.match(q3.recall({ query: '主库', asOf: '2024-06-01T00:00:00.000Z' }, sup).items.find((i) => i.targetKind === 'memory').text, /MySQL/);
    assert.match(q3.recall({ query: '主库', asOf: '2025-06-01T00:00:00.000Z' }, sup).items.find((i) => i.targetKind === 'memory').text, /PostgreSQL/);
    assert.match(q3.recall({ query: '主库', asOf: '2026-06-01T00:00:00.000Z' }, sup).items.find((i) => i.targetKind === 'memory').text, /SQLite/);

    // 7. Hard invariant: direct createMemory / correctMemory reject validTo < validFrom with INVALID_TEMPORAL_INTERVAL (400)!
    const [eSeed] = s3.appendEvents(owner, 'kith', [{ sourceEventId: 'inv:1', kind: 'chat.user', actor: 'user', body: '测试区间', occurredAt: '2026-05-01T00:00:00.000Z' }]);
    assert.throws(() => s3.createMemory(owner, {
      memoryId: 'mem_inv_create', kind: 'fact', subjectKey: 'inv:c', subject: 's', value: 'v',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T00:00:00.000Z', validTo: '2025-01-01T00:00:00.000Z',
      sourceEventIds: [eSeed.eventId],
    }), (err) => err.code === 'INVALID_TEMPORAL_INTERVAL' && err.statusCode === 400);

    const validMem = s3.createMemory(owner, {
      memoryId: 'mem_inv_corr', kind: 'fact', subjectKey: 'inv:k', subject: 's', value: 'v1',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T00:00:00.000Z', sourceEventIds: [eSeed.eventId],
    });
    assert.throws(() => s3.correctMemory(owner, {
      memoryId: validMem.memoryId, expectedRevision: 1, value: 'v2',
      basis: 'user_explicit', effectiveFrom: '2025-01-01T00:00:00.000Z',
      sourceEventIds: [eSeed.eventId],
    }), (err) => err.code === 'INVALID_TEMPORAL_INTERVAL' && err.statusCode === 400);
  } finally {
    sFwd.close();
    sRev.close();
    s3.close();
    for (const d of [dFwd, dRev, d3]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('P1 #8: POST /v1/sync/check-events contract and lineage-bound sync-harnesses (mismatch, diverged, catchup, accept-rollback, v2 upgrade)', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const workDir = mk('kms-b2-p18-work-');
  const dSrc = mk('kms-b2-p18-src-');
  const arcDir = mk('kms-b2-p18-arc-');
  const dCatchup = mk('kms-b2-p18-catchup-');
  const dRollback = mk('kms-b2-p18-rollback-');
  const dForeign = mk('kms-b2-p18-foreign-');
  const codexRoot = path.join(workDir, 'sessions');
  fs.mkdirSync(codexRoot, { recursive: true });
  const stateFile = path.join(workDir, 'state.json');
  const stateCatchup = path.join(workDir, 'state-catchup.json');
  const stateRollback = path.join(workDir, 'state-rollback.json');
  const envSrc = path.join(workDir, 'src.env');
  const envCatchup = path.join(workDir, 'catchup.env');
  const envRollback = path.join(workDir, 'rollback.env');
  const envForeign = path.join(workDir, 'foreign.env');
  const tombLog = path.join(workDir, 'latest-tombstones.jsonl');

  const owner = 'owner_p18';
  const daemonSrc = await startMemoryDaemon({ dataDir: dSrc, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  let daemonCatchup;
  let daemonRollback;
  let daemonForeign;

  try {
    const codexTokSrc = daemonSrc.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] }, 'codex').token;
    const syncTokSrc = daemonSrc.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sync').token;
    const supTokSrc = daemonSrc.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    fs.writeFileSync(envSrc, `MEMORY_CLIENT_CODEX_TOKEN=${codexTokSrc}\n`, { mode: 0o600 });

    // --- Part A: POST /v1/sync/check-events auth, bounds, and canonical tombstone classification ---
    // Forbidden for supervisor-reader:
    const r403 = await fetch(`${daemonSrc.url}/v1/sync/check-events`, {
      method: 'POST', headers: { Authorization: `Bearer ${supTokSrc}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sourceId: 'codex_local', sourceEventIds: ['x'] }),
    });
    assert.equal(r403.status, 403);

    // SourceId lock enforced for harness-client:
    const rSrcLock = await fetch(`${daemonSrc.url}/v1/sync/check-events`, {
      method: 'POST', headers: { Authorization: `Bearer ${codexTokSrc}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sourceId: 'agy_local', sourceEventIds: ['x'] }),
    });
    assert.equal(rSrcLock.status, 403);

    // Max 500 items bound enforced:
    const tooMany = Array.from({ length: 501 }, (_, i) => `id_${i}`);
    const r501 = await fetch(`${daemonSrc.url}/v1/sync/check-events`, {
      method: 'POST', headers: { Authorization: `Bearer ${syncTokSrc}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sourceId: 'kith_local', sourceEventIds: tooMany }),
    });
    assert.equal(r501.status, 400);

    // Seed Event 1 in Codex file, sync via --apply, then export archive snapshot!
    const sessFile = path.join(codexRoot, 'sess.jsonl');
    const lineMeta = JSON.stringify({ type: 'session_meta', payload: { session_id: 's_p18', cwd: '/Users/dev/p18' } });
    const line1 = codexMsgLine({ timestamp: '2026-12-20T01:00:00.000Z', role: 'user', id: 'm1', text: '第一条归档前事件' });
    const line2 = codexMsgLine({ timestamp: '2026-12-20T02:00:00.000Z', role: 'user', id: 'm2', text: '第二条将被遗忘的事件' });
    const line3 = codexMsgLine({ timestamp: '2026-12-20T03:00:00.000Z', role: 'user', id: 'm3', text: '第三条归档后应追平的事件' });
    fs.writeFileSync(sessFile, [lineMeta, line1].join('\n') + '\n');

    const sync1 = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonSrc.url,
      '--env-file', envSrc, '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(sync1.status, 0, sync1.stderr);
    const st1 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(st1.version, 3);
    assert.equal(st1.lineage.datasetId, daemonSrc.store.getDatasetInfo().datasetId);
    assert.equal(st1.lineage.epoch, 1);

    // Archive snapshot contains ONLY Event 1!
    await exportArchive(daemonSrc.store, arcDir);

    // Append Event 2 and Event 3 and sync them to Daemon 1:
    fs.writeFileSync(sessFile, [lineMeta, line1, line2, line3].join('\n') + '\n');
    const sync2 = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonSrc.url,
      '--env-file', envSrc, '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(sync2.status, 0, sync2.stderr);
    assert.equal(JSON.parse(sync2.stdout).results[0].inserted, 2);

    // Forget Event 2 on Daemon 1 (also verifies canonical tombstone via check-events) and export latest tombstones:
    const ev2Row = daemonSrc.store.db.prepare('SELECT event_id FROM events WHERE source_event_id = ?').get('codex:s_p18:id:m2:user');
    daemonSrc.store.forgetSource(owner, { targetKind: 'event', targetId: ev2Row.event_id, operationId: 'op_p18_m2' });
    exportTombstoneLog(daemonSrc.store, tombLog);

    // Verify /v1/sync/check-events classifies present, tombstoned, missing accurately (read-only):
    const seqBeforeCheck = daemonSrc.store.currentSeq(owner);
    const checkRes = await fetch(`${daemonSrc.url}/v1/sync/check-events`, {
      method: 'POST', headers: { Authorization: `Bearer ${codexTokSrc}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'codex_local',
        items: [
          { sourceEventId: 'codex:s_p18:id:m1:user', kind: 'chat.user', actor: 'user', body: '第一条归档前事件', occurredAt: '2026-12-20T01:00:00.000Z', conversationId: 's_p18', originMessageId: 'm1' },
          { sourceEventId: 'codex:s_p18:id:m2:user', kind: 'chat.user', actor: 'user', body: '第二条将被遗忘的事件', occurredAt: '2026-12-20T02:00:00.000Z', conversationId: 's_p18', originMessageId: 'm2' },
          { sourceEventId: 'codex:s_p18:id:never_synced:user' },
        ],
      }),
    });
    assert.equal(checkRes.status, 200);
    const checkJson = await checkRes.json();
    assert.equal(checkJson.datasetId, daemonSrc.store.getDatasetInfo().datasetId);
    assert.equal(checkJson.committedSeq, seqBeforeCheck);
    assert.deepEqual(checkJson.present, ['codex:s_p18:id:m1:user']);
    assert.deepEqual(checkJson.tombstoned, ['codex:s_p18:id:m2:user']);
    assert.deepEqual(checkJson.missing, ['codex:s_p18:id:never_synced:user']);
    assert.equal(daemonSrc.store.currentSeq(owner), seqBeforeCheck, '/v1/sync/check-events must be strictly read-only');

    // --- Part B: Restore old archive + latest tombstones -> lineage_diverged (exit 4) -> catchup & accept-rollback ---
    importArchive(arcDir, dCatchup, { tombstoneLogPath: tombLog });
    importArchive(arcDir, dRollback, { tombstoneLogPath: tombLog });
    daemonCatchup = await startMemoryDaemon({ dataDir: dCatchup, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    daemonRollback = await startMemoryDaemon({ dataDir: dRollback, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    daemonForeign = await startMemoryDaemon({ dataDir: dForeign, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

    const tokCatchup = daemonCatchup.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] }, 'codex').token;
    const tokRollback = daemonRollback.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] }, 'codex').token;
    const tokForeign = daemonForeign.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] }, 'codex').token;
    fs.writeFileSync(envCatchup, `MEMORY_CLIENT_CODEX_TOKEN=${tokCatchup}\n`, { mode: 0o600 });
    fs.writeFileSync(envRollback, `MEMORY_CLIENT_CODEX_TOKEN=${tokRollback}\n`, { mode: 0o600 });
    fs.writeFileSync(envForeign, `MEMORY_CLIENT_CODEX_TOKEN=${tokForeign}\n`, { mode: 0o600 });
    fs.copyFileSync(stateFile, stateCatchup);
    fs.copyFileSync(stateFile, stateRollback);

    // 1. Default run against restored daemon detects lineage divergence (ignoring unchanged file mtime/size!), exits 4, mutates nothing!
    const stBeforeDiv = fs.readFileSync(stateCatchup, 'utf8');
    const divRes = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonCatchup.url,
      '--env-file', envCatchup, '--state-file', stateCatchup, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(divRes.status, 4, `Expected exitCode 4 on lineage_diverged, got ${divRes.status}: ${divRes.stdout} ${divRes.stderr}`);
    const divJson = JSON.parse(divRes.stdout);
    assert.equal(divJson.ok, false);
    assert.equal(divJson.status, 'lineage_diverged');
    assert.equal(divJson.presentCount, 1);
    assert.equal(divJson.tombstonedCount, 1);
    assert.equal(divJson.missingCount, 1);
    assert.deepEqual(divJson.missing, ['codex:s_p18:id:m3:user']);
    assert.equal(fs.readFileSync(stateCatchup, 'utf8'), stBeforeDiv, 'lineage_diverged must not mutate stateFile');
    assert.equal(daemonCatchup.store.db.prepare('SELECT COUNT(*) AS c FROM events WHERE deleted_at IS NULL').get().c, 1);

    // 2. --reconcile-catchup --apply replays ONLY missing (Event 3), skips present (Event 1) & tombstoned (Event 2), updates lineage!
    const catchupRes = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'codex', '--base-url', daemonCatchup.url,
      '--env-file', envCatchup, '--state-file', stateCatchup, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(catchupRes.status, 0, catchupRes.stderr);
    const catchupJson = JSON.parse(catchupRes.stdout);
    assert.equal(catchupJson.ok, true);
    assert.equal(catchupJson.status, 'reconciled_catchup');
    assert.equal(catchupJson.results[0].sent, 1, 'Must send ONLY missing Event 3');
    assert.equal(catchupJson.results[0].inserted, 1);
    const aliveIds = daemonCatchup.store.db.prepare('SELECT source_event_id FROM events WHERE deleted_at IS NULL ORDER BY source_event_id').all().map((r) => r.source_event_id);
    assert.deepEqual(aliveIds, ['codex:s_p18:id:m1:user', 'codex:s_p18:id:m3:user']);
    const stAfterCatchup = JSON.parse(fs.readFileSync(stateCatchup, 'utf8'));
    assert.equal(stAfterCatchup.version, 3);
    // Scoped --harness codex catchup records per-harness lineage & per-file reconciledGenerationId while keeping global state.lineage at previousLineage:
    assert.equal(stAfterCatchup.lineage.generationId, daemonSrc.store.getDatasetInfo().generationId);
    assert.equal(stAfterCatchup.lineageByHarness.codex.generationId, daemonCatchup.store.getDatasetInfo().generationId);
    assert.equal(stAfterCatchup.lineageByHarness.codex.committedSeq, daemonCatchup.store.currentSeq(owner));
    assert.equal(stAfterCatchup.files[sessFile].reconciledGenerationId, daemonCatchup.store.getDatasetInfo().generationId);

    // Subsequent normal --apply is a clean no-op!
    const postCatchup = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonCatchup.url,
      '--env-file', envCatchup, '--state-file', stateCatchup, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(postCatchup.status, 0, postCatchup.stderr);
    assert.equal(JSON.parse(postCatchup.stdout).results[0].sent, 0);

    // 3. --accept-rollback --apply accepts restored baseline WITHOUT replaying Event 3, records rollbackAcceptedAt + skippedMissingCount!
    const rbRes = await runSyncCli([
      '--accept-rollback', '--apply', '--harness', 'codex', '--base-url', daemonRollback.url,
      '--env-file', envRollback, '--state-file', stateRollback, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(rbRes.status, 0, rbRes.stderr);
    const rbJson = JSON.parse(rbRes.stdout);
    assert.equal(rbJson.ok, true);
    assert.equal(rbJson.status, 'rollback_accepted');
    assert.equal(rbJson.skippedMissingCount, 1);
    assert.ok(rbJson.rollbackAcceptedAt);
    assert.equal(daemonRollback.store.db.prepare('SELECT COUNT(*) AS c FROM events WHERE deleted_at IS NULL').get().c, 1, 'Rollback accept must NOT replay Event 3');
    const stAfterRb = JSON.parse(fs.readFileSync(stateRollback, 'utf8'));
    assert.equal(stAfterRb.lineage.generationId, daemonRollback.store.getDatasetInfo().generationId);
    assert.equal(stAfterRb.skippedMissingCount, 1);
    assert.ok(stAfterRb.rollbackAcceptedAt);

    // Appending a brand-new Event 4 after accepting rollback syncs ONLY Event 4!
    const line4 = codexMsgLine({ timestamp: '2026-12-20T04:00:00.000Z', role: 'user', id: 'm4', text: '第四条回退后新事件' });
    fs.writeFileSync(sessFile, [lineMeta, line1, line2, line3, line4].join('\n') + '\n');
    const postRbSync = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonRollback.url,
      '--env-file', envRollback, '--state-file', stateRollback, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(postRbSync.status, 0, postRbSync.stderr);
    assert.equal(JSON.parse(postRbSync.stdout).results[0].inserted, 1);
    const rbAliveIds = daemonRollback.store.db.prepare('SELECT source_event_id FROM events WHERE deleted_at IS NULL ORDER BY source_event_id').all().map((r) => r.source_event_id);
    assert.deepEqual(rbAliveIds, ['codex:s_p18:id:m1:user', 'codex:s_p18:id:m4:user']);

    // 4. Dataset mismatch (different datasetId) REFUSES replay with exitCode 3 even with --reconcile-catchup or --accept-rollback!
    for (const extraArgs of [['--apply'], ['--reconcile-catchup', '--apply'], ['--accept-rollback', '--apply']]) {
      const mm = await runSyncCli([
        ...extraArgs, '--harness', 'codex', '--base-url', daemonForeign.url,
        '--env-file', envForeign, '--state-file', stateFile, '--codex-root', codexRoot,
      ], { HOME: workDir });
      assert.equal(mm.status, 3, `Expected exitCode 3 on dataset_mismatch for ${extraArgs.join(' ')}, got ${mm.status}`);
      const mmJson = JSON.parse(mm.stdout);
      assert.equal(mmJson.ok, false);
      assert.equal(mmJson.status, 'dataset_mismatch');
    }
    assert.equal(daemonForeign.store.db.prepare('SELECT COUNT(*) AS c FROM events').get().c, 0, 'Foreign dataset must receive 0 writes');

    // 5. Legacy v2 state file upgrades cleanly to v3 with bound lineage:
    const v2StateFile = path.join(workDir, 'v2-state.json');
    fs.writeFileSync(v2StateFile, JSON.stringify({ version: 2, files: {}, pendingConflicts: [] }));
    const v2Res = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonForeign.url,
      '--env-file', envForeign, '--state-file', v2StateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(v2Res.status, 0, v2Res.stderr);
    const v3Upgraded = JSON.parse(fs.readFileSync(v2StateFile, 'utf8'));
    assert.equal(v3Upgraded.version, 3);
    assert.equal(v3Upgraded.lineage.datasetId, daemonForeign.store.getDatasetInfo().datasetId);

    // 6. Symlinked CLI invocation executes main() instead of silently exiting 0 (both sync-harnesses and check-architecture):
    const symSync = path.join(workDir, 'symlink sync-harnesses.mjs');
    fs.symlinkSync(SYNC_SCRIPT, symSync);
    let symSyncExit = 0;
    let symSyncOut = '';
    try {
      const r = await execFileAsync(process.execPath, [symSync, '--harness', 'invalid'], { encoding: 'utf8' });
      symSyncOut = r.stdout;
    } catch (err) {
      symSyncExit = err.code ?? 1;
      symSyncOut = `${err.stdout ?? ''}${err.stderr ?? ''}`;
    }
    assert.equal(symSyncExit, 1, 'Symlinked sync-harnesses.mjs must execute CLI and exit 1 on invalid --harness');
    assert.match(symSyncOut, /--harness must be one of/);

    const symArch = path.join(workDir, 'symlink check-architecture.mjs');
    fs.symlinkSync(path.join(ROOT_DIR, 'scripts', 'check-architecture.mjs'), symArch);
    const archSymRes = await execFileAsync(process.execPath, [symArch], { encoding: 'utf8', cwd: ROOT_DIR });
    assert.match(archSymRes.stdout, /Architecture check passed/);
  } finally {
    await daemonSrc.stop();
    if (daemonCatchup) await daemonCatchup.stop();
    if (daemonRollback) await daemonRollback.stop();
    if (daemonForeign) await daemonForeign.stop();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});
