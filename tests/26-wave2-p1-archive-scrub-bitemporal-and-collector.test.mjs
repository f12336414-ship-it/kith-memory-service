import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { exportArchive, exportTombstoneLog, importArchive } from '../dist/archive.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

const execFileAsync = promisify(execFile);
const PY_READER = fileURLToPath(new URL('../reference-reader/reference_reader.py', import.meta.url));
const SYNC_SCRIPT = fileURLToPath(new URL('../scripts/sync-harnesses.mjs', import.meta.url));
const GOLDEN_V1 = fileURLToPath(new URL('../spec/golden/v1', import.meta.url));

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function runPy(args) {
  const out = execFileSync('python3', [PY_READER, ...args], { encoding: 'utf8' });
  return JSON.parse(out);
}

function runPyAllowFail(args) {
  try {
    const out = execFileSync('python3', [PY_READER, ...args], { encoding: 'utf8' });
    return { status: 0, json: JSON.parse(out) };
  } catch (err) {
    return { status: err.status ?? 1, json: err.stdout ? JSON.parse(err.stdout) : null };
  }
}

async function runSyncCli(args, env) {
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

function codexMsgLine({ timestamp, role, id, text }) {
  return JSON.stringify({
    timestamp,
    type: 'response_item',
    payload: {
      type: 'message',
      id,
      role,
      content: [{ type: role === 'user' ? 'input_text' : 'output_text', text }],
    },
  });
}

function agyLine({ stepIndex, type, content, createdAt, cwd }) {
  return JSON.stringify({
    step_index: stepIndex,
    type,
    content,
    created_at: createdAt,
    ...(cwd ? { cwd } : {}),
  });
}

test('Wave 2 P1 #1: forgotten memories scrub subject & subject_key and forgotten constraints scrub action_key across DB, export, snapshot.db, restore, and Python reader', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const liveDir = mk('kms-w2-p11-live-');
  const preArcDir = mk('kms-w2-p11-prearc-');
  const postArcDir = mk('kms-w2-p11-postarc-');
  const legacyArcDir = mk('kms-w2-p11-legarc-');
  const restoredDir = mk('kms-w2-p11-restored-');
  const tamperedArcDir = mk('kms-w2-p11-tampered-');
  const tombFile = path.join(liveDir, 'tombstones.jsonl');

  const store = new MemoryCoreStore(liveDir);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  const owner = 'owner_w2_p11';

  try {
    const [eSingle, eMemOnly, eMultiA, eMultiB] = store.appendEvents(owner, 'kith_local', [
      {
        sourceEventId: 'sc:1', kind: 'chat.user', actor: 'user',
        body: '以后禁止发布 QUANTUM_FOX_SECRET_TOPIC 机密稿件',
        occurredAt: '2026-12-20T01:00:00.000Z', context: { workId: 'main' },
      },
      {
        sourceEventId: 'sc:2', kind: 'chat.user', actor: 'user',
        body: '普通背景说明',
        occurredAt: '2026-12-20T01:01:00.000Z', context: { workId: 'main' },
      },
      {
        sourceEventId: 'sc:3', kind: 'chat.user', actor: 'user',
        body: '机密代号 COBALT_LYNX_TOPIC 项目备忘',
        occurredAt: '2026-12-20T01:02:00.000Z', context: { workId: 'main' },
      },
      {
        sourceEventId: 'sc:4', kind: 'chat.user', actor: 'user',
        body: '今天天气不错',
        occurredAt: '2026-12-20T01:03:00.000Z', context: { workId: 'main' },
      },
    ]);

    const memSingle = store.createMemory(owner, {
      memoryId: 'mem_single_scrub', kind: 'fact',
      subjectKey: 'secret:quantum_fox_secret_topic:global',
      subject: 'QUANTUM_FOX_SECRET_TOPIC 机密主题',
      value: 'QUANTUM_FOX_SECRET_TOPIC 机密详情',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T01:00:00.000Z', sourceEventIds: [eSingle.eventId],
    });
    const memDirect = store.createMemory(owner, {
      memoryId: 'mem_direct_scrub', kind: 'fact',
      subjectKey: 'secret:obsidian_hawk_topic:global',
      subject: 'OBSIDIAN_HAWK_TOPIC 秘密标题',
      value: 'OBSIDIAN_HAWK_TOPIC 秘密正文',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T01:01:00.000Z', sourceEventIds: [eMemOnly.eventId],
    });
    const memMulti = store.createMemory(owner, {
      memoryId: 'mem_multi_scrub', kind: 'fact',
      subjectKey: 'secret:cobalt_lynx_topic:global',
      subject: 'COBALT_LYNX_TOPIC 联合主题',
      value: 'COBALT_LYNX_TOPIC 联合详情',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-12-20T01:02:00.000Z', sourceEventIds: [eMultiA.eventId, eMultiB.eventId],
    });

    // Export pre-forget archive BEFORE any forget
    await exportArchive(store, preArcDir);

    // 1. Event forget -> scrubs single-source memory & withdrawn constraint
    store.forgetSource(owner, { targetKind: 'event', targetId: eSingle.eventId, operationId: 'op_p11_ev1' });
    const rowSingle = store.db.prepare('SELECT status, subject, subject_key, value, source_event_ids_json FROM memories WHERE memory_id = ?').get(memSingle.memoryId);
    assert.equal(rowSingle.status, 'withdrawn');
    assert.equal(rowSingle.subject, '[deleted]');
    assert.equal(rowSingle.subject_key, `deleted:${memSingle.memoryId}`);
    assert.equal(rowSingle.value, '[deleted]');
    assert.equal(rowSingle.source_event_ids_json, '[]');

    const cstRow = store.db.prepare('SELECT status, action_key, summary FROM constraints WHERE source_event_id = ?').get(eSingle.eventId);
    assert.equal(cstRow.status, 'withdrawn');
    assert.equal(cstRow.action_key, 'deleted');
    assert.equal(cstRow.summary, '[deleted]');

    // 2. Direct memory forget -> scrubs subject, subject_key, value, source_event_ids_json
    store.forgetSource(owner, { targetKind: 'memory', targetId: memDirect.memoryId, operationId: 'op_p11_mem' });
    const rowDirect = store.db.prepare('SELECT status, subject, subject_key, value, source_event_ids_json FROM memories WHERE memory_id = ?').get(memDirect.memoryId);
    assert.equal(rowDirect.status, 'withdrawn');
    assert.equal(rowDirect.subject, '[deleted]');
    assert.equal(rowDirect.subject_key, `deleted:${memDirect.memoryId}`);
    assert.equal(rowDirect.value, '[deleted]');
    assert.equal(rowDirect.source_event_ids_json, '[]');

    // 3. Multi-source forget + unprovable regeneration withdrawal -> scrubs subject & subject_key
    store.forgetSource(owner, { targetKind: 'event', targetId: eMultiA.eventId, operationId: 'op_p11_multi' });
    await worker.tick();
    const rowMulti = store.db.prepare('SELECT status, subject, subject_key, value, source_event_ids_json FROM memories WHERE memory_id = ?').get(memMulti.memoryId);
    assert.equal(rowMulti.status, 'withdrawn');
    assert.equal(rowMulti.subject, '[deleted]');
    assert.equal(rowMulti.subject_key, `deleted:${memMulti.memoryId}`);
    assert.equal(rowMulti.value, '[deleted]');
    assert.equal(rowMulti.source_event_ids_json, '[]');

    // Export tombstones & post-forget archive
    exportTombstoneLog(store, tombFile);
    await exportArchive(store, postArcDir);

    // Verify ZERO forgotten topic keywords in JSONL files AND snapshot.db
    const leakedNeedles = ['QUANTUM_FOX_SECRET_TOPIC', 'quantum_fox_secret_topic', 'OBSIDIAN_HAWK_TOPIC', 'obsidian_hawk_topic', 'COBALT_LYNX_TOPIC', 'cobalt_lynx_topic'];
    for (const f of ['events.jsonl', 'memories.jsonl', 'constraints.jsonl', 'tombstones.jsonl']) {
      const text = fs.readFileSync(path.join(postArcDir, f), 'utf8');
      for (const needle of leakedNeedles) {
        assert.equal(text.includes(needle), false, `${f} leaked forgotten keyword ${needle}`);
      }
    }
    const snapDb = new DatabaseSync(path.join(postArcDir, 'snapshot.db'), { readOnly: true });
    try {
      const snapMems = JSON.stringify(snapDb.prepare('SELECT * FROM memories').all());
      const snapCsts = JSON.stringify(snapDb.prepare('SELECT * FROM constraints').all());
      for (const needle of leakedNeedles) {
        assert.equal(snapMems.includes(needle), false, `snapshot.db memories leaked ${needle}`);
        assert.equal(snapCsts.includes(needle), false, `snapshot.db constraints leaked ${needle}`);
      }
    } finally {
      snapDb.close();
    }

    // Python reference_reader.py verifies post-forget archive cleanly
    assert.equal(runPy(['verify', postArcDir, '--json']).ok, true);
    assert.equal(runPy(['verify', GOLDEN_V1, '--json']).ok, true);

    // 4. Legacy pre-P1#1 DB rows (already withdrawn with '[deleted]' value/summary, un-scrubbed subject/subject_key/action_key)
    //    MUST be scrubbed during exportArchive in BOTH JSONL AND snapshot.db!
    store.db.prepare('UPDATE memories SET subject = ?, subject_key = ? WHERE memory_id = ?')
      .run('LEGACY_LEAK_SUBJECT', 'legacy:leak_subject_key', memDirect.memoryId);
    store.db.prepare('UPDATE constraints SET action_key = ? WHERE source_event_id = ?')
      .run('legacy|leak|action_key', eSingle.eventId);
    await exportArchive(store, legacyArcDir);
    assert.equal(fs.readFileSync(path.join(legacyArcDir, 'memories.jsonl'), 'utf8').includes('LEGACY_LEAK_SUBJECT'), false);
    assert.equal(fs.readFileSync(path.join(legacyArcDir, 'memories.jsonl'), 'utf8').includes('legacy:leak_subject_key'), false);
    assert.equal(fs.readFileSync(path.join(legacyArcDir, 'constraints.jsonl'), 'utf8').includes('legacy|leak|action_key'), false);
    const legSnap = new DatabaseSync(path.join(legacyArcDir, 'snapshot.db'), { readOnly: true });
    try {
      assert.equal(JSON.stringify(legSnap.prepare('SELECT * FROM memories').all()).includes('LEGACY_LEAK_SUBJECT'), false);
      assert.equal(JSON.stringify(legSnap.prepare('SELECT * FROM constraints').all()).includes('legacy|leak|action_key'), false);
    } finally {
      legSnap.close();
    }
    assert.equal(runPy(['verify', legacyArcDir, '--json']).ok, true);

    // 5. Python reference_reader.py rejects an archive whose forgotten claim/constraint leaks subject/subject_key/action_key
    fs.cpSync(postArcDir, tamperedArcDir, { recursive: true });
    const badMems = fs.readFileSync(path.join(tamperedArcDir, 'memories.jsonl'), 'utf8')
      .replace(`"subject":"[deleted]"`, `"subject":"LEAKED_SUBJECT_BACK"`);
    fs.writeFileSync(path.join(tamperedArcDir, 'memories.jsonl'), badMems, 'utf8');
    const badVerify = runPyAllowFail(['verify', tamperedArcDir, '--json']);
    assert.equal(badVerify.status, 1);
    assert.ok(badVerify.json.errors.some((e) => e.includes('Oblivion leak on forgotten claim') && e.includes('subject')));

    // 6. Restore pre-forget archive + latest tombstones -> scrubbed subject/subject_key/action_key in restored DB
    importArchive(preArcDir, restoredDir, { tombstoneLogPath: tombFile });
    const restored = new MemoryCoreStore(restoredDir);
    try {
      for (const mid of [memSingle.memoryId, memDirect.memoryId, memMulti.memoryId]) {
        const rm = restored.db.prepare('SELECT status, subject, subject_key, value FROM memories WHERE memory_id = ?').get(mid);
        assert.equal(rm.status, 'withdrawn');
        assert.equal(rm.subject, '[deleted]');
        assert.equal(rm.subject_key, `deleted:${mid}`);
        assert.equal(rm.value, '[deleted]');
      }
      const rc = restored.db.prepare('SELECT status, action_key, summary FROM constraints WHERE source_event_id = ?').get(eSingle.eventId);
      assert.equal(rc.status, 'withdrawn');
      assert.equal(rc.action_key, 'deleted');
      assert.equal(rc.summary, '[deleted]');
    } finally {
      restored.close();
    }
  } finally {
    store.close();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('Wave 2 P1 #2: all 6 ingestion permutations of 3 preference/decision/rule changes converge to identical sole active claim and asOf slices', async () => {
  const perms = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
  ];
  const dirs = [];
  const owner = 'owner_w2_p12';
  const sup = { ownerId: owner, role: 'supervisor-reader' };

  const scenarios = [
    {
      name: 'language_style_preference',
      kind: 'preference',
      queryTerm: '风格回复',
      events: [
        { sourceEventId: 'p:A', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T00:00:00.000Z', context: { workId: 'main' } },
        { sourceEventId: 'p:B', kind: 'chat.user', actor: 'user', body: '我偏好用日文礼貌风格回复', occurredAt: '2025-06-01T00:00:00.000Z', context: { workId: 'main' } },
        { sourceEventId: 'p:C', kind: 'chat.user', actor: 'user', body: '我偏好用英文直接风格回复', occurredAt: '2026-01-01T00:00:00.000Z', context: { workId: 'main' } },
      ],
      expectA: /中文简洁/,
      expectB: /日文礼貌/,
      expectC: /英文直接/,
      followup: { sourceEventId: 'p:D', kind: 'chat.user', actor: 'user', body: '我偏好用法文优雅风格回复', occurredAt: '2027-01-01T00:00:00.000Z', context: { workId: 'main' } },
      expectD: /法文优雅/,
    },
    {
      name: 'database_decision',
      kind: 'decision',
      queryTerm: '主库',
      events: [
        { sourceEventId: 'd:A', kind: 'decision', actor: 'user', body: '我决定主库采用 MySQL', occurredAt: '2025-01-01T00:00:00.000Z', context: { workId: 'main' } },
        { sourceEventId: 'd:B', kind: 'decision', actor: 'user', body: '我决定主库采用 PostgreSQL', occurredAt: '2025-06-01T00:00:00.000Z', context: { workId: 'main' } },
        { sourceEventId: 'd:C', kind: 'decision', actor: 'user', body: '我决定主库采用 SQLite', occurredAt: '2026-01-01T00:00:00.000Z', context: { workId: 'main' } },
      ],
      expectA: /MySQL/,
      expectB: /PostgreSQL/,
      expectC: /SQLite/,
      followup: { sourceEventId: 'd:D', kind: 'decision', actor: 'user', body: '我决定主库采用 DuckDB', occurredAt: '2027-01-01T00:00:00.000Z', context: { workId: 'main' } },
      expectD: /DuckDB/,
    },
  ];

  try {
    for (const sc of scenarios) {
      for (const perm of perms) {
        const dir = tmpDir(`kms-w2-p12-${sc.name}-${perm.join('')}-`);
        dirs.push(dir);
        const store = new MemoryCoreStore(dir);
        const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
        const query = new MemoryQueryEngine(store);
        try {
          for (const idx of perm) {
            store.appendEvents(owner, 'kith_local', [sc.events[idx]], { ingestMode: 'backfill' });
            await worker.extractPendingForOwner(owner);
          }

          // Exactly ONE live active claim: C (2026-01-01 .. null)
          const activeRows = store.db.prepare(
            `SELECT * FROM memories WHERE owner_id = ? AND kind = ? AND status = 'active' AND recorded_to IS NULL`
          ).all(owner, sc.kind);
          assert.equal(activeRows.length, 1, `${sc.name} perm=${perm.join(',')} must have exactly 1 active row`);
          const active = activeRows[0];
          assert.match(active.value, sc.expectC, `${sc.name} perm=${perm.join(',')} active value mismatch: ${active.value}`);
          assert.equal(active.valid_from, '2026-01-01T00:00:00.000Z');
          assert.equal(active.valid_to, null);

          // store.getMemoryById without revision MUST return the sole active claim C (never a higher-revision backfilled slice!)
          const byId = store.getMemoryById(owner, active.memory_id);
          assert.equal(byId.revision, active.revision);
          assert.equal(byId.status, 'active');
          assert.match(byId.value, sc.expectC);

          // Exact asOf timeline slices across all 3 eras
          const sliceA = query.recall({ query: sc.queryTerm, asOf: '2025-03-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
          const sliceB = query.recall({ query: sc.queryTerm, asOf: '2025-08-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
          const sliceC = query.recall({ query: sc.queryTerm, asOf: '2026-03-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
          assert.equal(sliceA.length, 1, `${sc.name} perm=${perm.join(',')} asOf 2025-03`);
          assert.equal(sliceB.length, 1, `${sc.name} perm=${perm.join(',')} asOf 2025-08`);
          assert.equal(sliceC.length, 1, `${sc.name} perm=${perm.join(',')} asOf 2026-03`);
          assert.match(sliceA[0].text, sc.expectA);
          assert.match(sliceB[0].text, sc.expectB);
          assert.match(sliceC[0].text, sc.expectC);

          // Zero inverted intervals across all rows
          const allRows = store.db.prepare('SELECT valid_from, valid_to FROM memories WHERE owner_id = ?').all(owner);
          for (const r of allRows) {
            if (r.valid_to !== null) {
              assert.ok(Date.parse(r.valid_to) >= Date.parse(r.valid_from));
            }
          }

          // Subsequent forward evolution D@2027-01 succeeds cleanly with ZERO REVISION_CONFLICT!
          store.appendEvents(owner, 'kith_local', [sc.followup]);
          await worker.extractPendingForOwner(owner);
          const afterD = store.getMemoryById(owner, active.memory_id);
          assert.equal(afterD.status, 'active');
          assert.equal(afterD.validFrom, '2027-01-01T00:00:00.000Z');
          assert.match(afterD.value, sc.expectD);
        } finally {
          store.close();
        }
      }
    }
  } finally {
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('Wave 2 P1 #3: append-only bitemporal belief rows preserve fixed (asOf, knownAt) queries across backfill, rebuildFts, and archive restore', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const dir = mk('kms-w2-p13-');
  const arcDir = mk('kms-w2-p13-arc-');
  const restDir = mk('kms-w2-p13-rest-');
  const store = new MemoryCoreStore(dir);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  const query = new MemoryQueryEngine(store);
  const owner = 'owner_w2_p13';
  const sup = { ownerId: owner, role: 'supervisor-reader' };

  try {
    // 1. Ingest 2025-01 (A: MySQL) and 2026-01 (C: SQLite)
    store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'bt:A', kind: 'decision', actor: 'user', body: '我决定主库采用 MySQL', occurredAt: '2025-01-01T00:00:00.000Z', context: { workId: 'main' } },
      { sourceEventId: 'bt:C', kind: 'decision', actor: 'user', body: '我决定主库采用 SQLite', occurredAt: '2026-01-01T00:00:00.000Z', context: { workId: 'main' } },
    ]);
    await worker.extractPendingForOwner(owner);

    // Wait and record T1 strictly after initial belief commit
    await sleep(20);
    const T1 = new Date().toISOString();
    await sleep(20);

    // Before backfill: at (asOf=2025-08-01, knownAt=T1) we believed A (MySQL)
    const beforeT1 = query.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T1 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(beforeT1.length, 1);
    assert.match(beforeT1[0].text, /MySQL/);

    // Verify r1 was NOT mutated in place (its valid_to remained null, recorded_to was closed)
    const r1 = store.db.prepare('SELECT valid_from, valid_to, recorded_at, recorded_to FROM memories WHERE owner_id = ? AND revision = 1').get(owner);
    assert.equal(r1.valid_to, null);
    assert.ok(r1.recorded_to !== null);

    // 2. Backfill 2025-06 (B: PostgreSQL) at T2 > T1
    store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'bt:B', kind: 'decision', actor: 'user', body: '我决定主库采用 PostgreSQL', occurredAt: '2025-06-01T00:00:00.000Z', context: { workId: 'main' } },
    ], { ingestMode: 'backfill' });
    await worker.extractPendingForOwner(owner);

    await sleep(20);
    const T2 = new Date().toISOString();

    // Fixed (asOf=2025-08-01, knownAt=T1) MUST STILL return A (MySQL) — 100% unchanged after backfill!
    const afterT1 = query.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T1 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(afterT1.length, 1);
    assert.match(afterT1[0].text, /MySQL/);
    assert.equal(afterT1.some((i) => /PostgreSQL/.test(i.text)), false);

    // At (asOf=2025-08-01, knownAt=T2) AND current (asOf=2025-08-01), belief is B (PostgreSQL)!
    const afterT2 = query.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T2 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(afterT2.length, 1);
    assert.match(afterT2[0].text, /PostgreSQL/);

    const currentAug = query.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z' }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(currentAug.length, 1);
    assert.match(currentAug[0].text, /PostgreSQL/);

    // Verify FTS rebuild & archive roundtrip preserve the exact same (asOf, knownAt=T1) belief!
    store.rebuildFts();
    const afterRebuildT1 = query.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T1 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(afterRebuildT1.length, 1);
    assert.match(afterRebuildT1[0].text, /MySQL/);

    await exportArchive(store, arcDir);
    importArchive(arcDir, restDir, { requireTombstoneLog: false });
    const restored = new MemoryCoreStore(restDir);
    try {
      const rq = new MemoryQueryEngine(restored);
      const restT1 = rq.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T1 }, sup).items.filter((i) => i.targetKind === 'memory');
      const restT2 = rq.recall({ query: '主库', asOf: '2025-08-01T00:00:00.000Z', knownAt: T2 }, sup).items.filter((i) => i.targetKind === 'memory');
      assert.equal(restT1.length, 1);
      assert.match(restT1[0].text, /MySQL/);
      assert.equal(restT2.length, 1);
      assert.match(restT2[0].text, /PostgreSQL/);
    } finally {
      restored.close();
    }
  } finally {
    store.close();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('Wave 2 P1 #4 & P1 #5: sync-harnesses enforces --limit in catchup, keeps global state.lineage safe on scoped/partial catchup, and preserves unresolved pendingConflicts', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const workDir = mk('kms-w2-p145-work-');
  const dSrc = mk('kms-w2-p145-src-');
  const arcDir = mk('kms-w2-p145-arc-');
  const dRest = mk('kms-w2-p145-rest-');
  const dConf = mk('kms-w2-p145-conf-');
  const dConfRest = mk('kms-w2-p145-conf-rest-');
  const confArcDir = mk('kms-w2-p145-conf-arc-');

  const codexRoot = path.join(workDir, 'codex-sessions');
  const agyRoot = path.join(workDir, 'agy-brain');
  fs.mkdirSync(codexRoot, { recursive: true });
  fs.mkdirSync(path.join(agyRoot, 'conv_agy_1', '.system_generated', 'logs'), { recursive: true });

  const alphaFile = path.join(codexRoot, 'alpha.jsonl');
  const betaFile = path.join(codexRoot, 'beta.jsonl');
  const agyFile = path.join(agyRoot, 'conv_agy_1', '.system_generated', 'logs', 'transcript.jsonl');

  const stateFile = path.join(workDir, 'state.json');
  const envSrc = path.join(workDir, 'src.env');
  const envRest = path.join(workDir, 'rest.env');
  const tombFile = path.join(workDir, 'tombstones.jsonl');
  const owner = 'owner_w2_p145';

  const daemonSrc = await startMemoryDaemon({ dataDir: dSrc, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  let daemonRest;
  let daemonConf;
  let daemonConfRest;

  try {
    const cxSrcTok = daemonSrc.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'cx').token;
    const agySrcTok = daemonSrc.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'agy_local' }, 'agy').token;
    fs.writeFileSync(envSrc, `MEMORY_CLIENT_CODEX_TOKEN=${cxSrcTok}\nMEMORY_CLIENT_AGY_TOKEN=${agySrcTok}\n`, { mode: 0o600 });

    const alphaMeta = JSON.stringify({ type: 'session_meta', payload: { session_id: 's_alpha', cwd: '/Users/dev/proj-alpha' } });
    const betaMeta = JSON.stringify({ type: 'session_meta', payload: { session_id: 's_beta', cwd: '/Users/dev/proj-beta' } });
    const a1 = codexMsgLine({ timestamp: '2026-12-20T01:00:00.000Z', role: 'user', id: 'a1', text: 'alpha baseline' });
    const a2 = codexMsgLine({ timestamp: '2026-12-20T02:00:00.000Z', role: 'user', id: 'a2', text: 'alpha missing 1' });
    const a3 = codexMsgLine({ timestamp: '2026-12-20T02:01:00.000Z', role: 'user', id: 'a3', text: 'alpha missing 2' });
    const b1 = codexMsgLine({ timestamp: '2026-12-20T01:05:00.000Z', role: 'user', id: 'b1', text: 'beta baseline' });
    const b2 = codexMsgLine({ timestamp: '2026-12-20T02:05:00.000Z', role: 'user', id: 'b2', text: 'beta missing 1' });
    const g1 = agyLine({ stepIndex: 1, type: 'USER_INPUT', content: 'agy baseline', createdAt: '2026-12-20T01:10:00.000Z', cwd: '/Users/dev/proj-agy' });
    const g2 = agyLine({ stepIndex: 2, type: 'USER_INPUT', content: 'agy missing 1', createdAt: '2026-12-20T02:10:00.000Z', cwd: '/Users/dev/proj-agy' });

    // Initial baseline sync -> export archive BEFORE missing events are added
    fs.writeFileSync(alphaFile, [alphaMeta, a1].join('\n') + '\n');
    fs.writeFileSync(betaFile, [betaMeta, b1].join('\n') + '\n');
    fs.writeFileSync(agyFile, [g1].join('\n') + '\n');

    const syncBase = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonSrc.url,
      '--env-file', envSrc, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(syncBase.status, 0, syncBase.stderr);
    await exportArchive(daemonSrc.store, arcDir);
    exportTombstoneLog(daemonSrc.store, tombFile);

    // Append post-archive events and sync to daemonSrc
    fs.writeFileSync(alphaFile, [alphaMeta, a1, a2, a3].join('\n') + '\n');
    fs.writeFileSync(betaFile, [betaMeta, b1, b2].join('\n') + '\n');
    fs.writeFileSync(agyFile, [g1, g2].join('\n') + '\n');
    const syncFull = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonSrc.url,
      '--env-file', envSrc, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(syncFull.status, 0, syncFull.stderr);
    const origGenId = daemonSrc.store.getDatasetInfo().generationId;

    // Restore old archive -> diverged generation with 4 missing events (a2, a3, b2, g2)
    importArchive(arcDir, dRest, { tombstoneLogPath: tombFile });
    daemonRest = await startMemoryDaemon({ dataDir: dRest, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    const cxRestTok = daemonRest.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'cx').token;
    const agyRestTok = daemonRest.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'agy_local' }, 'agy').token;
    fs.writeFileSync(envRest, `MEMORY_CLIENT_CODEX_TOKEN=${cxRestTok}\nMEMORY_CLIENT_AGY_TOKEN=${agyRestTok}\n`, { mode: 0o600 });
    const restGenId = daemonRest.store.getDatasetInfo().generationId;
    assert.notEqual(restGenId, origGenId);

    // --- P1 #4a: --limit 1 caps replayed events to 1, sets truncatedByLimit=true, does NOT advance global state.lineage! ---
    const limRes = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'all', '--limit', '1', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(limRes.status, 0, limRes.stderr);
    const limJson = JSON.parse(limRes.stdout);
    assert.equal(limJson.truncatedByLimit, true);
    assert.equal(limJson.lineageAdvanced, false);
    assert.equal(limJson.results.reduce((s, r) => s + r.sent, 0), 1, '--limit 1 must cap total replayed events across all harnesses to 1');
    const stAfterLim = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stAfterLim.lineage.generationId, origGenId, 'Truncated catchup must NOT advance global state.lineage');

    // Subsequent --apply still detects lineage_diverged (exit 4)!
    const divAfterLim = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(divAfterLim.status, 4);

    // --- P1 #4b: --project proj-alpha completes alphaFile (records reconciledGenerationId), keeps global & codex lineage at origGenId! ---
    const projRes = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'codex', '--project', 'proj-alpha', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(projRes.status, 0, projRes.stderr);
    const projJson = JSON.parse(projRes.stdout);
    assert.equal(projJson.scoped, true);
    assert.equal(projJson.lineageAdvanced, false);
    const stAfterProj = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stAfterProj.lineage.generationId, origGenId, '--project catchup must NOT advance global state.lineage');
    assert.equal(stAfterProj.files[alphaFile].reconciledGenerationId, restGenId);
    assert.notEqual(stAfterProj.files[betaFile].reconciledGenerationId, restGenId);

    // Subsequent --apply --harness codex STILL detects divergence because betaFile is still missing!
    const divBeta = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(divBeta.status, 4);
    assert.ok(JSON.parse(divBeta.stdout).missing.includes('codex:s_beta:id:b2:user'));

    // --- P1 #4c: --harness codex completes codex, keeps global state.lineage at origGenId so agy STILL diverges! ---
    const cxOnlyRes = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'codex', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(cxOnlyRes.status, 0, cxOnlyRes.stderr);
    const cxOnlyJson = JSON.parse(cxOnlyRes.stdout);
    assert.equal(cxOnlyJson.scoped, true);
    assert.equal(cxOnlyJson.lineageAdvanced, false);
    const stAfterCx = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stAfterCx.lineage.generationId, origGenId, '--harness codex catchup must NOT advance global state.lineage');
    assert.equal(stAfterCx.files[betaFile].reconciledGenerationId, restGenId);

    // agy and --harness all STILL detect lineage_diverged (exit 4)!
    const divAgy = await runSyncCli([
      '--apply', '--harness', 'agy', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(divAgy.status, 4);
    const divAll = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(divAll.status, 4);

    // --- P1 #4d: Full unscoped --reconcile-catchup --apply --harness all completes agy and advances global state.lineage! ---
    const fullRes = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'all', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(fullRes.status, 0, fullRes.stderr);
    const fullJson = JSON.parse(fullRes.stdout);
    assert.equal(fullJson.ok, true);
    assert.equal(fullJson.scoped, false);
    assert.equal(fullJson.truncatedByLimit, false);
    assert.equal(fullJson.lineageAdvanced, true);
    const stFinal = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stFinal.lineage.generationId, restGenId);
    assert.equal(stFinal.files[agyFile].reconciledGenerationId, restGenId);

    const cleanAfter = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonRest.url,
      '--env-file', envRest, '--state-file', stateFile, '--codex-root', codexRoot, '--agy-root', agyRoot,
    ], { HOME: workDir });
    assert.equal(cleanAfter.status, 0, cleanAfter.stderr);
    assert.equal(JSON.parse(cleanAfter.stdout).results.reduce((s, r) => s + r.sent, 0), 0);

    // --- P1 #5: Unresolved pendingConflicts MUST be preserved during --reconcile-catchup (ok=false, exit 2, lineage NOT advanced)! ---
    daemonConf = await startMemoryDaemon({ dataDir: dConf, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    const confCodexRoot = path.join(workDir, 'conf-codex');
    const confAgyRoot = path.join(workDir, 'conf-agy');
    fs.mkdirSync(confCodexRoot, { recursive: true });
    fs.mkdirSync(confAgyRoot, { recursive: true });
    const confFile = path.join(confCodexRoot, 'conflict.jsonl');
    const confStateFile = path.join(workDir, 'conf-state.json');
    const confEnvSrc = path.join(workDir, 'conf-src.env');
    const confEnvRest = path.join(workDir, 'conf-rest.env');
    const confTomb = path.join(workDir, 'conf-tomb.jsonl');

    const cxConfTok = daemonConf.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'cxc').token;
    const agyConfTok = daemonConf.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'agy_local' }, 'agyc').token;
    fs.writeFileSync(confEnvSrc, `MEMORY_CLIENT_CODEX_TOKEN=${cxConfTok}\nMEMORY_CLIENT_AGY_TOKEN=${agyConfTok}\n`, { mode: 0o600 });

    // Seed original conflicting event on server with body "SERVER_ORIGINAL_BODY"
    daemonConf.store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'codex:s_conf:id:c1:user', kind: 'chat.user', actor: 'user',
      body: 'SERVER_ORIGINAL_BODY', occurredAt: '2026-12-20T01:00:00.000Z',
      context: { conversationId: 's_conf', originMessageId: 'c1', workId: 'main' },
    }]);
    await exportArchive(daemonConf.store, confArcDir);
    exportTombstoneLog(daemonConf.store, confTomb);

    // Local file has DIFFERENT body for the SAME sourceEventId -> triggers conflict & populates pendingConflicts!
    const confMeta = JSON.stringify({ type: 'session_meta', payload: { session_id: 's_conf', cwd: '/Users/dev/conf' } });
    const confLineEdited = codexMsgLine({ timestamp: '2026-12-20T01:00:00.000Z', role: 'user', id: 'c1', text: 'LOCAL_CONFLICTING_BODY' });
    const confLineNew = codexMsgLine({ timestamp: '2026-12-20T02:00:00.000Z', role: 'user', id: 'c2', text: 'CLEAN_FOLLOWUP_EVENT' });
    fs.writeFileSync(confFile, [confMeta, confLineEdited, confLineNew].join('\n') + '\n');

    const syncConf = await runSyncCli([
      '--apply', '--harness', 'all', '--base-url', daemonConf.url,
      '--env-file', confEnvSrc, '--state-file', confStateFile, '--codex-root', confCodexRoot, '--agy-root', confAgyRoot,
    ], { HOME: workDir });
    assert.equal(syncConf.status, 2, 'Initial conflict must exit 2');
    const stConfBefore = JSON.parse(fs.readFileSync(confStateFile, 'utf8'));
    assert.equal(stConfBefore.pendingConflicts.length, 1);
    assert.equal(stConfBefore.pendingConflicts[0].sourceEventId, 'codex:s_conf:id:c1:user');
    const confOrigGenId = stConfBefore.lineage.generationId;

    // Restore archive -> diverged generation where c1 is STILL present (conflicting!) and c2 is missing!
    importArchive(confArcDir, dConfRest, { tombstoneLogPath: confTomb });
    daemonConfRest = await startMemoryDaemon({ dataDir: dConfRest, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    const cxConfRestTok = daemonConfRest.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'cxc2').token;
    const agyConfRestTok = daemonConfRest.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'agy_local' }, 'agyc2').token;
    fs.writeFileSync(confEnvRest, `MEMORY_CLIENT_CODEX_TOKEN=${cxConfRestTok}\nMEMORY_CLIENT_AGY_TOKEN=${agyConfRestTok}\n`, { mode: 0o600 });

    const catchupConf = await runSyncCli([
      '--reconcile-catchup', '--apply', '--harness', 'all', '--base-url', daemonConfRest.url,
      '--env-file', confEnvRest, '--state-file', confStateFile, '--codex-root', confCodexRoot, '--agy-root', confAgyRoot,
    ], { HOME: workDir });
    assert.equal(catchupConf.status, 2, 'Catchup with unresolved pendingConflict MUST exit 2');
    const catchupConfJson = JSON.parse(catchupConf.stdout);
    assert.equal(catchupConfJson.ok, false);
    assert.equal(catchupConfJson.status, 'reconcile_catchup_failed');
    assert.equal(catchupConfJson.lineageAdvanced, false);
    assert.equal(catchupConfJson.pendingConflicts.length, 1);
    assert.equal(catchupConfJson.pendingConflicts[0].sourceEventId, 'codex:s_conf:id:c1:user');

    // c2 WAS replayed & inserted, while unresolved conflict c1 was PRESERVED and global lineage did NOT advance!
    assert.ok(daemonConfRest.store.db.prepare('SELECT 1 FROM events WHERE source_event_id = ?').get('codex:s_conf:id:c2:user'));
    const stConfAfter = JSON.parse(fs.readFileSync(confStateFile, 'utf8'));
    assert.equal(stConfAfter.pendingConflicts.length, 1);
    assert.equal(stConfAfter.pendingConflicts[0].sourceEventId, 'codex:s_conf:id:c1:user');
    assert.equal(stConfAfter.files[confFile].hasPendingConflicts, true);
    assert.equal(stConfAfter.files[confFile].reconciledGenerationId, undefined);
    assert.equal(stConfAfter.lineage.generationId, confOrigGenId, 'Global lineage must NEVER advance while unresolved pendingConflicts remain');
  } finally {
    await daemonSrc.stop();
    if (daemonRest) await daemonRest.stop();
    if (daemonConf) await daemonConf.stop();
    if (daemonConfRest) await daemonConfRest.stop();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});
