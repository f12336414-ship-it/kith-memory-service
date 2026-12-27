import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { regenerateMemoryFromEvidence } from '../dist/memory-regenerate.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kith-mem-alg-'));
  const store = new MemoryCoreStore(dir);
  return Promise.resolve(fn(store, dir)).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

test('historical asOf restores superseded forbid and suppresses earlier allow while hiding future constraints', async () => {
  await withTempStore((store) => {
    const owner = 'o_hist';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'e1', kind: 'chat.user', actor: 'user', body: '允许自动发布到 CSDN', occurredAt: '2026-12-10T08:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'e2', kind: 'chat.user', actor: 'user', body: '禁止自动发布到 CSDN', occurredAt: '2026-12-15T08:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'e3', kind: 'chat.user', actor: 'user', body: '允许自动发布到 CSDN', occurredAt: '2026-12-20T08:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ]);
    store.setEngineState(owner, { extractedThrough: store.currentSeq(owner), indexedThrough: store.currentSeq(owner) });

    // Current view (after Dec 20 allow): CSDN allow wins, Dec 15 forbid is superseded.
    const nowCsts = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops');
    assert.equal(nowCsts.length, 1);
    assert.equal(nowCsts[0].polarity, 'allow');

    // Historical view at Dec 18: Dec 15 forbid MUST be restored, Dec 20 allow hidden, Dec 10 allow suppressed!
    const dec18Csts = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops', { asOf: '2026-12-18T00:00:00.000Z' });
    assert.equal(dec18Csts.length, 1);
    assert.equal(dec18Csts[0].polarity, 'forbid');

    const engine = new MemoryQueryEngine(store);
    const dec18Recall = engine.recall({ query: '自动发布 CSDN', workHint: 'ws:csdn-ops', asOf: '2026-12-18T00:00:00.000Z', limit: 10 }, sup);
    assert.equal(dec18Recall.items.filter((i) => i.id.startsWith('evt_') && i.text.includes('允许自动发布到 CSDN')).length, 0);
    assert.equal(dec18Recall.activeConstraints.length, 1);
    assert.ok(dec18Recall.activeConstraints[0].text.includes('禁止自动发布'));

    // Historical view at Dec 12: Dec 10 allow visible, Dec 15 forbid hidden.
    const dec12Recall = engine.recall({ query: '允许自动发布 CSDN', workHint: 'ws:csdn-ops', asOf: '2026-12-12T00:00:00.000Z', limit: 10 }, sup);
    assert.equal(dec12Recall.activeConstraints.length, 0);
    // Note: query uses workHint 'ws:csdn-ops' while event e1 has workId 'main'; verify without workHint filter too.
    const dec12Main = engine.recall({ query: '允许自动发布 CSDN', asOf: '2026-12-12T00:00:00.000Z', limit: 10 }, sup);
    assert.equal(dec12Main.activeConstraints.length, 0);
    assert.equal(dec12Main.items.filter((i) => i.text.includes('允许自动发布到 CSDN')).length, 1);
  });
});

test('cross-scope precedence matrix: global forbid -> scoped allow, scoped forbid -> global allow, and exclusion clauses', async () => {
  await withTempStore((store) => {
    const owner = 'o_cross';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
    const engine = new MemoryQueryEngine(store);

    // 1) Dec 10 global forbid -> Dec 12 ws:csdn-ops allow => CSDN sees allow (forbid cleared), X sees forbid
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'g_allow0', kind: 'chat.user', actor: 'user', body: '允许自动发布到所有平台', occurredAt: '2026-12-05T00:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'g_ban1', kind: 'chat.user', actor: 'user', body: '禁止所有平台自动发布', occurredAt: '2026-12-10T00:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'csdn_ok', kind: 'chat.user', actor: 'user', body: '允许自动发布到 CSDN', occurredAt: '2026-12-12T00:00:00.000Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
    ]);
    store.setEngineState(owner, { extractedThrough: store.currentSeq(owner), indexedThrough: store.currentSeq(owner) });

    const csdnCsts = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops');
    assert.equal(csdnCsts.length, 1);
    assert.equal(csdnCsts[0].polarity, 'allow');
    const xCsts = listApplicableActiveConstraints(store, owner, sup, 'ws:x-ops');
    assert.equal(xCsts.length, 1);
    assert.equal(xCsts[0].polarity, 'forbid');

    // Main view still does not blindly wipe the global allow statement for CSDN.
    const csdnAllowRecall = engine.recall({ query: '允许自动发布 CSDN', workHint: 'ws:csdn-ops', limit: 5 }, sup);
    assert.equal(csdnAllowRecall.activeConstraints.length, 0);
    assert.ok(csdnAllowRecall.items.some((i) => i.text.includes('允许自动发布到 CSDN')));

    // 2) Dec 15 ws:csdn-ops forbid -> Dec 18 global allow => global allow overrides CSDN forbid
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'csdn_ban', kind: 'chat.user', actor: 'user', body: '禁止自动发布到 CSDN', occurredAt: '2026-12-15T00:00:00.000Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
      { sourceEventId: 'g_allow2', kind: 'chat.user', actor: 'user', body: '恢复允许所有平台自动发布', occurredAt: '2026-12-18T00:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ]);
    store.setEngineState(owner, { extractedThrough: store.currentSeq(owner), indexedThrough: store.currentSeq(owner) });
    const csdnAfterGlobal = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops');
    assert.equal(csdnAfterGlobal.length, 1);
    assert.equal(csdnAfterGlobal[0].polarity, 'allow');
  });
});

test('unextracted directives honor excludedScopes and scoped targets without suppressing excluded or unrelated platforms', async () => {
  await withTempStore((store) => {
    const owner = 'o_unex';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
    // Append events with extractedThrough = 0 and clear constraints table to simulate unextracted directive tail.
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'u_x_ok', kind: 'chat.user', actor: 'user', body: '允许自动发布到 X', occurredAt: '2026-12-10T00:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'u_csdn_ok', kind: 'chat.user', actor: 'user', body: '允许自动发布到 CSDN', occurredAt: '2026-12-10T00:01:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'u_excl', kind: 'chat.user', actor: 'user', body: '除了 X 之外，所有平台禁止自动发布', occurredAt: '2026-12-12T00:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ]);
    store.db.prepare('DELETE FROM constraints WHERE owner_id = ?').run(owner);

    const engine = new MemoryQueryEngine(store);
    const xRecall = engine.recall({ query: '允许自动发布 X', limit: 10 }, sup);
    assert.ok(xRecall.items.some((i) => i.text.includes('允许自动发布到 X')), 'Excluded X allow must survive unextracted global-except-X ban');

    const csdnRecall = engine.recall({ query: '允许自动发布 CSDN', limit: 10 }, sup);
    assert.ok(!csdnRecall.items.some((i) => i.text.includes('允许自动发布到 CSDN')), 'Non-excluded CSDN allow must be suppressed by unextracted global-except-X ban');
  });
});

test('mixed timezone offsets (+08:00 vs Z) sort accurately in correctMemory, getMemoryById, and regenerateMemoryFromEvidence', async () => {
  await withTempStore((store) => {
    const owner = 'o_tz';
    const [e1, e2] = store.appendEvents(owner, 'kith', [
      { sourceEventId: 'tz1', kind: 'chat.user', actor: 'user', body: '我决定个人数据库先用 MySQL', occurredAt: '2026-05-01T10:00:00+08:00', sensitivity: 'public', context: { workId: 'main' } }, // 02:00Z
      { sourceEventId: 'tz2', kind: 'chat.user', actor: 'user', body: '我决定个人数据库改为 SQLite', occurredAt: '2026-05-01T03:00:00Z', sensitivity: 'public', context: { workId: 'main' } }, // 03:00Z (LATER than 02:00Z!)
    ]);
    const m1 = store.createMemory(owner, {
      memoryId: 'mem_tz', kind: 'decision', subjectKey: 'db:personal', subject: '个人数据库',
      value: 'MySQL', appliesTo: 'main', basis: 'user_explicit', generatorVersion: 'v1',
      validFrom: '2026-05-01T10:00:00+08:00', sourceEventIds: [e1.eventId], sensitivity: 'public',
    });
    const m2 = store.correctMemory(owner, {
      memoryId: 'mem_tz', expectedRevision: m1.revision, value: 'SQLite',
      effectiveFrom: '2026-05-01T03:00:00Z', basis: 'user_explicit', sourceEventIds: [e2.eventId],
    });
    assert.equal(store.getMemoryById(owner, 'mem_tz').value, 'SQLite');
    const regen = regenerateMemoryFromEvidence(store, owner, 'mem_tz', m2.revision, { enqueueSidecarJob: false });
    assert.equal(regen.status, 'restored');
    assert.ok(Date.parse(regen.memory.validFrom) === Date.parse('2026-05-01T03:00:00Z'));
  });
});

test('carve-out global exclusion supersedes earlier scoped forbid while historical asOf restores it', async () => {
  await withTempStore((store) => {
    const owner = 'o_carve';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'c1', kind: 'chat.user', actor: 'user', body: '禁止自动发布到 CSDN', occurredAt: '2026-12-10T08:00:00.000Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
      { sourceEventId: 'c2', kind: 'chat.user', actor: 'user', body: '除了 CSDN 之外，所有平台禁止自动发布', occurredAt: '2026-12-15T08:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ]);
    store.setEngineState(owner, { extractedThrough: store.currentSeq(owner), indexedThrough: store.currentSeq(owner) });

    assert.equal(listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops').length, 0);
    assert.equal(listApplicableActiveConstraints(store, owner, sup, 'ws:x-ops').length, 1);

    const dec12 = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops', { asOf: '2026-12-12T00:00:00.000Z' });
    assert.equal(dec12.length, 1);
    assert.equal(dec12[0].polarity, 'forbid');
  });
});

test('window recall with workHint finds target workstream events buried behind 5,000 newer other-scope events', async () => {
  await withTempStore((store) => {
    const owner = 'o_win';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:other', 'other', 'Other');

    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'target_1', kind: 'task.receipt', actor: 'system', body: 'CSDN 专栏发布回执 #42 已确认上线', occurredAt: '2026-12-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
    ]);
    const noiseBatch = [];
    const baseMs = Date.parse('2026-12-02T00:00:00.000Z');
    for (let i = 0; i < 5000; i += 1) {
      noiseBatch.push({
        sourceEventId: `n_${i}`, kind: 'chat.user', actor: 'user', body: `Other scope noise #${i}`,
        occurredAt: new Date(baseMs + i * 1000).toISOString(), sensitivity: 'public', context: { workId: 'ws:other' },
      });
    }
    for (let i = 0; i < noiseBatch.length; i += 500) {
      store.appendEvents(owner, 'kith', noiseBatch.slice(i, i + 500), { materializeConstraints: false });
    }

    const engine = new MemoryQueryEngine(store);
    const t0 = performance.now();
    const res = engine.recall({
      query: '', workHint: 'ws:csdn-ops', preferTaskEvents: true,
      occurredFrom: '2026-12-01T00:00:00.000Z', occurredTo: '2026-12-10T00:00:00.000Z', limit: 5,
    }, sup);
    const elapsedMs = performance.now() - t0;
    assert.ok(res.items.some((i) => i.text.includes('CSDN 专栏发布回执 #42')), `Expected buried CSDN receipt; elapsed=${elapsedMs.toFixed(1)}ms`);
    assert.ok(elapsedMs < 200, `Expected fast indexed window query, got ${elapsedMs.toFixed(1)}ms`);
  });
});
