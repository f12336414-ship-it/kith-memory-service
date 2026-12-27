import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { constraintRecordToPolicyRule, resolveEffectiveRules } from '../dist/constraint-algebra.js';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { commitEventExtractionInTx } from '../dist/extractor-consolidate.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kith-mem-b3b-'));
  const store = new MemoryCoreStore(dir);
  return Promise.resolve(fn(store, dir)).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

function drainExtractSync(store, ownerId) {
  const extractor = new RuleBasedMemoryExtractor();
  const state = store.getEngineState(ownerId);
  const rows = store.db.prepare(
    `SELECT e.event_id FROM events e WHERE e.owner_id = ? AND e.seq > ? AND e.deleted_at IS NULL ORDER BY e.seq ASC`
  ).all(ownerId, state.extractedThrough);
  for (const r of rows) {
    const ev = store.getEventById(ownerId, String(r.event_id));
    if (!ev) continue;
    commitEventExtractionInTx(store, ownerId, ev, extractor.extractSync(ev, { store, ownerId }), { advanceCursor: true });
  }
  store.setEngineState(ownerId, { extractedThrough: store.currentSeq(ownerId), indexedThrough: store.currentSeq(ownerId) });
}

test('Batch 3B: disjoint workstreams at dt=0 NEVER eliminate each other in summary, and summary projects identically to scoped queries', async () => {
  const ts = '2026-12-22T04:00:00.000Z';
  const tsPlus1 = '2026-12-22T04:00:00.001Z';

  for (const order of ['csdnFirst', 'xFirst']) {
    for (const xAt of [ts, tsPlus1]) {
      await withTempStore((store) => {
        const owner = 'o_scope';
        const sup = { ownerId: owner, role: 'supervisor-reader' };
        store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
        store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
        const csdnEv = {
          sourceEventId: 'ev_csdn', kind: 'chat.user', actor: 'user',
          body: '允许自动发布到CSDN', occurredAt: ts, sensitivity: 'public',
          context: { workId: 'main' },
        };
        const xEv = {
          sourceEventId: 'ev_x', kind: 'chat.user', actor: 'user',
          body: '以后不要自动发布到X', occurredAt: xAt, sensitivity: 'public',
          context: { workId: 'main' },
        };
        const list = order === 'csdnFirst' ? [csdnEv, xEv] : [xEv, csdnEv];
        store.appendEvents(owner, 'kith', list);

        // Unextracted tail must keep BOTH directives visible when recalling in main.
        const engine = new MemoryQueryEngine(store);
        const pendingMain = engine.recall({ query: '自动发布', limit: 10 }, sup);
        assert.ok(pendingMain.recentUnextractedEvents.some((i) => i.text.includes('允许自动发布到CSDN')), `${order} xAt=${xAt} pending tail lost CSDN allow`);
        assert.ok(pendingMain.recentUnextractedEvents.some((i) => i.text.includes('不要自动发布到X')), `${order} xAt=${xAt} pending tail lost X forbid`);

        // Extracted: summary MUST keep BOTH CSDN allow AND X forbid.
        drainExtractSync(store, owner);
        const summary = listApplicableActiveConstraints(store, owner, sup);
        const csdnSum = summary.filter((c) => c.appliesTo === 'ws:csdn-ops');
        const xSum = summary.filter((c) => c.appliesTo === 'ws:x-ops');
        assert.equal(csdnSum.length, 1, `${order} xAt=${xAt} summary must keep CSDN rule`);
        assert.equal(csdnSum[0].polarity, 'allow');
        assert.equal(xSum.length, 1, `${order} xAt=${xAt} summary must keep X rule`);
        assert.equal(xSum[0].polarity, 'forbid');

        // Projection invariant: projecting summary to any workstream equals direct scoped query.
        const summaryRules = summary.map(constraintRecordToPolicyRule);
        for (const ws of ['ws:csdn-ops', 'ws:x-ops']) {
          const direct = listApplicableActiveConstraints(store, owner, sup, ws).map((c) => `${c.appliesTo}:${c.polarity}`);
          const projected = resolveEffectiveRules(summaryRules, { targetScope: ws }).map((r) => `${r.appliesTo}:${r.polarity}`);
          assert.deepEqual(projected, direct, `projection mismatch for ${ws} (${order}, xAt=${xAt})`);
        }
      });
    }
  }
});

test('Batch 3B: global vs scoped at dt=0 gives forbid precedence symmetrically, and global carve-out stays scoped', async () => {
  const ts = '2026-12-22T04:00:00.000Z';
  await withTempStore((store) => {
    const owner = 'o_global_tie';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'g_ban', kind: 'chat.user', actor: 'user', body: '禁止所有平台自动发布，除 CSDN 外', occurredAt: ts, sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'csdn_allow', kind: 'chat.user', actor: 'user', body: '允许自动发布到CSDN', occurredAt: ts, sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
    ]);
    drainExtractSync(store, owner);
    const summary = listApplicableActiveConstraints(store, owner, sup);
    const summaryRules = summary.map(constraintRecordToPolicyRule);
    for (const ws of ['ws:csdn-ops', 'ws:x-ops']) {
      const direct = listApplicableActiveConstraints(store, owner, sup, ws).map((c) => `${c.appliesTo}:${c.polarity}`);
      const projected = resolveEffectiveRules(summaryRules, { targetScope: ws }).map((r) => `${r.appliesTo}:${r.polarity}`);
      assert.deepEqual(projected, direct, `projection mismatch for ${ws}`);
    }
    assert.ok(listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops').some((c) => c.polarity === 'allow'));
    assert.ok(listApplicableActiveConstraints(store, owner, sup, 'ws:x-ops').some((c) => c.polarity === 'forbid'));
  });
});

test('Root-cause H1: unextracted tail reuses constraint-algebra and preserves carve-out scoped allow at dt=0', async () => {
  const ts = '2026-12-22T04:00:00.000Z';
  await withTempStore((store) => {
    const owner = 'o_h1';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'g_ban', kind: 'chat.user', actor: 'user', body: '禁止所有平台自动发布，除 CSDN 外', occurredAt: ts, sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'c_allow', kind: 'chat.user', actor: 'user', body: '允许自动发布到CSDN', occurredAt: ts, sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
    ]);
    const engine = new MemoryQueryEngine(store);
    const pending = engine.recall({ query: '自动发布', limit: 10 }, sup);
    assert.ok(pending.recentUnextractedEvents.some((i) => i.text.includes('允许自动发布到CSDN')), 'unextracted CSDN allow must survive global carve-out ban');
    assert.ok(pending.recentUnextractedEvents.some((i) => i.text.includes('除 CSDN 外')), 'unextracted global carve-out ban must remain visible');
  });
});

test('Root-cause H3: global vs scoped forbid and require_approval supersede cleanly at dt=+1 and project identically', async () => {
  const ts0 = '2026-12-22T04:00:00.000Z';
  const tsP = '2026-12-22T04:00:00.001Z';
  const scenarios = [
    {
      name: 'global forbid @ T0, csdn require_approval @ T0+1',
      events: [
        { sourceEventId: 'g1', kind: 'chat.user', actor: 'user', body: '严禁所有平台自动发布', occurredAt: ts0, sensitivity: 'public', context: { workId: 'main' } },
        { sourceEventId: 'c1', kind: 'chat.user', actor: 'user', body: 'CSDN不要自动发布，必须先确认', occurredAt: tsP, sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
      ],
      expectedCsdn: 'ws:csdn-ops:forbid:require_approval',
    },
    {
      name: 'csdn require_approval @ T0, global forbid @ T0+1',
      events: [
        { sourceEventId: 'c2', kind: 'chat.user', actor: 'user', body: 'CSDN不要自动发布，必须先确认', occurredAt: ts0, sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
        { sourceEventId: 'g2', kind: 'chat.user', actor: 'user', body: '严禁所有平台自动发布', occurredAt: tsP, sensitivity: 'public', context: { workId: 'main' } },
      ],
      expectedCsdn: 'global:forbid:forbid',
    },
  ];
  for (const s of scenarios) {
    await withTempStore((store) => {
      const owner = 'o_h3';
      const sup = { ownerId: owner, role: 'supervisor-reader' };
      store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
      store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');
      store.appendEvents(owner, 'kith', s.events);
      drainExtractSync(store, owner);
      const summary = listApplicableActiveConstraints(store, owner, sup);
      const summaryRules = summary.map(constraintRecordToPolicyRule);
      const csdnDirect = listApplicableActiveConstraints(store, owner, sup, 'ws:csdn-ops')
        .map((c) => `${c.appliesTo}:${c.polarity}:${c.enforcement}`);
      assert.deepEqual(csdnDirect, [s.expectedCsdn], s.name);
      for (const ws of ['ws:csdn-ops', 'ws:x-ops']) {
        const direct = listApplicableActiveConstraints(store, owner, sup, ws).map((c) => `${c.appliesTo}:${c.polarity}:${c.enforcement}`).sort();
        const projected = resolveEffectiveRules(summaryRules, { targetScope: ws }).map((r) => `${r.appliesTo}:${r.polarity}:${r.enforcement}`).sort();
        assert.deepEqual(projected, direct, `${s.name} projection mismatch on ${ws}`);
      }
    });
  }
});
