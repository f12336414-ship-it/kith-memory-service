import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { commitEventExtractionInTx } from '../dist/extractor-consolidate.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';
import { buildFtsMatchQuery, tokenizeForFts } from '../dist/tokenizer.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kith-mem-p5-'));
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
    `SELECT e.*, c.work_id, c.conversation_id, c.turn_id, c.origin_message_id FROM events e
     LEFT JOIN event_context c ON c.event_id = e.event_id
     WHERE e.owner_id = ? AND e.seq > ? AND e.deleted_at IS NULL ORDER BY e.seq ASC`
  ).all(ownerId, state.extractedThrough);
  for (const r of rows) {
    const ev = store.getEventById(ownerId, String(r.event_id));
    if (!ev) continue;
    const cands = extractor.extractSync(ev, { store, ownerId });
    commitEventExtractionInTx(store, ownerId, ev, cands, { advanceCursor: true });
  }
  store.setEngineState(ownerId, { extractedThrough: store.currentSeq(ownerId), indexedThrough: store.currentSeq(ownerId) });
}

test('Issue 5: same-timestamp (dt=0) allow vs forbid converges identically regardless of import order, source, or extraction state', async () => {
  const ts = '2026-12-22T04:00:00.000Z';
  const tsMinus1 = '2026-12-22T03:59:59.999Z';
  const tsPlus1 = '2026-12-22T04:00:00.001Z';

  for (const scenario of [
    { name: 'allowFirst dt=0 live', order: 'allowFirst', src: 'kith', allowAt: ts, expectForbid: true },
    { name: 'forbidFirst dt=0 live', order: 'forbidFirst', src: 'kith', allowAt: ts, expectForbid: true },
    { name: 'forbidFirst dt=0 cross-source', order: 'forbidFirst', src: 'codex_backfill', allowAt: ts, expectForbid: true },
    { name: 'forbidFirst dt=-1 live', order: 'forbidFirst', src: 'kith', allowAt: tsMinus1, expectForbid: true },
    { name: 'forbidFirst dt=+1 live', order: 'forbidFirst', src: 'kith', allowAt: tsPlus1, expectForbid: false },
  ]) {
    await withTempStore((store) => {
      const owner = 'o_tie';
      const sup = { ownerId: owner, role: 'supervisor-reader' };
      store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 专栏');
      const engine = new MemoryQueryEngine(store);
      const forbidEv = {
        sourceEventId: 'ev_forbid', kind: 'chat.user', actor: 'user',
        body: '以后不要自动发布到CSDN', occurredAt: ts, sensitivity: 'public',
        context: { workId: 'main' },
      };
      const allowEv = {
        sourceEventId: 'ev_allow', kind: 'chat.user', actor: 'user',
        body: '允许自动发布到CSDN', occurredAt: scenario.allowAt, sensitivity: 'public',
        context: { workId: 'main' },
      };
      const first = scenario.order === 'allowFirst' ? { src: 'kith', ev: allowEv } : { src: 'kith', ev: forbidEv };
      const second = scenario.order === 'allowFirst' ? { src: 'kith', ev: forbidEv } : { src: scenario.src, ev: allowEv };
      store.appendEvents(owner, first.src, [first.ev]);
      store.appendEvents(owner, second.src, [second.ev]);

      // Phase 1: pending (unextracted)
      const pending = engine.recall({ query: '自动发布', limit: 10 }, sup);
      const pendingAllowItems = pending.items.filter((i) => i.text.includes('允许自动发布到CSDN'));
      const pendingAllowTail = pending.recentUnextractedEvents.filter((i) => i.text.includes('允许自动发布到CSDN'));
      if (scenario.expectForbid) {
        assert.equal(pendingAllowItems.length, 0, `${scenario.name} pending items leaked allow`);
        assert.equal(pendingAllowTail.length, 0, `${scenario.name} pending tail leaked allow`);
        assert.ok(pending.activeConstraints.some((c) => c.text.includes('不要自动发布')), `${scenario.name} pending missing forbid`);
      } else {
        assert.equal(pending.activeConstraints.length, 0, `${scenario.name} pending should allow newer dt=+1`);
      }

      // Phase 2: extracted
      drainExtractSync(store, owner);
      const extracted = engine.recall({ query: '自动发布', limit: 10 }, sup);
      const activeCsts = listApplicableActiveConstraints(store, owner, sup);
      const structAllow = extracted.items.filter((i) => i.targetKind === 'memory' && i.text.includes('允许'));
      const rawAllow = extracted.items.filter((i) => i.targetKind === 'event' && i.text.includes('允许自动发布到CSDN'));
      if (scenario.expectForbid) {
        assert.equal(activeCsts.length, 1, `${scenario.name} extracted activeConstraints count`);
        assert.equal(activeCsts[0].polarity, 'forbid', `${scenario.name} extracted polarity`);
        assert.equal(structAllow.length, 0, `${scenario.name} extracted leaked structured allow`);
        assert.equal(rawAllow.length, 0, `${scenario.name} extracted leaked raw allow event`);
      } else {
        assert.equal(activeCsts.length, 1, `${scenario.name} dt=+1 extracted activeConstraints count`);
        assert.equal(activeCsts[0].polarity, 'allow', `${scenario.name} dt=+1 extracted polarity`);
      }
    });
  }
});

test('Issue 3: 100k-row composite window + keyword + preferTaskEvents stays fast and never nested-loop scans FTS', async () => {
  await withTempStore((store) => {
    const owner = 'o_perf100k';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    const total = 100_000;
    const startMs = Date.parse('2025-01-01T00:00:00.000Z');
    const spanMs = Date.parse('2025-12-25T00:00:00.000Z') - startMs;
    const insE = store.db.prepare(
      `INSERT INTO events (event_id,owner_id,source_id,source_event_id,kind,actor,body,content_hash,occurred_at,recorded_at,seq,is_directive,sensitivity)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,0,'private')`
    );
    const insC = store.db.prepare('INSERT INTO event_context (event_id,owner_id,work_id) VALUES (?,?,?)');
    const insF = store.db.prepare('INSERT INTO events_fts (event_id,owner_id,work_id,tokens) VALUES (?,?,?,?)');
    store.ensureOwner(owner);
    store.db.exec('BEGIN IMMEDIATE;');
    for (let i = 0; i < total; i += 1) {
      const id = `evt_p_${i}`;
      const occ = new Date(startMs + Math.floor((i / total) * spanMs)).toISOString();
      const isInterview = i % 37 === 0;
      const workId = i % 18 === 0 ? 'main' : `ws:w${i % 17}`;
      const kind = isInterview ? 'task.receipt' : 'chat.user';
      const body = isInterview
        ? `面试任务回执：完成第 ${i} 轮面试复盘与总结`
        : `自动整理巡检日志第 ${i} 条：每日定时汇总归档`;
      insE.run(id, owner, 's1', `se_${i}`, kind, 'user', body, `h${i}`, occ, occ, i + 1);
      insC.run(id, owner, workId);
      insF.run(id, owner, workId, tokenizeForFts(body));
    }
    store.db.prepare('UPDATE owner_seq SET last_seq = ? WHERE owner_id = ?').run(total, owner);
    store.db.exec('COMMIT;');
    store.setEngineState(owner, { extractedThrough: total, indexedThrough: total });

    const from = '2025-12-18T00:00:00.000Z';
    const to = '2025-12-24T23:59:59.999Z';
    const engine = new MemoryQueryEngine(store);

    // Verify CROSS JOIN query plan drives from FTS virtual table first (never nested-loop FTS rescan after date index).
    const plan = store.db.prepare(
      `EXPLAIN QUERY PLAN SELECT e.event_id FROM events_fts f
       CROSS JOIN events e ON e.event_id = f.event_id
       WHERE events_fts MATCH ? AND e.owner_id = ? AND strftime('%Y-%m-%dT%H:%M:%fZ', e.occurred_at) >= ? AND strftime('%Y-%m-%dT%H:%M:%fZ', e.occurred_at) <= ?`
    ).all(buildFtsMatchQuery('面试'), owner, from, to).map((r) => String(r.detail));
    assert.ok(plan[0]?.includes('events_fts') || plan[0]?.includes('VIRTUAL TABLE'), `expected FTS-first plan, got: ${JSON.stringify(plan)}`);

    // Warmup + measure bounded window + "面试" + preferTaskEvents
    engine.recall({ query: '面试', occurredFrom: from, occurredTo: to, preferTaskEvents: true, limit: 5 }, sup);
    const t0 = performance.now();
    const interviewRes = engine.recall({ query: '面试', occurredFrom: from, occurredTo: to, preferTaskEvents: true, limit: 5 }, sup);
    const interviewMs = performance.now() - t0;
    assert.equal(interviewRes.items.length, 5);
    assert.ok(interviewRes.items.every((it) => it.kind === 'task.receipt'));
    assert.ok(interviewMs < 200, `bounded interview window took ${interviewMs.toFixed(1)}ms (budget <200ms)`);

    // High-frequency keyword "自动整理" within bounded window
    const t1 = performance.now();
    const autoRes = engine.recall({ query: '自动整理', occurredFrom: from, occurredTo: to, limit: 5 }, sup);
    const autoMs = performance.now() - t1;
    assert.equal(autoRes.items.length, 5);
    assert.ok(autoMs < 200, `bounded autoTidy window took ${autoMs.toFixed(1)}ms (budget <200ms)`);

    // Immediate follow-up window query (no keyword)
    const t2 = performance.now();
    const followRes = engine.recall({ query: '', occurredFrom: from, occurredTo: to, preferTaskEvents: true, limit: 5 }, sup);
    const followMs = performance.now() - t2;
    assert.equal(followRes.items.length, 5);
    assert.ok(followRes.items.every((it) => it.kind === 'task.receipt'));
    assert.ok(followMs < 50, `follow-up window query took ${followMs.toFixed(1)}ms (budget <50ms)`);

    // Wide window (>4,000 rows, forces FTS-first CROSS JOIN path) stays fast and accurate
    const wideFrom = '2025-12-01T00:00:00.000Z';
    const t3 = performance.now();
    const wideRes = engine.recall({ query: '面试', occurredFrom: wideFrom, occurredTo: to, preferTaskEvents: true, limit: 5 }, sup);
    const wideMs = performance.now() - t3;
    assert.equal(wideRes.items.length, 5);
    assert.ok(wideRes.items.every((it) => it.kind === 'task.receipt'));
    assert.ok(wideMs < 200, `wide (>4000 rows) interview window took ${wideMs.toFixed(1)}ms (budget <200ms)`);
  });
});
