import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { exportArchive, exportTombstoneLog, importArchive } from '../dist/archive.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { buildMcpTools } from '../dist/mcp-tools.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTemp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-triad31-'));
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  return Promise.resolve(fn({ dir, store, query, worker })).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

async function runIdle(worker) {
  for (let i = 0; i < 30; i += 1) {
    const r = await worker.tick();
    if ((r.claimed ?? 0) + (r.extractedEvents ?? 0) + (r.completed ?? 0) === 0) break;
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function snapshotMemoryState(store, query, owner, asOfPoints) {
  const rows = store.db.prepare(
    `SELECT memory_id, revision, status, value, valid_from, valid_to, source_event_ids_json
     FROM memories
     WHERE owner_id = ? AND recorded_to IS NULL AND status != 'withdrawn'
     ORDER BY valid_from ASC, revision ASC`
  ).all(owner).map((r) => ({
    memoryId: String(r.memory_id),
    revision: Number(r.revision),
    status: String(r.status),
    value: String(r.value),
    validFrom: String(r.valid_from),
    validTo: r.valid_to === null ? null : String(r.valid_to),
    sourceEventIds: JSON.parse(String(r.source_event_ids_json)),
  }));
  const sup = { ownerId: owner, role: 'supervisor-reader' };
  const recalls = Object.fromEntries(asOfPoints.map((asOf) => [
    asOf,
    query.recall({ query: '主库', asOf, limit: 10 }, sup).items
      .filter((i) => i.targetKind === 'memory')
      .map((i) => ({ id: i.id, revision: i.revision, text: i.text, sourceEventIds: i.sourceEventIds })),
  ]));
  const current = query.recall({ query: '主库', limit: 10 }, sup).items
    .filter((i) => i.targetKind === 'memory')
    .map((i) => ({ id: i.id, revision: i.revision, text: i.text, sourceEventIds: i.sourceEventIds }));
  return { rows, recalls, current };
}

for (const scenario of [
  { name: 'middle delete (A->B->C, forget B)', targetKey: 'e2', expectedActive: /DuckDB/, expectedAsOfMid: /SQLite/, deletedWord: 'MySQL' },
  { name: 'latest delete (A->B->C, forget C)', targetKey: 'e3', expectedActive: /MySQL/, expectedAsOfMid: /MySQL/, deletedWord: 'DuckDB' },
]) {
  test(`P0 3-path archive restore parity: ${scenario.name} + subsequent write D reuses memory_id`, async () => {
    await withTemp(async ({ dir, store, query, worker }) => {
      const owner = `owner_3path_${scenario.targetKey}`;
      const [e1] = store.appendEvents(owner, 'kith', [{
        sourceEventId: 'e1', kind: 'chat.user', actor: 'user',
        body: '我决定用 SQLite 作为主库。', occurredAt: '2025-01-01T00:00:00Z',
      }]);
      const [e2] = store.appendEvents(owner, 'kith', [{
        sourceEventId: 'e2', kind: 'chat.user', actor: 'user',
        body: '我决定改用 MySQL 作为主库。', occurredAt: '2025-06-01T00:00:00Z',
      }]);
      const [e3] = store.appendEvents(owner, 'kith', [{
        sourceEventId: 'e3', kind: 'chat.user', actor: 'user',
        body: '我决定改用 DuckDB 作为主库。', occurredAt: '2026-01-01T00:00:00Z',
      }]);
      await runIdle(worker);
      assert.ok(e1.eventId && e2.eventId && e3.eventId);

      // Export pre-forget archive BEFORE deleting anything.
      const preArchiveDir = path.join(dir, 'pre-archive');
      await exportArchive(store, preArchiveDir);

      // Perform live forget.
      const targetId = scenario.targetKey === 'e2' ? e2.eventId : e3.eventId;
      store.forgetSource(owner, { operationId: `op_forget_${scenario.targetKey}`, targetKind: 'event', targetId });
      await runIdle(worker);

      // Export post-forget archive + latest tombstone log.
      const postArchiveDir = path.join(dir, 'post-archive');
      const tombLogPath = path.join(dir, 'tombstones-latest.jsonl');
      await exportArchive(store, postArchiveDir);
      exportTombstoneLog(store, tombLogPath);

      const asOfPoints = ['2025-03-01T00:00:00Z', '2025-08-01T00:00:00Z', '2026-03-01T00:00:00Z'];
      const liveSnap = snapshotMemoryState(store, query, owner, asOfPoints);
      assert.equal(liveSnap.rows.filter((r) => r.status === 'active').length, 1);
      assert.match(liveSnap.current[0].text, scenario.expectedActive);
      assert.match(liveSnap.recalls['2025-08-01T00:00:00Z'][0].text, scenario.expectedAsOfMid);
      assert.ok(!JSON.stringify(liveSnap).includes(scenario.deletedWord), 'live forget must have zero resurrection');
      const canonicalMemId = liveSnap.rows[0].memoryId;

      const postDataDir = path.join(dir, 'imp-post');
      const preDataDir = path.join(dir, 'imp-pre');
      importArchive(postArchiveDir, postDataDir, { tombstoneLogPath: tombLogPath });
      importArchive(preArchiveDir, preDataDir, { tombstoneLogPath: tombLogPath });

      for (const [label, dataDir] of [['post-forget archive', postDataDir], ['pre-forget archive + tombstones', preDataDir]]) {
        const s = new MemoryCoreStore(dataDir);
        const q = new MemoryQueryEngine(s);
        const w = new MemoryJobWorker({ store: s, extractor: new RuleBasedMemoryExtractor() });
        try {
          const snap = snapshotMemoryState(s, q, owner, asOfPoints);
          assert.deepEqual(snap, liveSnap, `${label} must match live forget state identically`);
          assert.ok(!JSON.stringify(snap).includes(scenario.deletedWord), `${label} must have zero resurrection`);

          // Subsequent write D must reuse the SAME memory_id.
          s.appendEvents(owner, 'kith', [{
            sourceEventId: 'e4', kind: 'chat.user', actor: 'user',
            body: '我决定改用 ClickHouse 作为主库。', occurredAt: '2026-06-01T00:00:00Z',
          }]);
          await runIdle(w);
          const allIds = [...new Set(s.db.prepare('SELECT memory_id FROM memories WHERE owner_id = ?').all(owner).map((r) => r.memory_id))];
          assert.deepEqual(allIds, [canonicalMemId], `${label}: subsequent write D must reuse ${canonicalMemId}`);
          const activeAfterD = s.db.prepare(
            "SELECT memory_id, value, valid_to FROM memories WHERE owner_id = ? AND status = 'active' AND recorded_to IS NULL"
          ).all(owner);
          assert.equal(activeAfterD.length, 1);
          assert.match(String(activeAfterD[0].value), /ClickHouse/);
          assert.equal(activeAfterD[0].valid_to, null);
        } finally {
          s.close();
        }
      }
    });
  });
}

test('P1 fixed (asOf, knownAt) returns identical sourceEventIds even after later corroboration', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_hist_src';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    const [e1] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 's1', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-10T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    await runIdle(worker);
    await sleep(15);
    const knownAt1 = new Date().toISOString();
    await sleep(15);

    const before = query.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z', knownAt: knownAt1, limit: 5 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.equal(before.length, 1);
    assert.deepEqual(before[0].sourceEventIds, [e1.eventId]);

    const [e2] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 's2', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-03-10T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    await runIdle(worker);
    await sleep(15);
    const knownAt2 = new Date().toISOString();

    const after = query.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z', knownAt: knownAt1, limit: 5 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.equal(after.length, 1);
    assert.deepEqual(after[0].sourceEventIds, [e1.eventId], 'fixed (asOf, knownAt) sourceEventIds must be immutable');

    const afterAt2 = query.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z', knownAt: knownAt2, limit: 5 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.ok(afterAt2[0].sourceEventIds.includes(e2.eventId), 'newer knownAt sees corroborating event');

    // Also verify backfill event with occurred_at <= asOf but recorded_at > knownAt1 is excluded,
    // even if a historical row's source_event_ids_json was mutated in place to contain it.
    const [eBackfill] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 's3_bf', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-12T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' },
    }], { ingestMode: 'backfill' });
    store.db.prepare('UPDATE memories SET source_event_ids_json = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      .run(JSON.stringify([e1.eventId, e2.eventId, eBackfill.eventId]), owner, before[0].id, before[0].revision);
    const afterMutated = query.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00.000Z', knownAt: knownAt1, limit: 5 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.deepEqual(afterMutated[0].sourceEventIds, [e1.eventId]);

    // And when asOf < e2.occurredAt even at knownAt2, e2 is excluded from sourceEventIds.
    const earlyAsOf = query.recall({ query: '风格回复', asOf: '2025-02-01T00:00:00.000Z', knownAt: knownAt2, limit: 5 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.equal(earlyAsOf.length, 1);
    assert.ok(!earlyAsOf[0].sourceEventIds.includes(e2.eventId));
  });
});

test('P1 knownAt-only query does not return superseded 中文 after changing to 日文 (FTS + sidecar)', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_known_latest';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'k1', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-10T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    await runIdle(worker);
    await sleep(15);
    const feb = new Date().toISOString();
    await sleep(15);

    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'k2', kind: 'chat.user', actor: 'user',
      body: '我偏好用日文礼貌风格回复', occurredAt: '2025-02-10T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    await runIdle(worker);
    await sleep(15);
    const mar = new Date().toISOString();

    const r1 = store.db.prepare("SELECT memory_id, revision FROM memories WHERE owner_id = ? AND value LIKE '%中文%'").get(owner);
    assert.ok(r1, 'expected superseded 中文 revision in DB');

    // FTS only + sidecar trying to inject superseded r1 at knownAt=mar (without asOf).
    const zhAtMar = query.recall(
      { query: '中文', knownAt: mar, limit: 10 },
      sup,
      [{ targetKind: 'memory', targetId: String(r1.memory_id), revision: Number(r1.revision), score: 0.99, keyword: 5 }]
    ).items.filter((i) => i.targetKind === 'memory');
    assert.equal(zhAtMar.length, 0, 'knownAt-only query for 中文 must return 0 stale memory hits');

    const jaAtMar = query.recall({ query: '日文', knownAt: mar, limit: 10 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(jaAtMar.length, 1);
    assert.match(jaAtMar[0].text, /日文/);

    // At earlier knownAt=feb (before 日文 was recorded), 中文 is still the latest belief.
    const zhAtFeb = query.recall({ query: '中文', knownAt: feb, limit: 10 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(zhAtFeb.length, 1);
    assert.match(zhAtFeb[0].text, /中文/);

    // With explicit asOf in Jan + knownAt=mar, 中文 is returned for historical validity.
    const zhAsOfJan = query.recall({ query: '中文', asOf: '2025-01-15T00:00:00.000Z', knownAt: mar, limit: 10 }, sup)
      .items.filter((i) => i.targetKind === 'memory');
    assert.equal(zhAsOfJan.length, 1);
    assert.match(zhAsOfJan[0].text, /中文/);
  });
});

test('P1 native occurredFrom/occurredTo filtering + empty-query window mode via MCP memory_recall', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_window';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    const tools = buildMcpTools({ store, query });
    const recallTool = tools.find((t) => t.name === 'memory_recall');
    assert.ok(recallTool);

    const lastWeekStart = '2026-12-14T00:00:00.000Z';
    const lastWeekEnd = '2026-12-20T23:59:59.999Z';

    // 1 last-week interview target + 12 this-week interview distractors.
    const [targetEv] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_target', kind: 'chat.user', actor: 'user',
      body: '上周三参加了算法技术面试，重点考了分布式锁。', occurredAt: '2026-12-16T09:00:00.000Z',
    }]);
    const distractors = Array.from({ length: 12 }, (_, idx) => ({
      sourceEventId: `w_dist_${idx}`, kind: 'chat.user', actor: 'user',
      body: `本周第${idx + 1}场面试复盘，讨论了系统设计。`, occurredAt: `2026-12-22T${String(10 + idx).padStart(2, '0')}:00:00.000Z`,
    }));
    const distResults = store.appendEvents(owner, 'kith', distractors);

    // 50d-old tax record + unrelated last-week restaurant record.
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 'w_tax_old', kind: 'chat.user', actor: 'user', body: '五十天前完成了年度退税申报。', occurredAt: '2026-11-05T10:00:00.000Z' },
      { sourceEventId: 'w_dinner', kind: 'chat.user', actor: 'user', body: '上周预订了法餐纪念日餐厅。', occurredAt: '2026-12-17T19:00:00.000Z' },
    ]);

    // Last-week allow + yesterday forbid constraint.
    const [allowEv] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_allow', kind: 'chat.user', actor: 'user',
      body: '允许对外发布周报。', occurredAt: '2026-12-15T10:00:00.000Z',
    }]);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_forbid', kind: 'chat.user', actor: 'user',
      body: '以后禁止对外发布周报。', occurredAt: '2026-12-26T10:00:00.000Z',
    }]);
    await runIdle(worker);

    // 1) Last-week interview target returned, zero this-week distractors (even with sidecar trying to inject a distractor).
    const hitRes = query.recall(
      { query: '面试', occurredFrom: lastWeekStart, occurredTo: lastWeekEnd, limit: 10 },
      sup,
      [{ targetKind: 'event', targetId: distResults[0].eventId, score: 0.99, keyword: 5 }]
    );
    assert.ok(hitRes.items.some((i) => i.id === targetEv.eventId && i.text.includes('分布式锁')));
    assert.ok(hitRes.items.every((i) => i.occurredAt >= lastWeekStart && i.occurredAt <= lastWeekEnd));

    // 2) 50d-old tax record -> 0 hits in last week.
    const taxRes = await recallTool.run({ query: '退税', occurred_from: lastWeekStart, occurred_to: lastWeekEnd, limit: 5 }, sup);
    assert.equal(taxRes.items.length, 0);

    // 3) Unrelated topic -> 0 hits in last week.
    const pianoRes = await recallTool.run({ query: '钢琴', occurred_from: lastWeekStart, occurred_to: lastWeekEnd, limit: 5 }, sup);
    assert.equal(pianoRes.items.length, 0);

    // 4) Empty-query window mode via MCP: suppresses last-week allow and returns yesterday's forbid constraint.
    const winRes = await recallTool.run({ query: '', occurred_from: lastWeekStart, occurred_to: lastWeekEnd, limit: 10 }, sup);
    assert.ok(winRes.items.some((i) => i.id === targetEv.eventId));
    assert.ok(!winRes.items.some((i) => i.id === allowEv.eventId), 'stale last-week allow must be suppressed');
    assert.ok(winRes.suppressedStaleMemoryIds.includes(allowEv.eventId), 'suppressed allow must be recorded');
    assert.ok(winRes.activeConstraints.some((c) => c.text.includes('发布') || c.text.includes('周报')), 'yesterday forbid constraint must be returned');
    assert.ok(winRes.items.every((i) => i.occurredAt >= lastWeekStart && i.occurredAt <= lastWeekEnd));

    // 5) Unextracted tail: out-of-window non-directive chat.user (including 63d-old highest-seq event)
    // must NOT leak into recentUnextractedEvents, while an out-of-window directive forbid event MUST stay.
    const [unextOldChat] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_unext_63d', kind: 'chat.user', actor: 'user',
      body: '接着做上周任务，退税已经全部完成。', occurredAt: '2026-10-25T10:00:00.000Z',
    }]);
    const [unextInWinChat] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_unext_inwin', kind: 'chat.user', actor: 'user',
      body: '上周五补充了面试复盘要点。', occurredAt: '2026-12-18T10:00:00.000Z',
    }]);
    const [unextForbidDir] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'w_unext_dir', kind: 'chat.user', actor: 'user',
      body: '以后禁止向外部群发送截图。', occurredAt: '2026-12-26T12:00:00.000Z',
    }]);
    const unextRes = await recallTool.run({ query: '', occurred_from: lastWeekStart, occurred_to: lastWeekEnd, limit: 10 }, sup);
    assert.ok(!unextRes.recentUnextractedEvents.some((i) => i.id === unextOldChat.eventId), '63d-old unextracted chat must not leak into window');
    assert.ok(unextRes.recentUnextractedEvents.some((i) => i.id === unextInWinChat.eventId), 'in-window unextracted chat should remain');
    assert.ok(unextRes.recentUnextractedEvents.some((i) => i.id === unextForbidDir.eventId), 'out-of-window unextracted directive forbid must remain');

    // Empty query WITHOUT window bounds still rejects.
    await assert.rejects(() => recallTool.run({ query: '' }, sup), /Parameter "query" must be a non-empty string/);
  });
});
