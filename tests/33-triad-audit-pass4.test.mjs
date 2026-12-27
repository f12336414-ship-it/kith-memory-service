import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { loadCandidateWorks, resolveDirectiveTargets } from '../dist/constraint-scopes.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTemp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-pass4-'));
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  return Promise.resolve(fn({ store, query, worker })).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

async function runIdle(worker) {
  for (let i = 0; i < 30; i += 1) {
    const r = await worker.tick();
    if (!r.extractedEvents && !r.indexedEvents) break;
  }
}

const sup = { ownerId: 'owner_p4', role: 'supervisor-reader' };

function assertAllowSuppressedForAllQueries(query, label) {
  const queries = [
    { query: '接着做上周任务', occurredFrom: '2026-12-14T00:00:00Z', occurredTo: '2026-12-23T23:59:59Z', preferTaskEvents: true },
    { query: '上周自动发布', occurredFrom: '2026-12-14T00:00:00Z', occurredTo: '2026-12-23T23:59:59Z' },
    { query: '自动发布' },
  ];
  for (const q of queries) {
    const res = query.recall({ ...q, limit: 10 }, sup);
    const leakedInItems = res.items.some((i) => i.text.includes('允许自动发布'));
    const leakedInTail = res.recentUnextractedEvents.some((i) => i.text.includes('允许自动发布'));
    assert.equal(leakedInItems, false, `${label} [${q.query}]: stale allow leaked into items: ${JSON.stringify(res.items)}`);
    assert.equal(leakedInTail, false, `${label} [${q.query}]: stale allow leaked into recentUnextractedEvents: ${JSON.stringify(res.recentUnextractedEvents)}`);
    if (q.query !== '接着做上周任务') {
      assert.ok(
        res.activeConstraints.some((c) => c.text.includes('不要自动发布')),
        `${label} [${q.query}]: expected active forbid constraint, got ${JSON.stringify(res.activeConstraints)}`
      );
    }
  }
}

test('P1: late Dec 16 backfill allow never resurfaces alongside Dec 22 forbid (before & after extraction)', async () => {
  for (const mode of ['backfill', 'live']) {
    await withTemp(async ({ store, query, worker }) => {
      store.appendEvents('owner_p4', 'kith', [{
        sourceEventId: 'forbid_dec22',
        kind: 'chat.user',
        actor: 'user',
        body: '以后不要自动发布到 CSDN',
        occurredAt: '2026-12-22T10:00:00Z',
        sensitivity: 'public',
        context: { workId: 'ws:csdn-ops' },
      }]);
      await runIdle(worker);

      store.appendEvents('owner_p4', mode === 'backfill' ? 'codex' : 'kith', [{
        sourceEventId: 'allow_dec16',
        kind: 'chat.user',
        actor: 'user',
        body: '允许自动发布到 CSDN',
        occurredAt: '2026-12-16T10:00:00Z',
        sensitivity: 'public',
        context: { workId: mode === 'backfill' ? 'main' : 'ws:csdn-ops' },
      }], { ingestMode: mode });

      // Before extraction of the late-arriving event
      assertAllowSuppressedForAllQueries(query, `${mode}:before-extract`);

      await runIdle(worker);

      // After extraction of the late-arriving event
      assertAllowSuppressedForAllQueries(query, `${mode}:after-extract`);
    });
  }
});

test('P1: two unextracted reverse-order directives let newer occurredAt forbid suppress older allow', async () => {
  await withTemp(async ({ store, query }) => {
    store.appendEvents('owner_p4', 'kith', [
      {
        sourceEventId: 'u_forbid_dec22',
        kind: 'chat.user',
        actor: 'user',
        body: '以后不要自动发布到 CSDN',
        occurredAt: '2026-12-22T10:00:00Z',
        sensitivity: 'public',
        context: { workId: 'ws:csdn-ops' },
      },
      {
        sourceEventId: 'u_allow_dec16',
        kind: 'chat.user',
        actor: 'user',
        body: '允许自动发布到 CSDN',
        occurredAt: '2026-12-16T10:00:00Z',
        sensitivity: 'public',
        context: { workId: 'main' },
      },
    ]);

    const res = query.recall({ query: '自动发布', limit: 10 }, sup);
    assert.equal(res.items.some((i) => i.text.includes('允许自动发布')), false);
    assert.equal(res.recentUnextractedEvents.some((i) => i.text.includes('允许自动发布')), false);
    assert.ok(res.activeConstraints.some((c) => c.text.includes('不要自动发布')));
  });
});

test('P1 control: forward-order Dec 16 forbid then Dec 22 allow permits the newer allow', async () => {
  await withTemp(async ({ store, query, worker }) => {
    store.appendEvents('owner_p4', 'kith', [{
      sourceEventId: 'fwd_forbid',
      kind: 'chat.user',
      actor: 'user',
      body: '以后不要自动发布到 CSDN',
      occurredAt: '2026-12-16T10:00:00Z',
      sensitivity: 'public',
      context: { workId: 'ws:csdn-ops' },
    }]);
    await runIdle(worker);

    store.appendEvents('owner_p4', 'kith', [{
      sourceEventId: 'fwd_allow',
      kind: 'chat.user',
      actor: 'user',
      body: '允许自动发布到 CSDN',
      occurredAt: '2026-12-22T10:00:00Z',
      sensitivity: 'public',
      context: { workId: 'ws:csdn-ops' },
    }]);
    await runIdle(worker);

    const res = query.recall({ query: '自动发布', limit: 10 }, sup);
    assert.ok(
      res.items.some((i) => i.text.includes('允许自动发布')),
      `expected newer Dec 22 allow to be returned, got ${JSON.stringify(res.items)}`
    );
    assert.equal(res.activeConstraints.some((c) => c.text.includes('不要自动发布')), false);
  });
});

test('P1: 40 shorter same-topic distractors never crowd out task.receipt under preferTaskEvents', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const [receipt] = store.appendEvents('owner_p4', 'kith', [{
      sourceEventId: 'task_rec_interview',
      kind: 'task.receipt',
      actor: 'system',
      body: '[后台任务回执 task_iv_1 | done] 上周完成的面试纪要整理任务：已输出候选人评估维度、技术问题清单、复试安排以及后续跟进建议，并保存到工作区面试文件夹中备查。',
      occurredAt: '2026-12-18T10:00:00Z',
      sensitivity: 'public',
      context: { workId: 'main' },
    }]);
    const distractors = Array.from({ length: 40 }, (_, i) => ({
      sourceEventId: `dist_${i}`,
      kind: 'chat.user',
      actor: 'user',
      body: `面试后聚餐预约记录 #${i + 1}`,
      occurredAt: new Date(Date.parse('2026-12-19T10:00:00Z') + i * 60_000).toISOString(),
      sensitivity: 'public',
      context: { workId: 'main' },
    }));
    store.appendEvents('owner_p4', 'kith', distractors);
    await runIdle(worker);

    const res = query.recall({
      query: '继续做上周的面试任务',
      occurredFrom: '2026-12-14T00:00:00Z',
      occurredTo: '2026-12-20T23:59:59Z',
      preferTaskEvents: true,
      limit: 5,
    }, sup);
    assert.ok(res.items.length > 0);
    assert.equal(res.items[0].id, receipt.eventId, `expected task.receipt first, got ${JSON.stringify(res.items)}`);
  });
});

test('Perf: preloaded CandidateWorksMap matches uncached resolveDirectiveTargets identically', async () => {
  await withTemp(async ({ store }) => {
    store.appendEvents('owner_p4', 'kith', [
      { sourceEventId: 'w1', kind: 'chat.user', actor: 'user', body: '在 CSDN 整理技术文章', occurredAt: '2026-12-15T10:00:00Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
      { sourceEventId: 'w2', kind: 'chat.user', actor: 'user', body: '在 X 平台发布动态', occurredAt: '2026-12-15T11:00:00Z', sensitivity: 'public', context: { workId: 'ws:x-ops' } },
    ]);
    const preloaded = loadCandidateWorks(store.db, 'owner_p4');
    const samples = [
      '以后不要自动发布到 CSDN',
      '除了 X 平台之外其他渠道禁止自动发布',
      '所有平台必须先审后发',
    ];
    for (const text of samples) {
      assert.deepEqual(
        resolveDirectiveTargets(store.db, 'owner_p4', 'main', text, preloaded),
        resolveDirectiveTargets(store.db, 'owner_p4', 'main', text)
      );
    }
  });
});
