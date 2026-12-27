import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTemp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-inv32-'));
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

const sup = { ownerId: 'owner_inv', role: 'supervisor-reader' };

test('ISO timestamp canonicalization: Z, .000Z, and +08:00 match identically and exclude +500ms in recall & paginated timeline', async () => {
  await withTemp(async ({ store, query, worker }) => {
    store.appendEvents('owner_inv', 's', [
      { sourceEventId: 'e_z', kind: 'chat.user', actor: 'user', body: 'ISOCANON 事件甲', occurredAt: '2026-12-20T12:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'e_ms', kind: 'chat.user', actor: 'user', body: 'ISOCANON 事件乙', occurredAt: '2026-12-20T12:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'e_tz', kind: 'chat.user', actor: 'user', body: 'ISOCANON 事件丙', occurredAt: '2026-12-20T20:00:00+08:00', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'e_late', kind: 'chat.user', actor: 'user', body: 'ISOCANONLATE 事件丁', occurredAt: '2026-12-20T12:00:00.500Z', sensitivity: 'public', context: { workId: 'main' } },
    ]);
    await runIdle(worker);

    const rZ = query.recall({ query: 'ISOCANON', asOf: '2026-12-20T12:00:00Z', limit: 10 }, sup);
    const rMs = query.recall({ query: 'ISOCANON', asOf: '2026-12-20T12:00:00.000Z', limit: 10 }, sup);
    const idsZ = rZ.items.map((i) => i.id).sort();
    const idsMs = rMs.items.map((i) => i.id).sort();
    assert.deepEqual(idsZ, idsMs);
    assert.equal(idsZ.length, 3);
    assert.ok(!rZ.items.some((i) => i.text.includes('ISOCANONLATE')));

    // Paginated timeline across mixed-format rows at the exact same instant must neither skip nor duplicate.
    const seen = [];
    let cursor;
    for (let p = 0; p < 10; p += 1) {
      const page = query.timeline({ toIso: '2026-12-20T12:00:00.000Z', order: 'asc', limit: 1, cursor }, sup);
      for (const ev of page.events) seen.push(ev.sourceEventId);
      if (!page.nextCursor) break;
      cursor = page.nextCursor;
    }
    assert.deepEqual(seen.sort(), ['e_ms', 'e_tz', 'e_z']);
  });
});

test('asOf-only query filters out future corroborating sourceEventIds identically to asOf + knownAt', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const [e1] = store.appendEvents('owner_inv', 's', [{ sourceEventId: 'pref_jan', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2026-01-10T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } }]);
    const [e2] = store.appendEvents('owner_inv', 's', [{ sourceEventId: 'pref_feb', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2026-02-10T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } }]);
    await runIdle(worker);

    const asOfOnly = query.recall({ query: '风格回复', asOf: '2026-01-31T23:59:59Z', limit: 5 }, sup);
    const withKnown = query.recall({ query: '风格回复', asOf: '2026-01-31T23:59:59Z', knownAt: new Date().toISOString(), limit: 5 }, sup);
    const m1 = asOfOnly.items.find((i) => i.targetKind === 'memory');
    const m2 = withKnown.items.find((i) => i.targetKind === 'memory');
    assert.ok(m1 && m2);
    assert.deepEqual(m1.sourceEventIds, [e1.eventId]);
    assert.ok(!m1.sourceEventIds.includes(e2.eventId));
    assert.deepEqual(m1.sourceEventIds, m2.sourceEventIds);
  });
});

test('newer ws:csdn-ops forbid suppresses older main allow in both extracted and unextracted tail recall', async () => {
  await withTemp(async ({ store, query, worker }) => {
    store.appendEvents('owner_inv', 's', [
      { sourceEventId: 'allow_main', kind: 'chat.user', actor: 'user', body: '允许自动发布到 CSDN', occurredAt: '2026-12-10T10:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'forbid_csdn', kind: 'chat.user', actor: 'user', body: '以后不要自动发布到 CSDN', occurredAt: '2026-12-20T10:00:00Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
    ]);

    // 1) Before extraction (unextracted tail)
    const unextracted = query.recall({ query: '自动发布 CSDN', limit: 10 }, sup);
    assert.ok(!unextracted.recentUnextractedEvents.some((e) => e.text.includes('允许自动发布到 CSDN')));
    assert.ok(!unextracted.items.some((e) => e.text.includes('允许自动发布到 CSDN')));

    // 2) After extraction (constraints + memories)
    await runIdle(worker);
    const extracted = query.recall({ query: '自动发布 CSDN', limit: 10 }, sup);
    assert.ok(!extracted.items.some((i) => i.text.includes('允许自动发布到 CSDN')), `stale allow leaked: ${JSON.stringify(extracted.items)}`);
    assert.ok(extracted.activeConstraints.some((c) => c.text.includes('不要自动发布到 CSDN')), `missing forbid constraint: ${JSON.stringify(extracted.activeConstraints)}`);

    // 3) Empty window continuation query also suppresses the stale allow
    const winRecall = query.recall({ query: '', occurredFrom: '2026-12-01T00:00:00Z', occurredTo: '2026-12-25T00:00:00Z', limit: 10 }, sup);
    assert.ok(!winRecall.items.some((i) => i.text.includes('允许自动发布到 CSDN')));
  });
});

test('preferTaskEvents prioritizes task.receipt and task receipt system events ahead of newer restaurant chats', async () => {
  await withTemp(async ({ store, query, worker }) => {
    store.appendEvents('owner_inv', 's', [
      { sourceEventId: 't_rec', kind: 'task.receipt', actor: 'system', body: '任务回执：上周的面试复盘已整理完毕', occurredAt: '2026-12-15T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 't_sys', kind: 'chat.system', actor: 'system', body: '[后台任务回执 task_1 | done] 完成了候选人排期', occurredAt: '2026-12-15T10:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      ...Array.from({ length: 6 }, (_, idx) => {
        const i = idx + 1;
        return { sourceEventId: `rest_${i}`, kind: 'chat.user', actor: 'user', body: `预约餐厅记录 #${i}`, occurredAt: `2026-12-18T1${i}:00:00Z`, sensitivity: 'public', context: { workId: 'main' } };
      }),
    ]);
    await runIdle(worker);

    const res = query.recall({ query: '', occurredFrom: '2026-12-14T00:00:00Z', occurredTo: '2026-12-20T00:00:00Z', preferTaskEvents: true, limit: 5 }, sup);
    assert.equal(res.items[0]?.kind, 'task.receipt');
    assert.ok(res.items[0]?.text.includes('面试复盘'));
    assert.ok(res.items[1]?.text.includes('[后台任务回执 task_1'));
  });
});

test('preferTaskEvents keeps task.receipt first even when newer restaurant chats also mention the topic (F1)', async () => {
  await withTemp(async ({ store, query, worker }) => {
    store.appendEvents('owner_inv', 's', [
      { sourceEventId: 't_iv', kind: 'task.receipt', actor: 'system', body: '任务回执：上周的面试纪要已完成归档', occurredAt: '2026-12-15T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      ...Array.from({ length: 6 }, (_, idx) => {
        const i = idx + 1;
        return { sourceEventId: `rest_iv_${i}`, kind: 'chat.user', actor: 'user', body: `预约面试后聚餐餐厅记录 #${i}`, occurredAt: `2026-12-18T1${i}:00:00Z`, sensitivity: 'public', context: { workId: 'main' } };
      }),
    ]);

    // Before extraction: non-directive restaurant chats must NOT crowd recentUnextractedEvents when preferTaskEvents=true.
    const unex = query.recall({ query: '面试', occurredFrom: '2026-12-14T00:00:00Z', occurredTo: '2026-12-20T00:00:00Z', preferTaskEvents: true, limit: 4 }, sup);
    assert.equal(unex.items[0]?.kind, 'task.receipt');
    assert.equal(unex.recentUnextractedEvents.length, 0);

    // After extraction: FTS hits must still rank task.receipt BEFORE topic-overlapping restaurant chats.
    await runIdle(worker);
    const ex = query.recall({ query: '面试', occurredFrom: '2026-12-14T00:00:00Z', occurredTo: '2026-12-20T00:00:00Z', preferTaskEvents: true, limit: 4 }, sup);
    assert.equal(ex.items[0]?.kind, 'task.receipt');
    assert.ok(ex.items[0]?.text.includes('面试纪要'));
  });
});
