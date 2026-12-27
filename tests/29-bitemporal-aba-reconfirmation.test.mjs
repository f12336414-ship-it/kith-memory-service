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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-aba-'));
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  return Promise.resolve(fn({ store, query, worker })).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

function permutations(arr) {
  if (arr.length <= 1) return [arr];
  const out = [];
  for (let i = 0; i < arr.length; i += 1) {
    for (const rest of permutations([...arr.slice(0, i), ...arr.slice(i + 1)])) {
      out.push([arr[i], ...rest]);
    }
  }
  return out;
}

const ABA_EVENTS = [
  { key: '1', sourceEventId: 'aba_1', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
  { key: '2', sourceEventId: 'aba_2', kind: 'chat.user', actor: 'user', body: '我偏好用日文礼貌风格回复', occurredAt: '2025-06-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
  { key: '3', sourceEventId: 'aba_3', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2026-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
];

const memoryText = (query, ownerId, opts = {}) =>
  query.recall({ query: '风格回复', limit: 10, ...opts }, { ownerId, role: 'supervisor-reader' })
    .items.filter((i) => i.targetKind === 'memory').map((i) => i.text);

test('A-B-A reconfirmation converges across all 6 permutations in live, backfill, and mixed modes', async () => {
  const perms = permutations(ABA_EVENTS);
  assert.equal(perms.length, 6);

  for (const mode of ['live', 'backfill']) {
    for (const perm of perms) {
      await withTemp(async ({ store, query, worker }) => {
        const ownerId = `aba_${mode}_${perm.map((e) => e.key).join('')}`;
        for (const ev of perm) {
          store.appendEvents(ownerId, 'src_aba', [{ ...ev, sourceEventId: `${ownerId}_${ev.sourceEventId}` }], { ingestMode: mode });
          await worker.extractPendingForOwner(ownerId, 50);
        }
        const cur = memoryText(query, ownerId);
        assert.equal(cur.length, 1, `${ownerId}: expected sole active memory, got ${JSON.stringify(cur)}`);
        assert.ok(cur[0].includes('中文'), `${ownerId}: current must be 中文, got ${cur[0]}`);
        assert.ok(memoryText(query, ownerId, { asOf: '2025-03-01T00:00:00.000Z' }).some((t) => t.includes('中文')), `${ownerId}: 2025-03 must be 中文`);
        assert.ok(memoryText(query, ownerId, { asOf: '2025-08-01T00:00:00.000Z' }).some((t) => t.includes('日文')), `${ownerId}: 2025-08 must be 日文`);
        assert.ok(memoryText(query, ownerId, { asOf: '2026-03-01T00:00:00.000Z' }).some((t) => t.includes('中文')), `${ownerId}: 2026-03 must be 中文`);

        const activeCount = store.db.prepare(
          "SELECT COUNT(*) AS c FROM memories WHERE owner_id = ? AND status = 'active' AND recorded_to IS NULL"
        ).get(ownerId).c;
        assert.equal(Number(activeCount), 1, `${ownerId}: must have exactly 1 active revision`);
      });
    }
  }

  // Mixed mode: live(1, 3) then backfill(2), verify fixed (asOf, knownAt) immutability
  await withTemp(async ({ store, query, worker }) => {
    const ownerId = 'aba_mixed_132';
    store.appendEvents(ownerId, 'src_kith', [ABA_EVENTS[0]], { ingestMode: 'live' });
    await worker.extractPendingForOwner(ownerId, 50);
    store.appendEvents(ownerId, 'src_kith', [ABA_EVENTS[2]], { ingestMode: 'live' });
    await worker.extractPendingForOwner(ownerId, 50);

    await new Promise((r) => setTimeout(r, 15));
    const tBeforeBackfill = new Date().toISOString();
    await new Promise((r) => setTimeout(r, 15));

    store.appendEvents(ownerId, 'src_codex', [ABA_EVENTS[1]], { ingestMode: 'backfill' });
    await worker.extractPendingForOwner(ownerId, 50);
    const tAfterBackfill = new Date().toISOString();

    assert.ok(memoryText(query, ownerId).some((t) => t.includes('中文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2025-08-01T00:00:00.000Z', knownAt: tBeforeBackfill }).every((t) => t.includes('中文') && !t.includes('日文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2025-08-01T00:00:00.000Z', knownAt: tAfterBackfill }).some((t) => t.includes('日文')));

    // Idempotent replay creates zero extra revisions
    const revCountBefore = Number(store.db.prepare('SELECT COUNT(*) AS c FROM memories WHERE owner_id = ?').get(ownerId).c);
    store.appendEvents(ownerId, 'src_codex', [ABA_EVENTS[1]], { ingestMode: 'backfill' });
    await worker.extractPendingForOwner(ownerId, 50);
    const revCountAfter = Number(store.db.prepare('SELECT COUNT(*) AS c FROM memories WHERE owner_id = ?').get(ownerId).c);
    assert.equal(revCountAfter, revCountBefore);
  });
});

test('historical corroborated slice split (A -> A -> C -> B) and late historical withdraw safety', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const ownerId = 'aba_hist_split';
    const seq = [
      { sourceEventId: 'h_a1', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'h_a2', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-09-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'h_c', kind: 'chat.user', actor: 'user', body: '我偏好用英文简洁风格回复', occurredAt: '2026-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'h_b', kind: 'chat.user', actor: 'user', body: '我偏好用日文礼貌风格回复', occurredAt: '2025-06-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ];
    for (const ev of seq) {
      store.appendEvents(ownerId, 'src_hist', [ev], { ingestMode: 'backfill' });
      await worker.extractPendingForOwner(ownerId, 50);
    }
    assert.ok(memoryText(query, ownerId).some((t) => t.includes('英文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2025-03-01T00:00:00.000Z' }).some((t) => t.includes('中文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2025-07-01T00:00:00.000Z' }).some((t) => t.includes('日文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2025-10-01T00:00:00.000Z' }).some((t) => t.includes('中文')));
    assert.ok(memoryText(query, ownerId, { asOf: '2026-03-01T00:00:00.000Z' }).some((t) => t.includes('英文')));
  });

  // Late historical withdraw (2025-06) after A(2025-01) -> A(2026-01) must not withdraw 2026-01 active A
  await withTemp(async ({ store, query, worker }) => {
    const ownerId = 'aba_late_withdraw';
    const seq = [
      { sourceEventId: 'w_a1', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'w_a2', kind: 'chat.user', actor: 'user', body: '我偏好用中文简洁风格回复', occurredAt: '2026-01-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'w_old', kind: 'chat.user', actor: 'user', body: '取消关于风格回复的偏好', occurredAt: '2025-06-01T09:00:00.000Z', sensitivity: 'public', context: { workId: 'main' } },
    ];
    for (const ev of seq) {
      store.appendEvents(ownerId, 'src_w', [ev], { ingestMode: 'backfill' });
      await worker.extractPendingForOwner(ownerId, 50);
    }
    assert.ok(memoryText(query, ownerId).some((t) => t.includes('中文')), 'Late historical withdraw must not kill 2026-01 active preference');
  });
});
