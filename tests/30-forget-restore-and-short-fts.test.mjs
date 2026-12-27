import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { exportArchive, importArchive } from '../dist/archive.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTemp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-audit30-'));
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  return Promise.resolve(fn({ dir, store, query, worker })).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

async function runIdle(worker) {
  for (let i = 0; i < 20; i += 1) {
    const r = await worker.tick();
    if ((r.claimed ?? 0) + (r.extractedEvents ?? 0) + (r.completed ?? 0) === 0) break;
  }
}

test('forget latest revision restores prior active memory and preserves memory_id lineage', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_restore_ab';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'e1', kind: 'chat.user', actor: 'user',
      body: '我决定用 SQLite 作为主库，因为单文件好备份。', occurredAt: '2025-01-10T10:00:00Z',
    }]);
    const [r2] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'e2', kind: 'chat.user', actor: 'user',
      body: '我决定改用 PostgreSQL 作为主库，因为要并发写。', occurredAt: '2025-06-10T10:00:00Z',
    }]);
    await runIdle(worker);

    store.forgetSource(owner, { operationId: 'op_forget_e2', targetKind: 'event', targetId: r2.eventId });
    await runIdle(worker);

    const active = store.db.prepare("SELECT memory_id, status, value, valid_to FROM memories WHERE owner_id = ? AND status = 'active' AND recorded_to IS NULL").all(owner);
    assert.equal(active.length, 1);
    assert.match(String(active[0].value), /SQLite/);
    assert.equal(active[0].valid_to, null);
    const firstId = active[0].memory_id;
    assert.ok(query.recall({ query: '主库', limit: 5 }, sup).items.some((i) => i.targetKind === 'memory' && i.text.includes('SQLite')));

    // Subsequent decision C evolves the SAME memory_id (no fork).
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'e3', kind: 'chat.user', actor: 'user',
      body: '我决定改用 DuckDB 作为主库。', occurredAt: '2026-01-10T10:00:00Z',
    }]);
    await runIdle(worker);
    const allIds = [...new Set(store.db.prepare('SELECT memory_id FROM memories WHERE owner_id = ?').all(owner).map((r) => r.memory_id))];
    assert.deepEqual(allIds, [firstId]);
  });
});

test('forget middle revision splices A->C interval and forget latest in A->B->A restores B', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_restore_mid';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'm1', kind: 'chat.user', actor: 'user',
      body: '我决定用 SQLite 作为主库。', occurredAt: '2025-01-01T00:00:00Z',
    }]);
    const [m2] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'm2', kind: 'chat.user', actor: 'user',
      body: '我决定改用 MySQL 作为主库。', occurredAt: '2025-06-01T00:00:00Z',
    }]);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'm3', kind: 'chat.user', actor: 'user',
      body: '我决定改用 DuckDB 作为主库。', occurredAt: '2026-01-01T00:00:00Z',
    }]);
    await runIdle(worker);

    store.forgetSource(owner, { operationId: 'op_forget_m2', targetKind: 'event', targetId: m2.eventId });
    await runIdle(worker);

    const rows = store.db.prepare("SELECT status, value, valid_from, valid_to FROM memories WHERE owner_id = ? AND recorded_to IS NULL AND status != 'withdrawn' ORDER BY valid_from ASC").all(owner);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].status, 'superseded');
    assert.equal(rows[0].valid_to, '2026-01-01T00:00:00Z');
    assert.equal(rows[1].status, 'active');
    assert.equal(rows[1].valid_to, null);
    assert.ok(query.recall({ query: '主库', asOf: '2025-08-01T00:00:00Z', limit: 5 }, sup).items.some((i) => i.targetKind === 'memory' && i.text.includes('SQLite')));
  });

  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_restore_aba';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'a1', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-01T09:00:00Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'b1', kind: 'chat.user', actor: 'user',
      body: '我偏好用日文礼貌风格回复', occurredAt: '2025-06-01T09:00:00Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    const [a2] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'a2', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2026-01-01T09:00:00Z', sensitivity: 'public', context: { workId: 'main' },
    }]);
    await runIdle(worker);

    store.forgetSource(owner, { operationId: 'op_forget_a2', targetKind: 'event', targetId: a2.eventId });
    await runIdle(worker);

    const cur = query.recall({ query: '风格回复', limit: 5 }, sup).items.filter((i) => i.targetKind === 'memory');
    assert.equal(cur.length, 1);
    assert.match(cur[0].text, /日文/);
  });
});

test('regenerating corroborated memory after forgetting earliest event recomputes valid_from (including across archive roundtrip)', async () => {
  await withTemp(async ({ dir, store, query, worker }) => {
    const owner = 'owner_regen_vf';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    const [r1] = store.appendEvents(owner, 'kith', [{
      sourceEventId: 'c1', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2025-01-10T10:00:00Z',
    }]);
    store.appendEvents(owner, 'kith', [{
      sourceEventId: 'c2', kind: 'chat.user', actor: 'user',
      body: '我偏好用中文简洁风格回复', occurredAt: '2026-01-10T10:00:00Z',
    }]);
    await runIdle(worker);

    store.forgetSource(owner, { operationId: 'op_forget_c1', targetKind: 'event', targetId: r1.eventId });
    await runIdle(worker);

    const rows = store.db.prepare('SELECT valid_from, status FROM memories WHERE owner_id = ?').all(owner);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].status, 'active');
    assert.equal(rows[0].valid_from, '2026-01-10T10:00:00Z');
    const asOf2025 = query.recall({ query: '风格回复', asOf: '2025-06-01T00:00:00Z', limit: 5 }, sup);
    assert.equal(asOf2025.items.filter((i) => i.targetKind === 'memory').length, 0);

    const expDir = path.join(dir, 'exp');
    const impDir = path.join(dir, 'imp');
    await exportArchive(store, expDir);
    importArchive(expDir, impDir, { requireTombstoneLog: false });
    const restored = new MemoryCoreStore(impDir);
    try {
      const impRows = restored.db.prepare('SELECT valid_from, status FROM memories WHERE owner_id = ?').all(owner);
      assert.equal(impRows[0].valid_from, '2026-01-10T10:00:00Z');
    } finally {
      restored.close();
    }
  });
});

test('short conversational CJK queries (3-7 chars with stopwords) recall targets without false positives', async () => {
  await withTemp(async ({ store, query, worker }) => {
    const owner = 'owner_short_cjk';
    const sup = { ownerId: owner, role: 'supervisor-reader' };
    store.appendEvents(owner, 'kith', [
      { sourceEventId: 't_int', kind: 'chat.user', actor: 'user', body: '上周三参加了算法技术面试，重点考了分布式锁。', occurredAt: '2026-12-20T09:00:00Z' },
      { sourceEventId: 't_db', kind: 'chat.user', actor: 'user', body: '上周讨论了数据库选型决定用 SQLite。', occurredAt: '2026-12-20T08:00:00Z' },
      { sourceEventId: 'd_1', kind: 'chat.user', actor: 'user', body: '中午吃了牛肉面，加了个卤蛋', occurredAt: '2026-12-20T12:00:00Z' },
      { sourceEventId: 'd_2', kind: 'chat.user', actor: 'user', body: '晚上买了两杯美式咖啡', occurredAt: '2026-12-20T14:00:00Z' },
      { sourceEventId: 'd_3', kind: 'chat.user', actor: 'user', body: '快递明天应该就能送到楼下驿站', occurredAt: '2026-12-20T16:00:00Z' },
    ]);
    await runIdle(worker);

    const qInt = query.recall({ query: '面试怎么样', limit: 5 }, sup);
    assert.ok(qInt.items.some((i) => i.text.includes('分布式锁')));

    const qDb = query.recall({ query: '说的数据库', limit: 5 }, sup);
    assert.ok(qDb.items.some((i) => i.text.includes('SQLite')));

    const qUnrelated = query.recall({ query: '火星基地', limit: 5 }, sup);
    assert.equal(qUnrelated.items.length, 0);
  });
});
