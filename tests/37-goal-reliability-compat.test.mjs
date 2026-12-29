import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MemoryCoreStore } from '../dist/store.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryError } from '../dist/types.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ms-goal-rel-'));
  const store = new MemoryCoreStore(dir);
  try {
    return fn(store);
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('forgetSource enforces expectedRevision CAS and preserves newer active revisions', () => {
  withTempStore((store) => {
    const owner = 'owner_cas';
    const [ev1] = store.appendEvents(owner, 'src', [{
      sourceEventId: 'e1', kind: 'chat.user', actor: 'user',
      body: '偏好方案 A', occurredAt: '2026-12-01T00:00:00.000Z', sensitivity: 'private',
    }]);
    const m1 = store.createMemory(owner, {
      kind: 'fact', subjectKey: 'plan', subject: '方案', value: 'A',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'test',
      validFrom: '2026-12-01T00:00:00.000Z', sourceEventIds: [ev1.eventId], sensitivity: 'private',
    });
    const [ev2] = store.appendEvents(owner, 'src', [{
      sourceEventId: 'e2', kind: 'chat.user', actor: 'user',
      body: '改成方案 B', occurredAt: '2026-12-02T00:00:00.000Z', sensitivity: 'private',
    }]);
    const m2 = store.correctMemory(owner, {
      memoryId: m1.memoryId, expectedRevision: m1.revision, value: 'B',
      basis: 'user_explicit', effectiveFrom: '2026-12-02T00:00:00.000Z', sourceEventIds: [ev2.eventId],
    });
    assert.ok(m2.revision > m1.revision);

    assert.throws(
      () => store.forgetSource(owner, {
        targetKind: 'memory', targetId: m1.memoryId,
        operationId: 'op-stale-1', expectedRevision: m1.revision,
      }),
      (err) => err instanceof MemoryError && err.code === 'REVISION_CONFLICT' && err.statusCode === 409
    );

    const stillActive = store.getMemoryById(owner, m1.memoryId);
    assert.equal(stillActive.status, 'active');
    assert.equal(stillActive.revision, m2.revision);
    assert.equal(stillActive.value, 'B');

    const withdrawn = store.forgetSource(owner, {
      targetKind: 'memory', targetId: m1.memoryId,
      operationId: 'op-exact-1', expectedRevision: m2.revision,
    });
    assert.ok(withdrawn.revokedMemoryIds.includes(m1.memoryId));
    assert.equal(store.getMemoryById(owner, m1.memoryId).status, 'withdrawn');

    // Idempotent retry with the same operationId deduplicates cleanly.
    const dup = store.forgetSource(owner, {
      targetKind: 'memory', targetId: m1.memoryId,
      operationId: 'op-exact-1', expectedRevision: m2.revision,
    });
    assert.equal(dup.deduplicated, true);
  });
});

test('preferTaskEvents ranks goal.run.accepted ahead of same-topic chat events', async () => {
  await withTempStore(async (store) => {
    const owner = 'owner_goal_rank';
    const base = Date.parse('2026-12-10T00:00:00.000Z');
    const items = [{
      sourceEventId: 'goal-run:r1', kind: 'goal.run.accepted', actor: 'assistant',
      body: JSON.stringify({ title: 'CSDN周报整理', verifiedEvidence: '已完成本周CSDN热点汇总' }),
      occurredAt: new Date(base).toISOString(), sensitivity: 'private',
    }];
    for (let i = 1; i <= 6; i += 1) {
      items.push({
        sourceEventId: `goal-chat:c${i}`, kind: 'chat.user', actor: 'user',
        body: `顺便聊聊 CSDN周报整理 第 ${i} 次闲聊`,
        occurredAt: new Date(base + i * 60000).toISOString(), sensitivity: 'private',
      });
    }
    const results = store.appendEvents(owner, 'goal', items);
    const maxSeq = Math.max(...results.map((r) => r.seq));
    store.setEngineState(owner, { indexedThrough: maxSeq, extractedThrough: maxSeq, engineStatus: 'ok' });
    const engine = new MemoryQueryEngine(store);
    const res = engine.recall(
      { query: 'CSDN周报整理', preferTaskEvents: true, limit: 4 },
      { ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private'] }
    );
    assert.ok(res.items.length > 0);
    assert.equal(res.items[0].kind, 'goal.run.accepted');
  });
});
