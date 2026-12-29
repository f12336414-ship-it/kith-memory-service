import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kith-mem-slot-'));
  const store = new MemoryCoreStore(path.join(dir, 'memory.db'));
  return Promise.resolve()
    .then(() => fn(store))
    .finally(() => {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

test('default recall preserves structured preference and latest matching user utterance under 30 older task events', async () => {
  await withTempStore((store) => {
    const ownerId = 'owner_slot';
    const baseMs = Date.parse('2026-12-01T00:00:00.000Z');
    const events = [];
    for (let i = 0; i < 30; i++) {
      events.push({
        sourceEventId: `goal-run:r${i}`,
        kind: 'goal.run.accepted',
        actor: 'assistant',
        body: `任务 ${i} 已按纯文本格式交付报告内容，核验通过。`,
        occurredAt: new Date(baseMs + i * 60_000).toISOString(),
        sensitivity: 'private',
      });
    }
    events.push({
      sourceEventId: 'goal-chat:u-pref',
      kind: 'chat.user',
      actor: 'user',
      body: '我希望以纯文本格式交付',
      occurredAt: new Date(baseMs + 40 * 60_000).toISOString(),
      sensitivity: 'private',
    });
    const inserted = store.appendEvents(ownerId, 'kith', events);
    const prefEventId = inserted[inserted.length - 1].eventId;

    const query = new MemoryQueryEngine(store);
    const sup = { ownerId, role: 'supervisor-reader' };

    // Without structured memory: user utterance must still rank #1 above 30 older task events.
    const rawOnly = query.recall({ query: '纯文本格式交付', limit: 4, maxChars: 4000 }, sup);
    assert.equal(rawOnly.items.length, 4);
    assert.equal(rawOnly.items[0].kind, 'chat.user');
    assert.ok(rawOnly.items[0].text.includes('我希望以纯文本格式交付'));

    // With structured preference memory: both preference and latest user utterance appear in top 4.
    store.createMemory(ownerId, {
      kind: 'preference',
      subjectKey: 'delivery:format',
      appliesTo: 'global',
      subject: '交付格式',
      value: '纯文本格式交付',
      basis: 'user_explicit',
      generatorVersion: 'test-v1',
      validFrom: new Date(baseMs + 40 * 60_000).toISOString(),
      sensitivity: 'private',
      sourceEventIds: [prefEventId],
    });
    const withMem = query.recall({ query: '纯文本格式交付', limit: 4, maxChars: 4000 }, sup);
    assert.equal(withMem.items.length, 4);
    assert.equal(withMem.items[0].targetKind, 'memory');
    assert.ok(withMem.items.some((i) => i.targetKind === 'event' && i.text.includes('我希望以纯文本格式交付')));

    // Explicit preferTaskEvents=true still ranks goal.run.accepted first.
    const taskFirst = query.recall({ query: '纯文本格式交付', limit: 4, maxChars: 4000, preferTaskEvents: true }, sup);
    assert.equal(taskFirst.items[0].kind, 'goal.run.accepted');
  });
});
