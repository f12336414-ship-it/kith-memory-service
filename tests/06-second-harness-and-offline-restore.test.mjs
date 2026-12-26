import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { startMemoryDaemon } from '../dist/daemon.js';
import { MemoryCoreStore } from '../dist/store.js';

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function rpc(baseUrl, token, method, params) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return res.json();
}

test('second independent MCP harness, scope isolation, and offline restore without snapshot.db', async () => {
  const memDir = tmpDir('kms-second-mem-');
  const arcDir = tmpDir('kms-second-arc-');
  const restoredDir = tmpDir('kms-second-restored-');
  const owner = 'owner_second';
  const cliPath = fileURLToPath(new URL('../dist/cli.js', import.meta.url));

  try {
    const store = new MemoryCoreStore(memDir);
    store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X Ops');
    const results = store.appendEvents(owner, 'kith_local', [
      {
        sourceEventId: 'evt:core',
        kind: 'chat.user',
        actor: 'user',
        body: '核心原则：先审后发，禁止自动外发。',
        occurredAt: '2026-12-20T00:00:00Z',
        context: { workId: 'main' },
      },
      {
        sourceEventId: 'evt:cold',
        kind: 'chat.user',
        actor: 'user',
        body: '九十天前冷归档历史决策记录',
        occurredAt: '2026-09-10T08:00:00Z',
        context: { workId: 'main' },
      },
      {
        sourceEventId: 'evt:x-ops',
        kind: 'task.receipt',
        actor: 'assistant',
        body: '发布草稿审核准备完成',
        occurredAt: '2026-12-20T02:00:00Z',
        context: { workId: 'ws:x-ops' },
      },
      {
        sourceEventId: 'playbook:l_1:v1',
        kind: 'playbook_retired',
        actor: 'system',
        body: '旧发布策略：直接外发不再允许',
        occurredAt: '2026-12-20T04:00:00Z',
        context: { workId: 'ws:x-ops' },
        metadata: { lifecycleStatus: 'retired' },
      },
    ]);
    assert.equal(results.every((r) => r.status === 'inserted'), true);
    store.close();

    const supIssued = JSON.parse(execFileSync(
      process.execPath,
      [cliPath, 'token-issue', memDir, owner, 'supervisor-reader', '--label', 'harness2-sup'],
      { encoding: 'utf8' }
    ));
    const workerIssued = JSON.parse(execFileSync(
      process.execPath,
      [cliPath, 'token-issue', memDir, owner, 'work-scoped-reader', '--work-id', 'ws:other'],
      { encoding: 'utf8' }
    ));

    const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, pollIntervalMs: 5000, registerSignalHandlers: false });
    try {
      const init = await rpc(daemon.url, supIssued.token, 'initialize', {});
      assert.equal(init.result.serverInfo.name, 'kith-memory-service');
      assert.equal(init.result.serverInfo.version, '1.0.0');

      const coldRecall = await rpc(daemon.url, supIssued.token, 'tools/call', {
        name: 'memory_recall',
        arguments: { query: '冷归档历史决策' },
      });
      assert.equal(JSON.parse(coldRecall.result.content[0].text).items.length, 1);

      const pbRecall = await rpc(daemon.url, supIssued.token, 'tools/call', {
        name: 'memory_recall',
        arguments: { query: '直接外发不再允许', include_playbook_history: true },
      });
      assert.equal(JSON.parse(pbRecall.result.content[0].text).items[0].historicalOnly, true);

      const refl = await rpc(daemon.url, supIssued.token, 'tools/call', {
        name: 'memory_reflect',
        arguments: { query: '核心原则' },
      });
      const reflBody = JSON.parse(refl.result.content[0].text);
      assert.equal(reflBody.basis, 'model_inferred');
      assert.equal(reflBody.saved, false);
      assert.ok(reflBody.citations.length >= 1);

      const crossWork = await rpc(daemon.url, workerIssued.token, 'tools/call', {
        name: 'memory_recall',
        arguments: { query: '发布草稿', work_hint: 'ws:x-ops' },
      });
      assert.equal(JSON.parse(crossWork.result.content[0].text).items.length, 0);

      const mainLeakRecall = await rpc(daemon.url, workerIssued.token, 'tools/call', {
        name: 'memory_recall',
        arguments: { query: '冷归档历史决策' },
      });
      assert.equal(JSON.parse(mainLeakRecall.result.content[0].text).items.length, 0);

      const mainLeakTl = await rpc(daemon.url, workerIssued.token, 'tools/call', {
        name: 'memory_timeline',
        arguments: { limit: 50 },
      });
      const leakedBodies = JSON.parse(mainLeakTl.result.content[0].text).events.map((e) => e.body);
      assert.equal(leakedBodies.some((b) => b.includes('冷归档历史决策') || b.includes('核心原则')), false);

      const workerRefl = await rpc(daemon.url, workerIssued.token, 'tools/call', {
        name: 'memory_reflect',
        arguments: { query: '核心原则' },
      });
      assert.ok(workerRefl.error);
    } finally {
      await daemon.stop();
    }

    execFileSync(process.execPath, [cliPath, 'export', memDir, arcDir], { encoding: 'utf8' });
    const tombPath = path.join(arcDir, 'tombstones.ext.jsonl');
    execFileSync(process.execPath, [cliPath, 'export-tombstones', memDir, tombPath], { encoding: 'utf8' });
    fs.rmSync(path.join(arcDir, 'snapshot.db'), { force: true });

    const verified = JSON.parse(execFileSync(process.execPath, [cliPath, 'verify', arcDir], { encoding: 'utf8' }));
    assert.equal(verified.ok, true);
    assert.equal(verified.mirrorPresent, false);
    assert.ok(verified.warnings.length >= 1);

    execFileSync(process.execPath, [cliPath, 'import', arcDir, restoredDir, '--tombstones', tombPath], { encoding: 'utf8' });
    const queryOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'query', restoredDir, owner, '冷归档历史决策'], { encoding: 'utf8' }));
    assert.equal(queryOut.items.length, 1);
  } finally {
    for (const d of [memDir, arcDir, restoredDir]) fs.rmSync(d, { recursive: true, force: true });
  }
});
