import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { startMemoryDaemon } from '../dist/daemon.js';
import { parseAgyTranscriptFile, parseCodexSessionFile } from '../scripts/sync-harnesses.mjs';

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

test('harness-client role RBAC, memory_record_event, allowedSensitivities FTS isolation, and sourceId locking', async () => {
  const memDir = tmpDir('kms-harness-client-');
  const owner = 'owner_hc';
  const cliPath = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, pollIntervalMs: 5000, registerSignalHandlers: false });

  try {
    const agyIssued = JSON.parse(execFileSync(
      process.execPath,
      [cliPath, 'token-issue', memDir, owner, 'harness-client', '--source-id', 'agy_local', '--allowed-sensitivities', 'public,work,private', '--label', 'agy'],
      { encoding: 'utf8' }
    ));
    assert.deepEqual(agyIssued.auth.allowedSensitivities, ['public', 'private']);

    const codexTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'],
    }, 'codex').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const supSensTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private', 'sensitive'],
    }, 'sup-sens').token;
    const workerTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:csdn-ops' }, 'csdn').token;

    // 1. Exact 6 tools exposed; memory_forget and /v1/admin/* denied.
    const listRes = await rpc(daemon.url, agyIssued.token, 'tools/list', {});
    const toolNames = listRes.result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      'memory_correct',
      'memory_recall',
      'memory_record_event',
      'memory_reflect',
      'memory_source',
      'memory_timeline',
    ]);
    const forgetRes = await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_forget',
      arguments: { target_kind: 'event', target_id: 'e1', operation_id: 'op1' },
    });
    assert.equal(forgetRes.error.code, -32601);

    const adminRes = await fetch(`${daemon.url}/v1/admin/export`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agyIssued.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ outDir: path.join(memDir, 'exp') }),
    });
    assert.equal(adminRes.status, 403);

    // 2. Single + batch memory_record_event under locked sourceId + dedup + cross-harness recall + worker isolation.
    // Non-capture-owner harness-client cannot spoof actor='user' on MCP memory_record_event.
    const spoofRes = await fetch(`${daemon.url}/mcp`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agyIssued.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'memory_record_event', arguments: { body: 'spoof user', actor: 'user' } },
      }),
    });
    assert.equal(spoofRes.status, 403);
    assert.equal((await spoofRes.json()).code, 'CAPTURE_AUTHORITY_REQUIRED');

    const singleRes = await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        body: 'AGY 决策：采用独立 kith-memory-service 仓库保存记忆。',
        source_event_id: 'agy:conv1:step:1:note',
        conversation_id: 'conv1',
        occurred_at: '2026-12-26T09:00:00.000Z',
      },
    });
    const singlePayload = JSON.parse(singleRes.result.content[0].text);
    assert.equal(singlePayload.sourceId, 'agy_local');
    assert.equal(singlePayload.results[0].status, 'inserted');

    const batchRes = await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        events: [
          { body: 'AGY 决策：采用独立 kith-memory-service 仓库保存记忆。', source_event_id: 'agy:conv1:step:1:note', conversation_id: 'conv1', occurred_at: '2026-12-26T09:00:00.000Z' },
          { body: 'AGY 回复：已完成仓库拆分和网关接入。', actor: 'assistant', source_event_id: 'agy:conv1:step:2:assistant', conversation_id: 'conv1', occurred_at: '2026-12-26T09:00:05.000Z' },
        ],
      },
    });
    const batchPayload = JSON.parse(batchRes.result.content[0].text);
    assert.equal(batchPayload.results[0].status, 'deduplicated');
    assert.equal(batchPayload.results[1].status, 'inserted');

    // Cross-harness recall (Codex & Kith supervisor see it; CSDN worker does NOT).
    const codexRecall = await rpc(daemon.url, codexTok, 'tools/call', { name: 'memory_recall', arguments: { query: 'kith-memory-service' } });
    assert.ok(JSON.parse(codexRecall.result.content[0].text).items.some((i) => i.text.includes('kith-memory-service')));
    const supRecall = await rpc(daemon.url, supTok, 'tools/call', { name: 'memory_recall', arguments: { query: '已完成仓库拆分' } });
    assert.ok(JSON.parse(supRecall.result.content[0].text).items.some((i) => i.text.includes('已完成仓库拆分')));
    const workerRecall = await rpc(daemon.url, workerTok, 'tools/call', { name: 'memory_recall', arguments: { query: 'kith-memory-service' } });
    assert.equal(JSON.parse(workerRecall.result.content[0].text).items.length, 0);

    // 3. POST /v1/sync/events rejects live mode for harness-client, and works in backfill mode while locking sourceId.
    const liveSyncDenied = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agyIssued.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'spoofed_source',
        events: [{
          sourceEventId: 'agy:live-denied:1',
          kind: 'chat.user',
          actor: 'user',
          body: 'live 模式应被拒绝',
          occurredAt: '2026-12-26T10:00:00Z',
        }],
      }),
    });
    assert.equal(liveSyncDenied.status, 403);
    assert.equal((await liveSyncDenied.json()).code, 'SYNC_WRITER_REQUIRED');

    const syncRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agyIssued.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'spoofed_source',
        ingest_mode: 'backfill',
        events: [{
          sourceEventId: 'agy:spoof-check:1',
          kind: 'chat.user',
          actor: 'user',
          body: 'sourceId 锁定测试消息',
          occurredAt: '2026-12-26T10:00:00Z',
        }],
      }),
    });
    assert.equal(syncRes.status, 200);
    const savedEv = daemon.store.db.prepare('SELECT source_id FROM events WHERE owner_id = ? AND source_event_id = ?').get(owner, 'agy:spoof-check:1');
    assert.equal(savedEv.source_id, 'agy_local');

    // 4. allowedSensitivities blocks sensitive events, memories, artifacts, blobs, timeline, and tail even under FTS flooding.
    const bulkSensitive = [];
    for (let i = 0; i < 60; i += 1) {
      bulkSensitive.push({
        sourceEventId: `sens:${i}`,
        kind: 'chat.user',
        actor: 'user',
        body: `vaultsecret 机密记录编号 ${i}`,
        occurredAt: '2026-12-26T11:00:00Z',
        sensitivity: 'sensitive',
      });
    }
    daemon.store.appendEvents(owner, 'kith_local', bulkSensitive);
    const allowedEvRes = daemon.store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'priv:allowed',
      kind: 'chat.user',
      actor: 'user',
      body: 'vaultsecret 允许读取的普通私有记录',
      occurredAt: '2026-12-26T11:01:00Z',
      sensitivity: 'private',
    }]);
    const sensMem = daemon.store.createMemory(owner, {
      kind: 'fact', subjectKey: 'secret:key', subject: 'vaultsecret 机密记忆', value: '仅限主控读取',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-26T11:00:00Z',
      sourceEventIds: [], sensitivity: 'sensitive',
    });
    const sensBlobBytes = Buffer.from('top-secret-blob-content');
    const sensDigest = createHash('sha256').update(sensBlobBytes).digest('hex');
    await daemon.store.blobs.putStream(sensDigest, (async function* () { yield sensBlobBytes; })());
    const sensArt = daemon.store.registerArtifact(owner, {
      digest: sensDigest, bytes: sensBlobBytes.byteLength, mediaType: 'text/plain',
      filename: 'secret.txt', category: 'deliverable', sensitivity: 'sensitive',
    });

    const agyVaultRecall = JSON.parse((await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'vaultsecret', limit: 10 },
    })).result.content[0].text);
    assert.ok(agyVaultRecall.items.some((i) => i.id === allowedEvRes[0].eventId), 'allowed private record must not be crowded out by 60 sensitive rows');
    assert.equal(agyVaultRecall.items.some((i) => i.text.includes('机密记录编号') || i.id === sensMem.memoryId), false);
    assert.equal(agyVaultRecall.recentUnextractedEvents.some((i) => i.text.includes('机密记录编号')), false);

    const agyTl = JSON.parse((await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_timeline', arguments: { limit: 100 },
    })).result.content[0].text);
    assert.equal(agyTl.events.some((e) => e.sensitivity === 'sensitive'), false);

    const agySensMemSrc = await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_source', arguments: { target_kind: 'memory', target_id: sensMem.memoryId },
    });
    assert.ok(agySensMemSrc.error);

    const agySensArtSrc = await rpc(daemon.url, agyIssued.token, 'tools/call', {
      name: 'memory_source', arguments: { target_kind: 'artifact', target_id: sensArt.artifactId },
    });
    assert.ok(agySensArtSrc.error);

    const agyBlobRes = await fetch(`${daemon.url}/v1/blobs/${sensDigest}`, {
      headers: { Authorization: `Bearer ${agyIssued.token}` },
    });
    assert.equal(agyBlobRes.status, 403);

    const supDefaultRecall = JSON.parse((await rpc(daemon.url, supTok, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'vaultsecret', limit: 10 },
    })).result.content[0].text);
    assert.equal(supDefaultRecall.items.some((i) => i.id === sensMem.memoryId || i.text.includes('机密记录编号')), false, 'default supervisor-reader must exclude sensitive unless explicitly granted');

    const supVaultRecall = JSON.parse((await rpc(daemon.url, supSensTok, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'vaultsecret', limit: 10 },
    })).result.content[0].text);
    assert.ok(supVaultRecall.items.some((i) => i.id === sensMem.memoryId || i.text.includes('机密记录编号')));
  } finally {
    await daemon.stop();
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});

test('sync-harnesses parsers extract user/assistant turns and ignore thinking/developer/tool noise', () => {
  const dir = tmpDir('kms-sync-parse-');
  try {
    const agyFile = path.join(dir, 'transcript.jsonl');
    fs.writeFileSync(agyFile, [
      JSON.stringify({ step_index: 0, type: 'USER_INPUT', created_at: '2026-12-26T01:00:00Z', content: '帮我拆分记忆库' }),
      JSON.stringify({ step_index: 1, type: 'PLANNER_RESPONSE', created_at: '2026-12-26T01:00:05Z', thinking: 'internal chain of thought', tool_calls: [{ name: 'run_command' }] }),
      JSON.stringify({ step_index: 2, type: 'GENERIC', created_at: '2026-12-26T01:00:06Z', content: 'command stdout' }),
      JSON.stringify({ step_index: 3, type: 'PLANNER_RESPONSE', created_at: '2026-12-26T01:00:10Z', thinking: 'done', content: '已完成独立仓库拆分。' }),
    ].join('\n') + '\n');

    const agyParsed = parseAgyTranscriptFile(agyFile, 'conv_abc');
    assert.equal(agyParsed.events.length, 2);
    assert.equal(agyParsed.events[0].sourceEventId, 'agy:conv_abc:step:0:user');
    assert.equal(agyParsed.events[0].body, '帮我拆分记忆库');
    assert.equal(agyParsed.events[1].sourceEventId, 'agy:conv_abc:step:3:assistant');
    assert.equal(agyParsed.events[1].body, '已完成独立仓库拆分。');

    const codexFile = path.join(dir, 'session.jsonl');
    fs.writeFileSync(codexFile, [
      JSON.stringify({ type: 'session_meta', timestamp: '2026-12-26T02:00:00Z', payload: { session_id: 'cx_123' } }),
      JSON.stringify({ type: 'response_item', timestamp: '2026-12-26T02:00:01Z', payload: { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'system policy' }] } }),
      JSON.stringify({ type: 'response_item', timestamp: '2026-12-26T02:00:02Z', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: '<environment_context>env</environment_context>\n查一下 PostgreSQL 迁移' }] } }),
      JSON.stringify({ type: 'response_item', timestamp: '2026-12-26T02:00:03Z', payload: { type: 'function_call', name: 'shell', arguments: '{}' } }),
      JSON.stringify({ type: 'response_item', timestamp: '2026-12-26T02:00:05Z', payload: { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: '建议继续保留 SQLite 主库。' }] } }),
    ].join('\n') + '\n');

    const codexParsed = parseCodexSessionFile(codexFile);
    assert.equal(codexParsed.events.length, 2);
    assert.equal(codexParsed.events[0].sourceEventId, 'codex:cx_123:ts:2026-12-26T02:00:02.000Z:t1:user');
    assert.equal(codexParsed.events[0].body, '查一下 PostgreSQL 迁移');
    assert.equal(codexParsed.events[1].sourceEventId, 'codex:cx_123:ts:2026-12-26T02:00:05.000Z:t1:assistant');
    assert.equal(codexParsed.events[1].body, '建议继续保留 SQLite 主库。');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
