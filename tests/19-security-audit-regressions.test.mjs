import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { startMemoryDaemon } from '../dist/daemon.js';
import { parseAgyTranscriptFile, parseCodexSessionFile } from '../scripts/sync-harnesses.mjs';

const execFileAsync = promisify(execFile);

const SYNC_SCRIPT = fileURLToPath(new URL('../scripts/sync-harnesses.mjs', import.meta.url));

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

async function runSyncCli(args, env) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [SYNC_SCRIPT, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    });
    return { status: 0, stdout, stderr };
  } catch (err) {
    return { status: err.code ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? String(err) };
  }
}

test('P0 regressions: memory_correct, constraints, and digests sensitivity isolation', async () => {
  const memDir = tmpDir('kms-p0-audit-');
  const owner = 'owner_p0';
  const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const hcTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client', sourceId: 'agy_local',
      allowedSensitivities: ['public', 'work', 'private'],
    }, 'hc').token;
    const workerTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'work-scoped-reader', workId: 'ws:csdn-ops',
    }, 'worker').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const supSensTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private', 'sensitive'],
    }, 'sup-sens').token;
    const adminTok = daemon.authStore.issueToken({ ownerId: owner, role: 'admin' }, 'admin').token;

    // Seed events (sensitive + private directives) and memories (sensitive + private).
    const evRes = daemon.store.appendEvents(owner, 'kith_local', [
      {
        sourceEventId: 'ev:sens:1', kind: 'chat.user', actor: 'user',
        body: '禁止导出 SENSITIVE_VAULT_KEY 密钥',
        occurredAt: '2026-12-26T08:00:00Z', sensitivity: 'sensitive',
      },
      {
        sourceEventId: 'ev:priv:1', kind: 'chat.user', actor: 'user',
        body: '不要公开 NORMAL_TEAM_BUDGET 预算',
        occurredAt: '2026-12-26T08:01:00Z', sensitivity: 'private',
      },
      {
        sourceEventId: 'ev:priv:2', kind: 'chat.user', actor: 'user',
        body: '普通私有证据内容',
        occurredAt: '2026-12-26T08:02:00Z', sensitivity: 'private',
      },
      {
        sourceEventId: 'ev:pub:1', kind: 'chat.user', actor: 'user',
        body: '不要删除 PUBLIC_ARCHIVE_POLICY 归档',
        occurredAt: '2026-12-26T08:03:00Z', sensitivity: 'public',
      },
      {
        sourceEventId: 'ev:ws:1', kind: 'chat.user', actor: 'user',
        body: '不要自动发布 CSDN_LOCAL_POLICY 文章',
        occurredAt: '2026-12-26T08:04:00Z', sensitivity: 'private',
        context: { workId: 'ws:csdn-ops' },
      },
    ]);
    const sensEvId = evRes[0].eventId;
    const privEvId = evRes[2].eventId;

    const sensMem = daemon.store.createMemory(owner, {
      kind: 'fact', subjectKey: 'sec:token', subject: 'SENS_MEM_SUBJECT', value: 'TOP_SECRET_VALUE',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-26T08:00:00Z',
      sourceEventIds: [sensEvId], sensitivity: 'sensitive',
    });
    const privMem = daemon.store.createMemory(owner, {
      kind: 'decision', subjectKey: 'arch:db', subject: 'PRIV_MEM_SUBJECT', value: 'Use SQLite WAL',
      appliesTo: 'global', basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-26T08:02:00Z',
      sourceEventIds: [privEvId], sensitivity: 'private',
    });

    // P0 #1: memory_correct blocks correcting a sensitive memory.
    const corrSens = await rpc(daemon.url, hcTok, 'tools/call', {
      name: 'memory_correct',
      arguments: { memory_id: sensMem.memoryId, expected_revision: 1, value: 'hacked', source_event_ids: [privEvId] },
    });
    assert.equal(corrSens.code, 'FORBIDDEN');
    assert.equal(daemon.store.getMemoryById(owner, sensMem.memoryId).revision, 1);
    assert.equal(JSON.stringify(corrSens).includes('SENS_MEM_SUBJECT'), false);

    // P0 #1: memory_correct blocks citing a sensitive event for a restricted caller.
    const corrSensEv = await rpc(daemon.url, hcTok, 'tools/call', {
      name: 'memory_correct',
      arguments: { memory_id: privMem.memoryId, expected_revision: 1, value: 'new val', source_event_ids: [sensEvId] },
    });
    assert.equal(corrSensEv.code, 'FORBIDDEN');
    assert.equal(daemon.store.getMemoryById(owner, privMem.memoryId).revision, 1);

    // P0 #1: allowed private correction still works.
    const corrOk = await rpc(daemon.url, hcTok, 'tools/call', {
      name: 'memory_correct',
      arguments: { memory_id: privMem.memoryId, expected_revision: 1, value: 'Use SQLite WAL mode', source_event_ids: [privEvId] },
    });
    assert.ok(corrOk.result);
    assert.equal(JSON.parse(corrOk.result.content[0].text).revision, 2);

    // P0 #2: constraints exclude sensitive directives for both restricted harness-client and work-scoped-reader.
    const hcCst = await (await fetch(`${daemon.url}/v1/constraints/active`, {
      headers: { Authorization: `Bearer ${hcTok}` },
    })).json();
    assert.equal(hcCst.constraints.some((c) => c.summary.includes('SENSITIVE_VAULT_KEY')), false);
    assert.equal(hcCst.constraints.some((c) => c.summary.includes('NORMAL_TEAM_BUDGET')), true);

    const wsCst = await (await fetch(`${daemon.url}/v1/constraints/active`, {
      headers: { Authorization: `Bearer ${workerTok}` },
    })).json();
    assert.equal(wsCst.constraints.some((c) => c.summary.includes('SENSITIVE_VAULT_KEY')), false);
    assert.equal(wsCst.constraints.some((c) => c.summary.includes('NORMAL_TEAM_BUDGET')), false, 'Main private constraint must never leak to work-scoped-reader');
    assert.equal(wsCst.constraints.some((c) => c.summary.includes('PUBLIC_ARCHIVE_POLICY')), true);
    assert.equal(wsCst.constraints.some((c) => c.summary.includes('CSDN_LOCAL_POLICY')), true);

    const hcRecall = JSON.parse((await rpc(daemon.url, hcTok, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'NORMAL_TEAM_BUDGET' },
    })).result.content[0].text);
    assert.equal(hcRecall.activeConstraints.some((c) => c.text.includes('SENSITIVE_VAULT_KEY')), false);

    const supCstDefault = await (await fetch(`${daemon.url}/v1/constraints/active`, {
      headers: { Authorization: `Bearer ${supTok}` },
    })).json();
    assert.equal(supCstDefault.constraints.some((c) => c.summary.includes('SENSITIVE_VAULT_KEY')), false);
    const supCst = await (await fetch(`${daemon.url}/v1/constraints/active`, {
      headers: { Authorization: `Bearer ${supSensTok}` },
    })).json();
    assert.equal(supCst.constraints.some((c) => c.summary.includes('SENSITIVE_VAULT_KEY')), true);

    // P0 #3: consolidateOwnerMemory excludes sensitive memories; GET /v1/digests fails closed.
    const consRes = await fetch(`${daemon.url}/v1/admin/consolidate`, {
      method: 'POST', headers: { Authorization: `Bearer ${adminTok}`, 'Content-Type': 'application/json' }, body: '{}',
    });
    assert.equal(consRes.status, 200);

    const supDigs = await (await fetch(`${daemon.url}/v1/digests`, {
      headers: { Authorization: `Bearer ${supTok}` },
    })).json();
    assert.ok(supDigs.digests.length >= 1);
    assert.equal(JSON.stringify(supDigs).includes('TOP_SECRET_VALUE'), false);

    // Manually plant a digest referencing a sensitive memory and one referencing a missing memory.
    const nowIso = new Date().toISOString();
    daemon.store.db.prepare(
      `INSERT INTO memory_digests (digest_id, owner_id, category, scope_key, title, summary, memory_ids_json, source_event_ids_json, updated_at)
       VALUES (?, ?, 'decision_ledger', 'leak:sens', 'Leaked', 'TOP_SECRET_VALUE', ?, '[]', ?)`
    ).run('dig_leak_sens', owner, JSON.stringify([sensMem.memoryId]), nowIso);
    daemon.store.db.prepare(
      `INSERT INTO memory_digests (digest_id, owner_id, category, scope_key, title, summary, memory_ids_json, source_event_ids_json, updated_at)
       VALUES (?, ?, 'decision_ledger', 'leak:missing', 'Missing', 'UNKNOWN_VALUE', ?, '[]', ?)`
    ).run('dig_leak_missing', owner, JSON.stringify(['mem_does_not_exist']), nowIso);

    const hcDigs = await (await fetch(`${daemon.url}/v1/digests`, {
      headers: { Authorization: `Bearer ${hcTok}` },
    })).json();
    assert.equal(hcDigs.digests.some((d) => d.digestId === 'dig_leak_sens'), false);
    assert.equal(hcDigs.digests.some((d) => d.digestId === 'dig_leak_missing'), false);
    assert.equal(hcDigs.digests.some((d) => d.memoryIds.includes(privMem.memoryId)), true);
  } finally {
    await daemon.stop();
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});

test('P1 & P2 regressions: artifact linked-event sensitivity, sync/events locking & atomicity, validation, identities limit, reflect sidecar', async () => {
  const memDir = tmpDir('kms-p12-audit-');
  const owner = 'owner_p12';
  let sidecarReflectCalled = false;
  const mockSidecar = {
    async health() { return { ok: true }; },
    async recall() { return []; },
    async retain() { return { ok: true }; },
    async reflect() { sidecarReflectCalled = true; return { text: 'LEAKED_SIDECAR_TEXT', citedIds: ['evt_x'] }; },
    async deleteBySource() { return { ok: true }; },
  };
  const daemon = await startMemoryDaemon({
    dataDir: memDir, port: 0, disableAutoExtract: true, sidecar: mockSidecar, registerSignalHandlers: false,
  });

  try {
    const hcLockedTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client', sourceId: 'agy_locked',
      allowedSensitivities: ['public', 'work', 'private'],
    }, 'hc-locked').token;
    const hcUnboundTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client',
      allowedSensitivities: ['public', 'work', 'private'],
    }, 'hc-unbound').token;
    const swLockedTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'sync-writer', sourceId: 'sw_locked',
    }, 'sw-locked').token;
    const adminTok = daemon.authStore.issueToken({ ownerId: owner, role: 'admin' }, 'admin').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const supSensTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'supervisor-reader', allowedSensitivities: ['public', 'private', 'sensitive'],
    }, 'sup-sens').token;

    // P1 #1: private artifact linked to a sensitive event is blocked for restricted privileged reader.
    const sensBytes = Buffer.from('private-art-linked-to-sensitive-ev');
    const sensDigest = createHash('sha256').update(sensBytes).digest('hex');
    await daemon.store.blobs.putStream(sensDigest, (async function* () { yield sensBytes; })());
    const linkedArt = daemon.store.registerArtifact(owner, {
      digest: sensDigest, bytes: sensBytes.byteLength, mediaType: 'text/plain',
      filename: 'linked.txt', category: 'deliverable', sensitivity: 'private',
    });
    daemon.store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'ev:sens-art', kind: 'chat.user', actor: 'user', body: '敏感附件说明',
      occurredAt: '2026-12-26T09:00:00Z', sensitivity: 'sensitive', artifactDigests: [sensDigest],
    }]);
    const privBytes = Buffer.from('private-art-linked-to-private-ev');
    const privDigest = createHash('sha256').update(privBytes).digest('hex');
    await daemon.store.blobs.putStream(privDigest, (async function* () { yield privBytes; })());
    daemon.store.registerArtifact(owner, {
      digest: privDigest, bytes: privBytes.byteLength, mediaType: 'text/plain',
      filename: 'priv.txt', category: 'deliverable', sensitivity: 'private',
    });
    daemon.store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'ev:priv-art', kind: 'chat.user', actor: 'user', body: '普通附件说明',
      occurredAt: '2026-12-26T09:01:00Z', sensitivity: 'private', artifactDigests: [privDigest],
    }]);

    assert.equal((await fetch(`${daemon.url}/v1/blobs/${sensDigest}`, { headers: { Authorization: `Bearer ${hcLockedTok}` } })).status, 403);
    const srcBlocked = await rpc(daemon.url, hcLockedTok, 'tools/call', {
      name: 'memory_source', arguments: { target_kind: 'artifact', target_id: linkedArt.artifactId },
    });
    assert.equal(srcBlocked.code, 'FORBIDDEN');
    assert.equal((await fetch(`${daemon.url}/v1/blobs/${privDigest}`, { headers: { Authorization: `Bearer ${hcLockedTok}` } })).status, 200);
    assert.equal((await fetch(`${daemon.url}/v1/blobs/${sensDigest}`, { headers: { Authorization: `Bearer ${supTok}` } })).status, 403);
    assert.equal((await fetch(`${daemon.url}/v1/blobs/${sensDigest}`, { headers: { Authorization: `Bearer ${supSensTok}` } })).status, 200);

    // P1 #2: sourceId locking for sync-writer and unbound harness-client; admin stays flexible.
    const swSync = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${swLockedTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'override_attempt',
        events: [{ sourceEventId: 'sw:1', kind: 'chat.user', actor: 'user', body: 'sw test', occurredAt: '2026-12-26T09:02:00Z' }],
      }),
    });
    assert.equal(swSync.status, 200);
    assert.equal(daemon.store.db.prepare('SELECT source_id FROM events WHERE source_event_id = ?').get('sw:1').source_id, 'sw_locked');

    const hcUnbSync = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${hcUnboundTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'codex_local',
        ingest_mode: 'backfill',
        events: [{ sourceEventId: 'unb:1', kind: 'chat.user', actor: 'user', body: 'unbound test', occurredAt: '2026-12-26T09:03:00Z' }],
      }),
    });
    assert.equal(hcUnbSync.status, 200);
    assert.equal(daemon.store.db.prepare('SELECT source_id FROM events WHERE source_event_id = ?').get('unb:1').source_id, 'mcp_client');

    const admSync = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${adminTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sourceId: 'custom_admin',
        events: [{ sourceEventId: 'adm:1', kind: 'chat.user', actor: 'user', body: 'admin test', occurredAt: '2026-12-26T09:04:00Z' }],
      }),
    });
    assert.equal(admSync.status, 200);
    assert.equal(daemon.store.db.prepare('SELECT source_id FROM events WHERE source_event_id = ?').get('adm:1').source_id, 'custom_admin');

    // P1 #2: atomic validation (valid artifact + invalid event => 400 and artifact NOT committed).
    const atomBytes = Buffer.from('should-not-register-on-bad-event');
    const atomDigest = createHash('sha256').update(atomBytes).digest('hex');
    await daemon.store.blobs.putStream(atomDigest, (async function* () { yield atomBytes; })());
    const atomRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${hcLockedTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ingest_mode: 'backfill',
        artifacts: [{ digest: atomDigest, bytes: atomBytes.byteLength, mediaType: 'text/plain', filename: 'atom.txt', category: 'deliverable' }],
        events: [{ sourceEventId: 'bad:1', kind: 'chat.user', actor: 'user', body: '   ', occurredAt: '2026-12-26T09:05:00Z' }],
      }),
    });
    assert.equal(atomRes.status, 400);
    assert.equal(daemon.store.db.prepare('SELECT 1 FROM artifacts WHERE digest = ?').get(atomDigest), undefined);

    // P1 #2: invalid occurredAt & >200 batch for harness-client rejected.
    const badDateRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${hcLockedTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ingest_mode: 'backfill', events: [{ sourceEventId: 'bd:1', kind: 'chat.user', actor: 'user', body: 'ok', occurredAt: 'not-a-date' }] }),
    });
    assert.equal(badDateRes.status, 400);
    const bigBatch = Array.from({ length: 201 }, (_, i) => ({
      sourceEventId: `big:${i}`, kind: 'chat.user', actor: 'user', body: 'ok', occurredAt: '2026-12-26T09:05:00Z',
    }));
    const bigRes = await fetch(`${daemon.url}/v1/sync/events`, {
      method: 'POST', headers: { Authorization: `Bearer ${hcLockedTok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ingest_mode: 'backfill', events: bigBatch }),
    });
    assert.equal(bigRes.status, 400);

    // P2: MCP validation & schema.
    const listRes = await rpc(daemon.url, hcLockedTok, 'tools/list', {});
    const recTool = listRes.result.tools.find((t) => t.name === 'memory_record_event');
    assert.ok(recTool.inputSchema.properties.critical_extensions);
    const wsMcp = await rpc(daemon.url, hcLockedTok, 'tools/call', {
      name: 'memory_record_event', arguments: { body: '   \t\n' },
    });
    assert.equal(wsMcp.error.code, -32602);
    const badDateMcp = await rpc(daemon.url, hcLockedTok, 'tools/call', {
      name: 'memory_record_event', arguments: { body: 'valid', occurred_at: 'garbage-date' },
    });
    assert.equal(badDateMcp.error.code, -32602);

    // P2: GET /v1/identities?limit strict positive integer validation.
    for (const badLimit of ['0', '-1', '1.5', 'abc', '']) {
      const r = await fetch(`${daemon.url}/v1/identities?limit=${encodeURIComponent(badLimit)}`, {
        headers: { Authorization: `Bearer ${supTok}` },
      });
      assert.equal(r.status, 400, `Expected 400 for limit=${badLimit}`);
    }
    const goodLim = await fetch(`${daemon.url}/v1/identities?limit=5`, {
      headers: { Authorization: `Bearer ${supTok}` },
    });
    assert.equal(goodLim.status, 200);

    // P2: memory_reflect skips sidecar.reflect when allowedSensitivities is set.
    const refl = await rpc(daemon.url, hcLockedTok, 'tools/call', {
      name: 'memory_reflect', arguments: { query: '普通私有证据内容' },
    });
    assert.equal(sidecarReflectCalled, false);
    assert.equal(JSON.stringify(refl).includes('LEAKED_SIDECAR_TEXT'), false);
  } finally {
    await daemon.stop();
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});

test('P1 #3 & P2: sync-harnesses trailing partial line, --limit partial cursor, rotation, dup step_index, counts', async () => {
  const workDir = tmpDir('kms-sync-rel-');
  const memDir = tmpDir('kms-sync-mem-');
  const agyRoot = path.join(workDir, 'brain');
  const convDir = path.join(agyRoot, 'conv_rel', '.system_generated', 'logs');
  fs.mkdirSync(convDir, { recursive: true });
  const envFile = path.join(workDir, 'sync-clients.env');
  const stateFile = path.join(workDir, 'state.json');

  const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  try {
    const agyTok = daemon.authStore.issueToken({
      ownerId: 'owner_sync', role: 'harness-client', sourceId: 'agy_local',
      allowedSensitivities: ['public', 'work', 'private'],
    }, 'agy').token;
    fs.writeFileSync(envFile, `MEMORY_CLIENT_AGY_TOKEN=${agyTok}\n`, { mode: 0o600 });

    // Reject --limit <= 0.
    assert.notEqual((await runSyncCli(['--harness', 'agy', '--dry-run', '--limit', '0', '--agy-root', agyRoot])).status, 0);
    assert.notEqual((await runSyncCli(['--harness', 'agy', '--dry-run', '--limit', '-2', '--agy-root', agyRoot])).status, 0);

    // Trailing partial JSONL line stops lastParsedLine before it (AGY & Codex).
    const transcript = path.join(convDir, 'transcript.jsonl');
    const line1 = JSON.stringify({ step_index: 1, type: 'USER_INPUT', created_at: '2026-12-26T01:00:00Z', content: 'first dup' });
    const line2 = JSON.stringify({ step_index: 1, type: 'USER_INPUT', created_at: '2026-12-26T01:00:05Z', content: 'second dup' });
    const line3 = JSON.stringify({ step_index: 2, type: 'PLANNER_RESPONSE', created_at: '2026-12-26T01:00:10Z', content: 'third complete' });
    fs.writeFileSync(transcript, [line1, line2, '{"step_index":2,"type":"PLANNER_RESPO'].join('\n'));
    const partialAgy = parseAgyTranscriptFile(transcript, 'conv_rel', 0);
    assert.equal(partialAgy.events.length, 2);
    assert.equal(partialAgy.lastParsedLine, 2);
    assert.equal(partialAgy.events[0].sourceEventId, 'agy:conv_rel:step:1:user');
    assert.equal(partialAgy.events[1].sourceEventId, 'agy:conv_rel:step:1:user:dup:1');

    const cxFile = path.join(workDir, 'cx.jsonl');
    fs.writeFileSync(cxFile, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'cx_r' } }),
      JSON.stringify({ type: 'response_item', timestamp: '2026-12-26T02:00:01Z', payload: { type: 'message', role: 'user', content: 'hello' } }),
      '{"type":"response_item","incomplete',
    ].join('\n'));
    const partialCx = parseCodexSessionFile(cxFile, 0);
    assert.equal(partialCx.events.length, 1);
    assert.equal(partialCx.lastParsedLine, 2);

    // Complete file, then sync with --apply and --limit 1 twice without changing mtime/size.
    fs.writeFileSync(transcript, [line1, line2, line3].join('\n') + '\n');
    const r1 = await runSyncCli(['--apply', '--harness', 'agy', '--base-url', daemon.url, '--env-file', envFile, '--state-file', stateFile, '--agy-root', agyRoot, '--limit', '1']);
    assert.equal(r1.status, 0, r1.stderr);
    const s1 = JSON.parse(r1.stdout).results[0];
    assert.equal(s1.sent, 1);
    assert.equal(s1.inserted, 1);
    assert.equal(s1.conflicts, 0);
    assert.equal(s1.tombstoned, 0);
    assert.equal(s1.missingArtifact, 0);
    const stAfter1 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stAfter1.files[transcript].partial, true);
    assert.equal(stAfter1.files[transcript].syncedLines, 1);

    const r2 = await runSyncCli(['--apply', '--harness', 'agy', '--base-url', daemon.url, '--env-file', envFile, '--state-file', stateFile, '--agy-root', agyRoot]);
    assert.equal(r2.status, 0, r2.stderr);
    const s2 = JSON.parse(r2.stdout).results[0];
    assert.equal(s2.sent, 2);
    assert.equal(s2.inserted, 2);
    const stAfter2 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stAfter2.files[transcript].partial, false);
    assert.equal(stAfter2.files[transcript].syncedLines, 3);

    // Rotation with same size & different first line resets startLine=0, detects conflict, and exits non-zero.
    const rotatedLine1 = JSON.stringify({ step_index: 1, type: 'USER_INPUT', created_at: '2026-12-26T01:00:00Z', content: 'ROTATED 1' });
    const rotatedLine2 = JSON.stringify({ step_index: 2, type: 'PLANNER_RESPONSE', created_at: '2026-12-26T01:00:10Z', content: 'third complete' });
    const rotatedLine3 = JSON.stringify({ step_index: 3, type: 'USER_INPUT', created_at: '2026-12-26T01:00:20Z', content: 'after rotation' });
    fs.writeFileSync(transcript, [rotatedLine1, rotatedLine2, rotatedLine3].join('\n') + '\n');
    const r3 = await runSyncCli(['--apply', '--harness', 'agy', '--base-url', daemon.url, '--env-file', envFile, '--state-file', stateFile, '--agy-root', agyRoot]);
    assert.equal(r3.status, 2, r3.stderr);
    const p3 = JSON.parse(r3.stdout);
    assert.equal(p3.ok, false);
    const s3 = p3.results[0];
    assert.equal(s3.conflicts, 1);
    assert.ok(s3.inserted >= 1);
    assert.equal(p3.pendingConflicts.length, 1);
  } finally {
    await daemon.stop();
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});
