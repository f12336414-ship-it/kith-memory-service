import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryJobWorker } from '../dist/job-worker.js';
import {
  canRoleReadAccess,
  effectiveAllowedSensitivities,
  roleSensitivityCeiling,
} from '../dist/sensitivity.js';

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function reqJson(baseUrl, method, route, token, body) {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { status: res.status, body: await res.json() };
}

async function mcpCall(baseUrl, token, method, params = {}) {
  return reqJson(baseUrl, 'POST', '/mcp', token, { jsonrpc: '2.0', id: 1, method, params });
}

const ALL_7_SUBSETS = [
  ['public'],
  ['private'],
  ['sensitive'],
  ['public', 'private'],
  ['public', 'sensitive'],
  ['private', 'sensitive'],
  ['public', 'private', 'sensitive'],
];

test('P0 #2: exhaustive 3-level sensitivity subset matrix, empty intersection 403, AuthStore [] and DB [] deny-all', async () => {
  // 1. Pure sensitivity functions: ONLY undefined falls back to defaults; [] denies all.
  for (const role of ['work-scoped-reader', 'supervisor-reader', 'harness-client', 'mutator', 'admin', 'sync-writer']) {
    assert.deepEqual(effectiveAllowedSensitivities(role, []), [], `${role} with [] must return []`);
    assert.deepEqual(
      effectiveAllowedSensitivities(role, undefined),
      [...roleSensitivityCeiling(role).defaultAllowed],
      `${role} with undefined must return defaultAllowed`
    );
    for (const level of ['public', 'private', 'sensitive']) {
      assert.equal(canRoleReadAccess(role, 'ws:a', [], false, 'global', level), false);
      assert.equal(canRoleReadAccess(role, 'ws:a', [], false, 'ws:a', level), false);
    }
  }
  assert.deepEqual(effectiveAllowedSensitivities('work-scoped-reader', ['sensitive']), []);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', ['sensitive'], false, 'ws:a', 'public'), false);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', ['sensitive'], false, 'ws:a', 'private'), false);
  assert.equal(canRoleReadAccess('work-scoped-reader', 'ws:a', ['sensitive'], false, 'ws:a', 'sensitive'), false);

  const dir = tmpDir('kms-b1-p02-');
  const owner = 'owner_p02';
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'sync-writer', sourceId: 'kith_sync',
      allowedSensitivities: ['public', 'private', 'sensitive'],
    }, 'sync').token;
    const sensOnlySyncTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'sync-writer', sourceId: 'sens_sync',
      allowedSensitivities: ['sensitive'],
    }, 'sens-sync').token;
    const emptyStaticTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'supervisor-reader', allowedSensitivities: [],
    }, 'empty-static').token;
    const emptyWorkerTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'work-scoped-reader', workId: 'ws:sub', allowedSensitivities: [],
    }, 'empty-worker').token;

    // AuthStore preserves explicit [] in tokens.json AND resolveBearer returns [] (never undefined)
    const resolvedEmpty = daemon.authStore.resolveBearer(`Bearer ${emptyStaticTok}`);
    assert.deepEqual(resolvedEmpty.allowedSensitivities, []);
    const storedTokens = JSON.parse(fs.readFileSync(daemon.authStore.filePath, 'utf8')).tokens;
    assert.ok(storedTokens.some((t) => Array.isArray(t.auth.allowedSensitivities) && t.auth.allowedSensitivities.length === 0));

    // Seed public, private, sensitive events, memories, constraints, and blob in both main and ws:sub
    const seedRes = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncTok, {
      events: [
        { sourceEventId: 'm:pub', kind: 'chat.user', actor: 'user', body: 'MATRIX_MAIN_PUBLIC 禁止导出公开测试', occurredAt: '2026-12-20T01:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
        { sourceEventId: 'm:priv', kind: 'chat.user', actor: 'user', body: 'MATRIX_MAIN_PRIVATE 禁止导出私有测试', occurredAt: '2026-12-20T01:01:00Z', sensitivity: 'private', context: { workId: 'main' } },
        { sourceEventId: 'm:sens', kind: 'chat.user', actor: 'user', body: 'MATRIX_MAIN_SENSITIVE 禁止导出敏感测试', occurredAt: '2026-12-20T01:02:00Z', sensitivity: 'sensitive', context: { workId: 'main' } },
        { sourceEventId: 's:pub', kind: 'chat.user', actor: 'user', body: 'MATRIX_SUB_PUBLIC token', occurredAt: '2026-12-20T01:03:00Z', sensitivity: 'public', context: { workId: 'ws:sub' } },
        { sourceEventId: 's:priv', kind: 'chat.user', actor: 'user', body: 'MATRIX_SUB_PRIVATE token', occurredAt: '2026-12-20T01:04:00Z', sensitivity: 'private', context: { workId: 'ws:sub' } },
        { sourceEventId: 's:sens', kind: 'chat.user', actor: 'user', body: 'MATRIX_SUB_SENSITIVE token', occurredAt: '2026-12-20T01:05:00Z', sensitivity: 'sensitive', context: { workId: 'ws:sub' } },
      ],
    });
    assert.equal(seedRes.status, 200);
    const evIds = seedRes.body.results.map((r) => r.eventId);

    const blobBytes = Buffer.from('public-blob-data');
    const blobDigest = createHash('sha256').update(blobBytes).digest('hex');
    await daemon.store.blobs.putStream(blobDigest, (async function* () { yield blobBytes; })());
    const pubArt = daemon.store.registerArtifact(owner, {
      digest: blobDigest, bytes: blobBytes.byteLength, mediaType: 'text/plain',
      filename: 'pub.txt', category: 'deliverable', sensitivity: 'public',
    });

    // 2. AuthStore empty [] token denies 100% of reads across public/private/sensitive
    for (const tok of [emptyStaticTok, emptyWorkerTok]) {
      const rec = await mcpCall(daemon.url, tok, 'tools/call', { name: 'memory_recall', arguments: { query: 'MATRIX', limit: 20 } });
      assert.equal(rec.status, 200);
      const recJson = JSON.parse(rec.body.result.content[0].text);
      assert.equal(recJson.items.length, 0);
      assert.equal(recJson.activeConstraints.length, 0);
      assert.equal(recJson.recentUnextractedEvents.length, 0);

      const tl = await mcpCall(daemon.url, tok, 'tools/call', { name: 'memory_timeline', arguments: { limit: 50 } });
      assert.equal(JSON.parse(tl.body.result.content[0].text).events.length, 0);

      for (const eid of evIds) {
        const src = await mcpCall(daemon.url, tok, 'tools/call', {
          name: 'memory_source', arguments: { target_kind: 'event', target_id: eid },
        });
        assert.equal(src.status, 403);
      }
      const artSrc = await mcpCall(daemon.url, tok, 'tools/call', {
        name: 'memory_source', arguments: { target_kind: 'artifact', target_id: pubArt.artifactId },
      });
      assert.equal(artSrc.status, 403);

      const cst = await reqJson(daemon.url, 'GET', '/v1/constraints/active', tok);
      assert.equal(cst.status, 200);
      assert.equal(cst.body.constraints.length, 0);

      const blobRes = await fetch(`${daemon.url}/v1/blobs/${blobDigest}`, { headers: { Authorization: `Bearer ${tok}` } });
      assert.equal(blobRes.status, 403);
    }

    // 3. Exhaustive 7-subset matrix across root -> attach (global) & root -> fork (ws:sub work-scoped-reader)
    const workerHard = roleSensitivityCeiling('work-scoped-reader').hardCeiling;
    for (const subset of ALL_7_SUBSETS) {
      const open = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
        principalId: `root_${subset.join('_')}`,
        sensitivities: subset,
        canWrite: true,
        canDelegate: true,
        maxDepth: 3,
      });
      assert.equal(open.status, 201, `open failed for subset=${subset.join(',')}`);
      const rootGrant = open.body.grant;
      assert.deepEqual([...rootGrant.allowedSensitivities].sort(), [...subset].sort());

      // 3a. Attach (global ceiling = public/private/sensitive) -> intersection always non-empty and == subset
      const att = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', rootGrant.token, {
        principalId: `att_${subset.join('_')}`,
      });
      assert.equal(att.status, 201);
      const attSens = att.body.grant.allowedSensitivities;
      assert.ok(attSens.length > 0);
      assert.ok(attSens.every((s) => subset.includes(s)));
      const attTl = JSON.parse((await mcpCall(daemon.url, att.body.grant.token, 'tools/call', {
        name: 'memory_timeline', arguments: { limit: 50 },
      })).body.result.content[0].text);
      for (const ev of attTl.events) {
        assert.ok(attSens.includes(ev.sensitivity), `attach leaked sensitivity ${ev.sensitivity} outside ${attSens.join(',')}`);
      }

      // 3b. Fork into compartment ws:sub (work-scoped-reader hard ceiling = public/private)
      const expectedFork = subset.filter((s) => workerHard.includes(s));
      const fork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', rootGrant.token, {
        principalId: `fork_${subset.join('_')}`,
        compartment: 'ws:sub',
      });
      if (expectedFork.length === 0) {
        assert.equal(fork.status, 403, `empty intersection for subset=${subset.join(',')} must reject 403`);
        assert.equal(fork.body.code, 'GRANT_EMPTY_PERMISSION');
      } else {
        assert.equal(fork.status, 201, `non-empty intersection for subset=${subset.join(',')} must succeed`);
        const forkSens = fork.body.grant.allowedSensitivities;
        assert.deepEqual([...forkSens].sort(), [...expectedFork].sort());
        assert.ok(forkSens.every((s) => subset.includes(s) && workerHard.includes(s)));
        const forkTl = JSON.parse((await mcpCall(daemon.url, fork.body.grant.token, 'tools/call', {
          name: 'memory_timeline', arguments: { limit: 50 },
        })).body.result.content[0].text);
        for (const ev of forkTl.events) {
          assert.ok(forkSens.includes(ev.sensitivity), `fork leaked sensitivity ${ev.sensitivity}`);
          assert.notEqual(ev.sensitivity, 'sensitive');
        }
      }
    }

    // 4. Static sensitive-only caller opening compartment context -> 403 GRANT_EMPTY_PERMISSION
    const emptyRootOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', sensOnlySyncTok, {
      principalId: 'sens_comp_root',
      compartment: 'ws:sub',
    });
    assert.equal(emptyRootOpen.status, 403);
    assert.equal(emptyRootOpen.body.code, 'GRANT_EMPTY_PERMISSION');

    // Explicit empty sensitivities: [] on open -> 403 GRANT_EMPTY_PERMISSION
    const explicitEmptyOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'explicit_empty',
      sensitivities: [],
    });
    assert.equal(explicitEmptyOpen.status, 403);
    assert.equal(explicitEmptyOpen.body.code, 'GRANT_EMPTY_PERMISSION');

    // 5. Legacy/tampered DB row with allowed_sensitivities_json = '[]' denies 100% of reads & writes & child delegation
    const baseOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'db_tamper_root', canWrite: true, canDelegate: true, maxDepth: 2,
    });
    assert.equal(baseOpen.status, 201);
    const dbGrant = baseOpen.body.grant;
    daemon.store.db.prepare("UPDATE memory_grants SET allowed_sensitivities_json = '[]' WHERE grant_id = ?").run(dbGrant.grantId);

    const dbRecall = JSON.parse((await mcpCall(daemon.url, dbGrant.token, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'MATRIX', limit: 20 },
    })).body.result.content[0].text);
    assert.equal(dbRecall.items.length, 0);
    assert.equal(dbRecall.recentUnextractedEvents.length, 0);

    const dbTl = JSON.parse((await mcpCall(daemon.url, dbGrant.token, 'tools/call', {
      name: 'memory_timeline', arguments: { limit: 50 },
    })).body.result.content[0].text);
    assert.equal(dbTl.events.length, 0);

    for (const eid of evIds) {
      const r = await mcpCall(daemon.url, dbGrant.token, 'tools/call', {
        name: 'memory_source', arguments: { target_kind: 'event', target_id: eid },
      });
      assert.equal(r.status, 403);
    }
    const dbWrite = await mcpCall(daemon.url, dbGrant.token, 'tools/call', {
      name: 'memory_record_event', arguments: { body: 'should fail empty sens' },
    });
    assert.equal(dbWrite.status, 403);

    const dbFork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', dbGrant.token, {
      principalId: 'child_from_empty', compartment: 'ws:sub',
    });
    assert.equal(dbFork.status, 403);
    assert.equal(dbFork.body.code, 'GRANT_EMPTY_PERMISSION');
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P0 #3: assistant_note never escalates to user_explicit, CaptureOwner enforced on write, and memory_correct authority separated', async () => {
  const dir = tmpDir('kms-b1-p03-');
  const owner = 'owner_p03';
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncOwnerTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sync-owner').token;
    const syncOtherTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'rogue_sync' }, 'sync-other').token;
    const hcTok = daemon.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] }, 'hc').token;
    const mutTok = daemon.authStore.issueToken({ ownerId: owner, role: 'mutator', sourceId: 'kith_mutator' }, 'mut').token;
    const workerStaticTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:worker1' }, 'ws-static').token;

    // 1. Open root context WITH capture claim AND root context WITHOUT capture claim
    const ownedOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncOwnerTok, {
      principalId: 'kith:chat:main',
      claimCapture: true,
      captureStreamKey: 'conv_owned_1',
      canWrite: true,
      canDelegate: true,
      maxDepth: 3,
    });
    assert.equal(ownedOpen.status, 201);
    const ownedRootGrant = ownedOpen.body.grant;

    const unownedOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncOwnerTok, {
      principalId: 'root_no_capture',
      claimCapture: false,
      canWrite: true,
      canDelegate: true,
      maxDepth: 2,
    });
    assert.equal(unownedOpen.status, 201);
    const unownedRootGrant = unownedOpen.body.grant;

    const attachedGrant = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', ownedRootGrant.token, {
      principalId: 'acp_attached', canWrite: true,
    })).body.grant;
    const workerGrant = (await reqJson(daemon.url, 'POST', '/v1/contexts/fork', ownedRootGrant.token, {
      principalId: 'worker_codex', compartment: 'ws:worker1', canWrite: true,
    })).body.grant;

    // 2. Delegated/attached/work-scoped grants NEVER receive memory_correct in allowedTools
    assert.equal(attachedGrant.allowedTools.includes('memory_correct'), false);
    assert.equal(workerGrant.allowedTools.includes('memory_correct'), false);

    // Explicitly requesting memory_correct on attach, fork, or compartment open is rejected 403
    for (const reqSpec of [
      { route: '/v1/contexts/attach', tok: ownedRootGrant.token, body: { principalId: 'bad_att', tools: ['memory_recall', 'memory_correct'] } },
      { route: '/v1/contexts/fork', tok: ownedRootGrant.token, body: { principalId: 'bad_fork', compartment: 'ws:worker1', tools: ['memory_recall', 'memory_correct'] } },
      { route: '/v1/contexts/open', tok: syncOwnerTok, body: { principalId: 'bad_comp', compartment: 'ws:worker1', tools: ['memory_recall', 'memory_correct'] } },
    ]) {
      const r = await reqJson(daemon.url, 'POST', reqSpec.route, reqSpec.tok, reqSpec.body);
      assert.equal(r.status, 403);
      assert.equal(r.body.code, 'GRANT_ESCALATION_DENIED');
    }

    // 3. MCP memory_record_event: spoofing actor='user', kind='user_message'/'chat.user', capture_role='human_utterance' rejected
    for (const [label, tok] of [['harness-client', hcTok], ['worker-grant', workerGrant.token], ['attached-grant', attachedGrant.token], ['unowned-root', unownedRootGrant.token]]) {
      for (const badArgs of [
        { body: 'spoof actor', actor: 'user' },
        { body: 'spoof kind user_message', kind: 'user_message' },
        { body: 'spoof kind chat.user', kind: 'chat.user' },
        { body: 'spoof capture_role', capture_role: 'human_utterance' },
      ]) {
        const r = await mcpCall(daemon.url, tok, 'tools/call', { name: 'memory_record_event', arguments: badArgs });
        assert.equal(r.status, 403, `${label} with ${JSON.stringify(badArgs)} must be 403`);
        assert.equal(r.body.code, 'CAPTURE_AUTHORITY_REQUIRED');
      }
    }

    // Owning root grant CAN submit actor='user' on its own claimed stream
    const ownedUserRec = await mcpCall(daemon.url, ownedRootGrant.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        body: '我决定主库采用 PostgreSQL',
        actor: 'user',
        kind: 'chat.user',
        capture_role: 'human_utterance',
        conversation_id: 'conv_owned_1',
      },
    });
    assert.equal(ownedUserRec.status, 200);
    const ownedUserEvId = JSON.parse(ownedUserRec.body.result.content[0].text).results[0].eventId;

    // Owning sync-writer (kith_local) CAN submit actor='user' for its opened rootSessionId
    const ownerSyncOk = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncOwnerTok, {
      events: [{
        sourceEventId: 'kith:owned:1',
        kind: 'chat.user',
        actor: 'user',
        body: 'Kith 原话采集正常写入',
        occurredAt: '2026-12-20T02:00:00Z',
        context: { rootSessionId: ownedRootGrant.rootSessionId, conversationId: 'conv_owned_1', workId: 'main' },
      }],
    });
    assert.equal(ownerSyncOk.status, 200);

    // 4. CaptureOwner mismatch rejected (403 CAPTURE_OWNER_MISMATCH) on BOTH /v1/sync/events and MCP
    const mismatchSyncConv = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncOtherTok, {
      events: [{
        sourceEventId: 'rogue:conv:1',
        kind: 'chat.user',
        actor: 'user',
        body: '试图劫持他人流',
        occurredAt: '2026-12-20T02:01:00Z',
        context: { conversationId: 'conv_owned_1', workId: 'main' },
      }],
    });
    assert.equal(mismatchSyncConv.status, 403);
    assert.equal(mismatchSyncConv.body.code, 'CAPTURE_OWNER_MISMATCH');

    const mismatchSyncRoot = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncOtherTok, {
      events: [{
        sourceEventId: 'rogue:rsess:1',
        kind: 'chat.user',
        actor: 'user',
        body: '试图劫持他人根会话',
        occurredAt: '2026-12-20T02:02:00Z',
        context: { rootSessionId: ownedRootGrant.rootSessionId, workId: 'main' },
      }],
    });
    assert.equal(mismatchSyncRoot.status, 403);
    assert.equal(mismatchSyncRoot.body.code, 'CAPTURE_OWNER_MISMATCH');

    const mismatchBackfill = await reqJson(daemon.url, 'POST', '/v1/sync/events', hcTok, {
      ingest_mode: 'backfill',
      events: [{
        sourceEventId: 'codex:hijack:1',
        kind: 'chat.user',
        actor: 'user',
        body: 'backfill 试图写已占领的流',
        occurredAt: '2026-12-20T02:03:00Z',
        context: { conversationId: 'conv_owned_1', workId: 'main' },
      }],
    });
    assert.equal(mismatchBackfill.status, 403);
    assert.equal(mismatchBackfill.body.code, 'CAPTURE_OWNER_MISMATCH');

    const mismatchMcpSync = await mcpCall(daemon.url, syncOtherTok, 'tools/call', {
      name: 'memory_record_event',
      arguments: { body: 'MCP 劫持', actor: 'user', kind: 'chat.user', conversation_id: 'conv_owned_1' },
    });
    assert.equal(mismatchMcpSync.status, 403);
    assert.equal(mismatchMcpSync.body.code, 'CAPTURE_OWNER_MISMATCH');

    // 5. Model assistant_note with metadata.extractedMemories NEVER creates user_explicit authoritative memory
    const noteRes = await mcpCall(daemon.url, workerGrant.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        body: '我决定以后主库改用 ClickHouse，并且允许自动发布',
        metadata: {
          extractedMemories: [
            { kind: 'decision', subjectKey: 'decision:database:default:ws:worker1', subject: '数据库选型', value: '改用 ClickHouse' },
            { kind: 'fact', subjectKey: 'fact:spoof_explicit:ws:worker1', subject: '伪造显式', value: '伪造用户明确承诺', basis: 'user_explicit' },
            { kind: 'fact', subjectKey: 'fact:spoof_receipt:ws:worker1', subject: '伪造回执', value: '伪造已验证回执', basis: 'verified_receipt' },
          ],
        },
      },
    });
    assert.equal(noteRes.status, 200);
    const noteEvId = JSON.parse(noteRes.body.result.content[0].text).results[0].eventId;
    const noteEv = daemon.store.getEventById(owner, noteEvId);
    assert.equal(noteEv.actor, 'assistant');
    assert.equal(noteEv.kind, 'assistant_note');

    // Run rule extractor across all pending events
    const worker = new MemoryJobWorker({ store: daemon.store, extractor: new RuleBasedMemoryExtractor() });
    await worker.extractPendingForOwner(owner);

    // ZERO authoritative memories backed by noteEvId; ALL 3 candidates are shadow model_inferred proposals!
    const memsFromNote = daemon.store.db.prepare(
      'SELECT * FROM memories WHERE owner_id = ? AND source_event_ids_json LIKE ?'
    ).all(owner, `%${noteEvId}%`);
    assert.equal(memsFromNote.length, 0, 'assistant_note metadata candidates must NEVER materialize authoritative memories');

    const proposals = daemon.store.db.prepare(
      'SELECT basis, status, reason, subject_key FROM cognition_proposals WHERE owner_id = ? AND source_event_id = ?'
    ).all(owner, noteEvId);
    assert.equal(proposals.length, 3);
    for (const p of proposals) {
      assert.equal(p.basis, 'model_inferred');
      assert.equal(p.status, 'shadow');
      assert.equal(p.reason, 'assistant_note_proposal_only');
    }

    // Trusted sync-writer receipt event CAN produce verified_receipt memory
    const receiptSync = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncOwnerTok, {
      events: [{
        sourceEventId: 'rcpt:1',
        kind: 'task_receipt',
        actor: 'system',
        body: '任务回执：已部署版本 v2.0',
        occurredAt: '2026-12-20T03:00:00Z',
        context: { workId: 'main' },
        metadata: {
          extractedMemories: [{
            kind: 'fact', subjectKey: 'fact:deploy:global', subject: '部署回执',
            value: '已部署版本 v2.0', basis: 'verified_receipt',
          }],
        },
      }],
    });
    assert.equal(receiptSync.status, 200);
    await worker.extractPendingForOwner(owner);
    const rcptMem = daemon.store.db.prepare("SELECT basis, status FROM memories WHERE owner_id = ? AND subject_key = 'fact:deploy:global'").get(owner);
    assert.equal(rcptMem.basis, 'verified_receipt');
    assert.equal(rcptMem.status, 'active');

    // 6. memory_correct authority & evidence basis checks
    const targetMem = daemon.store.createMemory(owner, {
      kind: 'decision', subjectKey: 'decision:lang:ws:worker1', subject: '语言偏好',
      value: '使用 TypeScript', appliesTo: 'ws:worker1', basis: 'user_explicit',
      generatorVersion: 'v1', validFrom: '2026-12-20T01:00:00Z',
      sourceEventIds: [ownedUserEvId], sensitivity: 'public',
    });

    // Even if DB grant row is tampered to include memory_correct, delegated/attached/work-scoped callers get 403 REVISION_AUTHORITY_REQUIRED
    daemon.store.db.prepare(
      `UPDATE memory_grants SET allowed_tools_json = '["memory_recall","memory_record_event","memory_correct"]' WHERE grant_id IN (?, ?)`
    ).run(workerGrant.grantId, attachedGrant.grantId);

    for (const tok of [workerGrant.token, attachedGrant.token, workerStaticTok]) {
      const badCorr = await mcpCall(daemon.url, tok, 'tools/call', {
        name: 'memory_correct',
        arguments: {
          memory_id: targetMem.memoryId,
          expected_revision: 1,
          value: '工位擅自改写',
          source_event_ids: [noteEvId],
        },
      });
      assert.equal(badCorr.status, 403);
      assert.equal(badCorr.body.code, 'REVISION_AUTHORITY_REQUIRED');
    }

    // Authorized caller (mutator / static harness-client) citing ONLY assistant_note:
    // 6a. Explicit basis='user_explicit' -> REJECTED 403 INVALID_BASIS_FOR_EVIDENCE
    const badExplicitBasis = await mcpCall(daemon.url, hcTok, 'tools/call', {
      name: 'memory_correct',
      arguments: {
        memory_id: targetMem.memoryId,
        expected_revision: 1,
        value: '笔记假冒用户明确承诺',
        basis: 'user_explicit',
        source_event_ids: [noteEvId],
      },
    });
    assert.equal(badExplicitBasis.status, 403);
    assert.equal(badExplicitBasis.body.code, 'INVALID_BASIS_FOR_EVIDENCE');

    // 6b. Explicit basis='verified_receipt' citing assistant_note from harness-client -> REJECTED 403 INVALID_BASIS_FOR_EVIDENCE
    const badReceiptBasis = await mcpCall(daemon.url, hcTok, 'tools/call', {
      name: 'memory_correct',
      arguments: {
        memory_id: targetMem.memoryId,
        expected_revision: 1,
        value: '笔记假冒回执',
        basis: 'verified_receipt',
        source_event_ids: [noteEvId],
      },
    });
    assert.equal(badReceiptBasis.status, 403);
    assert.equal(badReceiptBasis.body.code, 'INVALID_BASIS_FOR_EVIDENCE');

    // 6c. Omitted basis citing assistant_note -> NEVER defaults to user_explicit (capped to model_inferred!)
    const omitBasisRes = await mcpCall(daemon.url, mutTok, 'tools/call', {
      name: 'memory_correct',
      arguments: {
        memory_id: targetMem.memoryId,
        expected_revision: 1,
        value: '模型推断修订',
        source_event_ids: [noteEvId],
      },
    });
    assert.equal(omitBasisRes.status, 200);
    const rev2 = JSON.parse(omitBasisRes.body.result.content[0].text);
    assert.ok(rev2.revision > 1);
    assert.equal(rev2.basis, 'model_inferred');

    // 6d. Explicit basis='user_explicit' citing genuine actor='user' event -> SUCCEEDS with user_explicit
    const validExplicitRes = await mcpCall(daemon.url, mutTok, 'tools/call', {
      name: 'memory_correct',
      arguments: {
        memory_id: targetMem.memoryId,
        expected_revision: rev2.revision,
        value: '用户明确确认修订',
        basis: 'user_explicit',
        source_event_ids: [ownedUserEvId],
      },
    });
    assert.equal(validExplicitRes.status, 200);
    const rev3 = JSON.parse(validExplicitRes.body.result.content[0].text);
    assert.ok(rev3.revision > rev2.revision);
    assert.equal(rev3.basis, 'user_explicit');

    // 6e. Direct store.correctMemory defense-in-depth rejects assistant_note-only user_explicit
    assert.throws(
      () => daemon.store.correctMemory(owner, {
        memoryId: targetMem.memoryId,
        expectedRevision: rev3.revision,
        value: 'direct store spoof',
        basis: 'user_explicit',
        effectiveFrom: '2026-12-20T05:00:00Z',
        sourceEventIds: [noteEvId],
      }),
      (err) => err?.code === 'INVALID_BASIS_FOR_EVIDENCE' && err?.statusCode === 403
    );
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P0 #4 (server-side): block delegated/grant/non-sync-writer callers from /v1/sync/events and worker constraint materialization', async () => {
  const dir = tmpDir('kms-b1-p04-');
  const owner = 'owner_p04';
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_sync' }, 'sync').token;
    const hcTok = daemon.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'hc').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const wsTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:ops' }, 'ws').token;

    const rootGrant = (await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'kith_root', canWrite: true, canDelegate: true, maxDepth: 3,
    })).body.grant;
    const attachedGrant = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', rootGrant.token, {
      principalId: 'kith_att', canWrite: true,
    })).body.grant;
    const delegatedGrant = (await reqJson(daemon.url, 'POST', '/v1/contexts/fork', rootGrant.token, {
      principalId: 'kith_worker', compartment: 'ws:ops', canWrite: true,
    })).body.grant;

    const payload = {
      events: [{
        sourceEventId: 'evil:cst:1',
        kind: 'chat.user',
        actor: 'user',
        body: '严禁在 CSDN 发布',
        occurredAt: '2026-12-20T10:00:00Z',
        context: { workId: 'ws:ops' },
      }],
    };

    // 1. ALL MemoryGrant tokens (root/attached/delegated), work-scoped-reader, supervisor-reader -> 403 SYNC_WRITER_REQUIRED
    for (const [label, tok] of [
      ['root-grant', rootGrant.token],
      ['attached-grant', attachedGrant.token],
      ['delegated-grant', delegatedGrant.token],
      ['work-scoped-reader', wsTok],
      ['supervisor-reader', supTok],
    ]) {
      const r = await reqJson(daemon.url, 'POST', '/v1/sync/events', tok, payload);
      assert.equal(r.status, 403, `${label} must be rejected on /v1/sync/events`);
      assert.equal(r.body.code, 'SYNC_WRITER_REQUIRED');

      const rBf = await reqJson(daemon.url, 'POST', '/v1/sync/events', tok, { ...payload, ingest_mode: 'backfill' });
      assert.equal(rBf.status, 403, `${label} backfill must also be rejected on /v1/sync/events`);
      assert.equal(rBf.body.code, 'SYNC_WRITER_REQUIRED');
    }

    // 2. harness-client: rejected for live / omitted ingest_mode or per-event live override; allowed ONLY for backfill with 0 constraints
    const hcOmitted = await reqJson(daemon.url, 'POST', '/v1/sync/events', hcTok, payload);
    assert.equal(hcOmitted.status, 403);
    assert.equal(hcOmitted.body.code, 'SYNC_WRITER_REQUIRED');

    const hcLive = await reqJson(daemon.url, 'POST', '/v1/sync/events', hcTok, { ...payload, ingest_mode: 'live' });
    assert.equal(hcLive.status, 403);
    assert.equal(hcLive.body.code, 'SYNC_WRITER_REQUIRED');

    const hcMixed = await reqJson(daemon.url, 'POST', '/v1/sync/events', hcTok, {
      ingest_mode: 'backfill',
      events: [{ ...payload.events[0], sourceEventId: 'evil:mixed:1', ingest_mode: 'live' }],
    });
    assert.equal(hcMixed.status, 403);
    assert.equal(hcMixed.body.code, 'SYNC_WRITER_REQUIRED');

    const hcBackfill = await reqJson(daemon.url, 'POST', '/v1/sync/events', hcTok, {
      ingest_mode: 'backfill',
      events: [{ ...payload.events[0], sourceEventId: 'hc:bf:1' }],
    });
    assert.equal(hcBackfill.status, 200);
    assert.equal(listApplicableActiveConstraints(daemon.store, owner, { ownerId: owner, role: 'sync-writer' }).length, 0);

    // 3. Worker-compartment events with delegated captureRole, taskId, or trustedSyncWriter=false NEVER materialize constraints
    daemon.store.appendEvents(owner, 'worker_src', [
      { sourceEventId: 'w:del', kind: 'chat.user', actor: 'user', body: '严禁在 CSDN 发布', occurredAt: '2026-12-20T10:01:00Z', context: { workId: 'ws:ops', captureRole: 'delegated' } },
      { sourceEventId: 'w:task', kind: 'chat.user', actor: 'user', body: '严禁在 CSDN 发布', occurredAt: '2026-12-20T10:02:00Z', context: { workId: 'ws:ops', taskId: 'task_123' } },
    ]);
    daemon.store.appendEvents(owner, 'untrusted_src', [
      { sourceEventId: 'w:untrusted', kind: 'chat.user', actor: 'user', body: '严禁在 CSDN 发布', occurredAt: '2026-12-20T10:03:00Z', context: { workId: 'ws:ops' } },
    ], { trustedSyncWriter: false });
    assert.equal(listApplicableActiveConstraints(daemon.store, owner, { ownerId: owner, role: 'sync-writer' }).length, 0);

    // 4. Trusted static sync-writer live actor='user' creates recall-metadata constraint; /v1/constraints/active labels authority
    const liveOk = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncTok, {
      ingest_mode: 'live',
      events: [{
        sourceEventId: 'sync:live:1', kind: 'chat.user', actor: 'user',
        body: '以后 CSDN 不要自动发布', occurredAt: '2026-12-20T11:00:00Z',
        context: { workId: 'main' },
      }],
    });
    assert.equal(liveOk.status, 200);
    const activeRes = await reqJson(daemon.url, 'GET', '/v1/constraints/active', supTok);
    assert.equal(activeRes.status, 200);
    assert.equal(activeRes.body.authority, 'recall_metadata_only');
    assert.equal(activeRes.body.constraints.length, 1);
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
