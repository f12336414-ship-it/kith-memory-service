import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { exportArchive, importArchive, verifyArchive } from '../dist/archive.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { MemoryCoreStore } from '../dist/store.js';
import { sha256Hex } from '../dist/tokenizer.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PY_READER = path.join(ROOT_DIR, 'reference-reader', 'reference_reader.py');
const GOLDEN_DIR = path.join(ROOT_DIR, 'spec', 'golden', 'v1');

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

function runPy(args) {
  const stdout = execFileSync('python3', [PY_READER, ...args], { encoding: 'utf8' });
  return JSON.parse(stdout);
}

test('P1.1: schema migration v2 -> v3 adds delegation tables and event_context lineage columns', () => {
  const migDir = tmpDir('kms-p1-mig-');
  try {
    const raw = new DatabaseSync(path.join(migDir, 'memory.db'));
    raw.exec(`
      CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE owners (owner_id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
      CREATE TABLE events (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_id TEXT NOT NULL, source_event_id TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, body TEXT, content_hash TEXT NOT NULL, occurred_at TEXT NOT NULL, occurred_tz TEXT, recorded_at TEXT NOT NULL, seq INTEGER NOT NULL, deleted_at TEXT, metadata_json TEXT, is_directive INTEGER NOT NULL DEFAULT 0, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      CREATE TABLE event_context (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, conversation_id TEXT, turn_id TEXT, origin_scope TEXT, origin_message_id TEXT, work_id TEXT, task_id TEXT, parent_task_id TEXT, mission_id TEXT, node_id TEXT, attempt INTEGER);
      CREATE TABLE constraints (constraint_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_event_id TEXT NOT NULL, origin_work_id TEXT, applies_to TEXT NOT NULL, action_key TEXT NOT NULL, polarity TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, seq INTEGER NOT NULL, occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL);
      CREATE TABLE memories (memory_id TEXT NOT NULL, revision INTEGER NOT NULL, owner_id TEXT NOT NULL, kind TEXT NOT NULL, subject_key TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL, applies_to TEXT NOT NULL, basis TEXT NOT NULL, status TEXT NOT NULL, generator_version TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT, recorded_at TEXT NOT NULL, recorded_to TEXT, seq INTEGER NOT NULL, source_event_ids_json TEXT NOT NULL, artifact_ids_json TEXT NOT NULL, metadata_json TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT, PRIMARY KEY (memory_id, revision));
      CREATE TABLE artifacts (artifact_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, digest TEXT NOT NULL, bytes INTEGER NOT NULL, media_type TEXT NOT NULL, filename TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL, recorded_at TEXT NOT NULL, deleted_at TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      INSERT INTO owners VALUES ('o', '2026-01-01T00:00:00Z');
      INSERT INTO events VALUES ('e1', 'o', 's', 'k1', 'chat.user', 'user', 'existing v2 event', 'h1', '2026-01-01T00:00:00Z', NULL, '2026-01-01T00:00:00Z', 1, NULL, NULL, 0, 'private', NULL, NULL);
      INSERT INTO event_context (event_id, owner_id, work_id) VALUES ('e1', 'o', 'main');
      PRAGMA user_version = 2;
    `);
    raw.close();

    const store = new MemoryCoreStore(migDir);
    try {
      assert.equal(Number(store.db.prepare('PRAGMA user_version').get().user_version), 3);
      const tables = new Set(
        store.db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`).all().map((r) => r.name)
      );
      for (const t of ['memory_contexts', 'memory_invocations', 'capture_owners', 'memory_grants']) {
        assert.ok(tables.has(t), `missing migrated table ${t}`);
      }
      const ecCols = store.db.prepare('PRAGMA table_info(event_context)').all().map((c) => c.name);
      for (const col of ['root_session_id', 'context_id', 'invocation_id', 'capture_role']) {
        assert.ok(ecCols.includes(col), `missing event_context.${col}`);
      }
      const ev = store.getEventById('o', 'e1');
      assert.equal(ev.body, 'existing v2 event');
      assert.equal(ev.context.rootSessionId, undefined);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(migDir, { recursive: true, force: true });
  }
});

test('P1.2: 4-level Root -> Attach -> Attach -> Fork chain, lineage reconstruction, and strict monotonic narrowing', async () => {
  const dir = tmpDir('kms-p1-chain-');
  const owner = 'owner_p1';
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'pi_sync' }, 'sync').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const workerTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:other' }, 'worker').token;

    // 1. Root: Pi opens context A with capture ownership and full sensitivity ceiling
    const openRes = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'pi',
      agentLabel: 'Pi Root',
      claimCapture: true,
      captureStreamKey: 'pi:stream:1',
      sensitivities: ['public', 'private', 'sensitive'],
      canWrite: true,
      canDelegate: true,
      maxDepth: 4,
      ttlSec: 3600,
      metadata: { origin: 'pi-cli' },
    });
    assert.equal(openRes.status, 201);
    const { context: ctxA, invocation: inv1, captureOwner: cap1, grant: g1 } = openRes.body;
    assert.equal(ctxA.mode, 'root');
    assert.equal(ctxA.parentContextId, null);
    assert.equal(ctxA.compartment, null);
    assert.equal(ctxA.captureOwnerId, cap1.captureOwnerId);
    assert.equal(cap1.streamKey, 'pi:stream:1');
    assert.equal(inv1.contextId, ctxA.contextId);
    assert.equal(inv1.parentInvocationId, null);
    assert.equal(inv1.mode, 'root');
    assert.ok(g1.token.startsWith('kms_g_'));
    assert.equal(g1.audience, 'kith-memory-service');
    assert.equal(g1.role, 'harness-client');
    assert.deepEqual(g1.allowedScopes, ['*']);
    assert.deepEqual(g1.allowedSensitivities, ['public', 'private', 'sensitive']);
    assert.equal(g1.maxDepth, 4);
    assert.ok(!g1.allowedTools.includes('memory_forget'));

    // Verify ONLY SHA-256 hash is stored in memory_grants (never raw token)
    const dbGrant = daemon.store.db.prepare('SELECT token_hash FROM memory_grants WHERE grant_id = ?').get(g1.grantId);
    assert.equal(dbGrant.token_hash, sha256Hex(g1.token));
    assert.notEqual(dbGrant.token_hash, g1.token);

    // Duplicate captureStreamKey rejected with 409
    const dupCap = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'other',
      claimCapture: true,
      captureStreamKey: 'pi:stream:1',
    });
    assert.equal(dupCap.status, 409);
    assert.equal(dupCap.body.code, 'CAPTURE_OWNER_CONFLICT');

    // ANY MemoryGrant calling /v1/contexts/open MUST be rejected with 403 CHILD_CANNOT_OPEN_ROOT
    const childOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', g1.token, { principalId: 'rogue' });
    assert.equal(childOpen.status, 403);
    assert.equal(childOpen.body.code, 'CHILD_CANNOT_OPEN_ROOT');

    // Static work-scoped-reader cannot open root context
    const workerOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', workerTok, { principalId: 'rogue' });
    assert.equal(workerOpen.status, 403);

    // Static supervisor-reader cannot delegate a writable/sensitive grant off sync-writer's root grant
    const supEscalate = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', supTok, {
      parentGrantId: g1.grantId,
      principalId: 'sneaky',
      canWrite: true,
    });
    assert.equal(supEscalate.status, 403);
    assert.equal(supEscalate.body.code, 'GRANT_ESCALATION_DENIED');

    // 2. Attach: Kith attaches to ctxA (inv=2, parentInv=1)
    const attach1 = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g1.token, {
      principalId: 'kith',
      agentLabel: 'Kith Partner',
      sensitivities: ['public', 'private'],
      ttlSec: 3000,
    });
    assert.equal(attach1.status, 201);
    assert.equal(attach1.body.captureOwner, undefined);
    const { context: ctxA2, invocation: inv2, grant: g2 } = attach1.body;
    assert.equal(ctxA2.contextId, ctxA.contextId);
    assert.equal(ctxA2.rootSessionId, ctxA.rootSessionId);
    assert.equal(inv2.contextId, ctxA.contextId);
    assert.equal(inv2.parentInvocationId, inv1.invocationId);
    assert.equal(inv2.mode, 'attached');
    assert.equal(g2.parentGrantId, g1.grantId);
    assert.equal(g2.maxDepth, 3);
    assert.deepEqual(g2.allowedSensitivities, ['public', 'private']);

    // 3. Attach: AGY attaches to ctxA (inv=3, parentInv=2)
    const attach2 = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g2.token, {
      principalId: 'agy',
      agentLabel: 'AGY Harness',
      ttlSec: 2400,
    });
    assert.equal(attach2.status, 201);
    const { invocation: inv3, grant: g3 } = attach2.body;
    assert.equal(inv3.contextId, ctxA.contextId);
    assert.equal(inv3.parentInvocationId, inv2.invocationId);
    assert.equal(inv3.mode, 'attached');
    assert.equal(g3.parentGrantId, g2.grantId);
    assert.equal(g3.maxDepth, 2);

    // 4. Fork: Codex forks ctxB from AGY inv=3 into compartment ws:codex
    const fork1 = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g3.token, {
      principalId: 'codex',
      agentLabel: 'Codex Subagent',
      compartment: 'ws:codex',
      tools: ['memory_recall', 'memory_source', 'memory_record_event'],
      ttlSec: 1800,
    });
    assert.equal(fork1.status, 201);
    const { context: ctxB, invocation: inv4, grant: g4 } = fork1.body;
    assert.notEqual(ctxB.contextId, ctxA.contextId);
    assert.equal(ctxB.parentContextId, ctxA.contextId);
    assert.equal(ctxB.rootSessionId, ctxA.rootSessionId);
    assert.equal(ctxB.mode, 'delegated');
    assert.equal(ctxB.compartment, 'ws:codex');
    assert.equal(ctxB.captureOwnerId, null);
    assert.equal(inv4.contextId, ctxB.contextId);
    assert.equal(inv4.parentInvocationId, inv3.invocationId);
    assert.equal(inv4.mode, 'delegated');
    assert.equal(g4.role, 'work-scoped-reader');
    assert.deepEqual(g4.allowedScopes, ['ws:codex']);
    assert.deepEqual(g4.allowedSensitivities, ['public', 'private']);
    assert.deepEqual(g4.allowedTools, ['memory_recall', 'memory_source', 'memory_record_event']);
    assert.equal(g4.maxDepth, 1);

    // 5. Full lineage reconstruction for ctxB preserves ALL 4 hops including both intermediate Attach invocations
    const lineageB = await reqJson(daemon.url, 'GET', `/v1/contexts/${ctxB.contextId}/lineage`, supTok);
    assert.equal(lineageB.status, 200);
    assert.equal(lineageB.body.context.contextId, ctxB.contextId);
    assert.equal(lineageB.body.captureOwner, undefined);
    assert.deepEqual(
      lineageB.body.invocations.map((i) => ({
        id: i.invocationId,
        ctx: i.contextId,
        parent: i.parentInvocationId,
        mode: i.mode,
        principal: i.principalId,
      })),
      [
        { id: inv1.invocationId, ctx: ctxA.contextId, parent: null, mode: 'root', principal: 'pi' },
        { id: inv2.invocationId, ctx: ctxA.contextId, parent: inv1.invocationId, mode: 'attached', principal: 'kith' },
        { id: inv3.invocationId, ctx: ctxA.contextId, parent: inv2.invocationId, mode: 'attached', principal: 'agy' },
        { id: inv4.invocationId, ctx: ctxB.contextId, parent: inv3.invocationId, mode: 'delegated', principal: 'codex' },
      ]
    );
    assert.deepEqual(lineageB.body.contexts.map((c) => c.contextId), [ctxA.contextId, ctxB.contextId]);

    // Lineage for ctxA retains captureOwner and all 3 ctxA invocations
    const lineageA = await reqJson(daemon.url, 'GET', `/v1/contexts/${ctxA.contextId}/lineage`, supTok);
    assert.equal(lineageA.status, 200);
    assert.equal(lineageA.body.captureOwner.captureOwnerId, cap1.captureOwnerId);
    assert.deepEqual(lineageA.body.invocations.map((i) => i.invocationId), [inv1.invocationId, inv2.invocationId, inv3.invocationId]);

    // Child grant ctxB can read its own lineage, NOT parent ctxA's lineage
    assert.equal((await reqJson(daemon.url, 'GET', `/v1/contexts/${ctxB.contextId}/lineage`, g4.token)).status, 200);
    assert.equal((await reqJson(daemon.url, 'GET', `/v1/contexts/${ctxA.contextId}/lineage`, g4.token)).status, 403);

    // 6. Strict monotonic narrowing rejections (HTTP 403 GRANT_ESCALATION_DENIED)
    // 6a. Scope widening from compartment ws:codex -> '*' or 'ws:other' or 'global'
    for (const badBody of [
      { principalId: 'sub', scopes: ['*'] },
      { principalId: 'sub', scopes: ['ws:other'] },
      { principalId: 'sub', compartment: 'ws:other' },
      { principalId: 'sub', compartment: 'global' },
    ]) {
      const r = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g4.token, badBody);
      assert.equal(r.status, 403, `expected 403 for ${JSON.stringify(badBody)}`);
      assert.equal(r.body.code, 'GRANT_ESCALATION_DENIED');
    }

    // 6b. Sensitivity widening (g2 has public/private -> requesting sensitive; g1 has sensitive -> compartment fork requesting sensitive)
    const badSens1 = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g2.token, {
      principalId: 'esc', sensitivities: ['public', 'private', 'sensitive'],
    });
    assert.equal(badSens1.status, 403);
    assert.equal(badSens1.body.code, 'GRANT_ESCALATION_DENIED');

    const badSensComp = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g1.token, {
      principalId: 'esc-comp', compartment: 'ws:sandbox', sensitivities: ['public', 'private', 'sensitive'],
    });
    assert.equal(badSensComp.status, 403);
    assert.equal(badSensComp.body.code, 'GRANT_ESCALATION_DENIED');

    // 6c. Tool widening (memory_forget, unlisted tool memory_timeline, or memory_reflect on compartment)
    for (const badTools of [['memory_forget'], ['memory_recall', 'memory_timeline'], ['memory_reflect']]) {
      const r = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g4.token, { principalId: 't', tools: badTools });
      assert.equal(r.status, 403);
      assert.equal(r.body.code, 'GRANT_ESCALATION_DENIED');
    }

    // 6d. TTL exceeding parent expiration
    const badTtl = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g4.token, { principalId: 'ttl', ttlSec: 7200 });
    assert.equal(badTtl.status, 403);
    assert.equal(badTtl.body.code, 'GRANT_ESCALATION_DENIED');

    // 6e. canWrite=true when parent is read-only
    const roFork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g3.token, {
      principalId: 'ro-parent', canWrite: false, canDelegate: true, maxDepth: 1,
    });
    assert.equal(roFork.status, 201);
    assert.equal(roFork.body.grant.canWrite, false);
    const badWrite = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', roFork.body.grant.token, {
      principalId: 'ro-child', canWrite: true,
    });
    assert.equal(badWrite.status, 403);
    assert.equal(badWrite.body.code, 'GRANT_ESCALATION_DENIED');

    // 6f. Depth exhaustion (maxDepth=0) and canDelegate=false
    const leafFork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g4.token, {
      principalId: 'leaf', compartment: 'ws:codex',
    });
    assert.equal(leafFork.status, 201);
    assert.equal(leafFork.body.grant.maxDepth, 0);
    assert.equal(leafFork.body.grant.canDelegate, false);

    const tooDeep = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', leafFork.body.grant.token, {
      principalId: 'too-deep',
    });
    assert.equal(tooDeep.status, 403);
    assert.equal(tooDeep.body.code, 'GRANT_ESCALATION_DENIED');

    const badCanDelAtZero = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g4.token, {
      principalId: 'bad-del', canDelegate: true,
    });
    assert.equal(badCanDelAtZero.status, 403);
    assert.equal(badCanDelAtZero.body.code, 'GRANT_ESCALATION_DENIED');

    const noDel = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g3.token, {
      principalId: 'no-del', canDelegate: false,
    });
    assert.equal(noDel.status, 201);
    const badFromNoDel = await reqJson(daemon.url, 'POST', '/v1/contexts/attach', noDel.body.grant.token, {
      principalId: 'blocked', canDelegate: true,
    });
    assert.equal(badFromNoDel.status, 403);
    assert.equal(badFromNoDel.body.code, 'GRANT_ESCALATION_DENIED');
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P1.3: MCP gating, anti-spoofing lineage stamping, cascading revocation, expiration, and generation invalidation', async () => {
  const dir = tmpDir('kms-p1-mcp-');
  const owner = 'owner_mcp';
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'pi_sync' }, 'sync').token;

    // Seed events in main:private, main:sensitive, main:public, ws:other:private
    const seed = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncTok, {
      events: [
        { sourceEventId: 'seed:priv', kind: 'chat.user', actor: 'user', body: 'PRIVATE_MAIN_NOTE alpha', occurredAt: '2026-12-20T01:00:00Z', sensitivity: 'private', context: { workId: 'main' } },
        { sourceEventId: 'seed:sens', kind: 'chat.user', actor: 'user', body: 'SENSITIVE_MAIN_SECRET alpha', occurredAt: '2026-12-20T01:01:00Z', sensitivity: 'sensitive', context: { workId: 'main' } },
        { sourceEventId: 'seed:pub', kind: 'chat.user', actor: 'user', body: 'PUBLIC_MAIN_FACT alpha', occurredAt: '2026-12-20T01:02:00Z', sensitivity: 'public', context: { workId: 'main' } },
        { sourceEventId: 'seed:other', kind: 'chat.user', actor: 'user', body: 'OTHER_COMP_SECRET alpha', occurredAt: '2026-12-20T01:03:00Z', sensitivity: 'private', context: { workId: 'ws:other' } },
      ],
    });
    assert.equal(seed.status, 200);

    const open = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'pi', claimCapture: true, captureStreamKey: 'pi:mcp:1', maxDepth: 4, ttlSec: 3600,
    });
    const g1 = open.body.grant;
    const g2 = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g1.token, { principalId: 'kith' })).body.grant;
    const g3 = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g2.token, { principalId: 'agy' })).body.grant;
    const fork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g3.token, {
      principalId: 'codex',
      compartment: 'ws:codex',
      tools: ['memory_recall', 'memory_record_event'],
    });
    const g4 = fork.body.grant;

    // 1. tools/list reflects exact allowedTools (and never memory_forget)
    const listG4 = await mcpCall(daemon.url, g4.token, 'tools/list');
    assert.equal(listG4.status, 200);
    assert.deepEqual(listG4.body.result.tools.map((t) => t.name).sort(), ['memory_recall', 'memory_record_event']);

    // Disallowed tool call rejected with -32601
    const deniedTool = await mcpCall(daemon.url, g4.token, 'tools/call', { name: 'memory_timeline', arguments: {} });
    assert.equal(deniedTool.status, 200);
    assert.equal(deniedTool.body.error.code, -32601);

    // 2. memory_record_event stamps trusted lineage and ignores spoofed fields
    const recRes = await mcpCall(daemon.url, g4.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        body: 'CODEX_DELEGATED_RESULT alpha',
        root_session_id: 'rsess_spoofed',
        context_id: 'ctx_spoofed',
        invocation_id: 'inv_spoofed',
        capture_role: 'primary_capture',
      },
    });
    assert.equal(recRes.status, 200);
    const recPayload = JSON.parse(recRes.body.result.content[0].text);
    assert.equal(recPayload.sourceId, 'codex');
    const evId = recPayload.results[0].eventId;
    const storedEv = daemon.store.getEventById(owner, evId);
    assert.equal(storedEv.context.workId, 'ws:codex');
    assert.equal(storedEv.context.rootSessionId, g4.rootSessionId);
    assert.equal(storedEv.context.contextId, g4.contextId);
    assert.equal(storedEv.context.invocationId, g4.invocationId);
    assert.equal(storedEv.context.captureRole, 'delegated');

    // Compartment grant cannot write outside its compartment
    const crossWrite = await mcpCall(daemon.url, g4.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: { body: 'cross comp write', work_id: 'ws:other' },
    });
    assert.equal(crossWrite.status, 403);

    // Full-scope root grant g1 sees private main + public + codex (but NOT sensitive since default sensitivities = public/private)
    const recallG1 = await mcpCall(daemon.url, g1.token, 'tools/call', {
      name: 'memory_recall',
      arguments: { query: 'alpha', limit: 10 },
    });
    const recallG1Texts = JSON.parse(recallG1.body.result.content[0].text).items.map((i) => i.text).join('\n');
    assert.ok(recallG1Texts.includes('PRIVATE_MAIN_NOTE'));
    assert.ok(recallG1Texts.includes('CODEX_DELEGATED_RESULT'));
    assert.ok(!recallG1Texts.includes('SENSITIVE_MAIN_SECRET'));

    // Compartment grant recall sees ws:codex + global:public ONLY (never main:private, main:sensitive, ws:other)
    const recallG4 = await mcpCall(daemon.url, g4.token, 'tools/call', {
      name: 'memory_recall',
      arguments: { query: 'alpha', limit: 10 },
    });
    const recallTexts = JSON.parse(recallG4.body.result.content[0].text).items.map((i) => i.text).join('\n');
    assert.ok(recallTexts.includes('CODEX_DELEGATED_RESULT'));
    assert.ok(recallTexts.includes('PUBLIC_MAIN_FACT'));
    assert.ok(!recallTexts.includes('PRIVATE_MAIN_NOTE'));
    assert.ok(!recallTexts.includes('SENSITIVE_MAIN_SECRET'));
    assert.ok(!recallTexts.includes('OTHER_COMP_SECRET'));

    // /v1/sync/events with trusted sync-writer accepts explicit lineage context; with grant overwrites spoofed lineage
    const syncTrusted = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncTok, {
      events: [{
        sourceEventId: 'pi:cap:1', kind: 'chat.user', actor: 'user', body: 'Pi captured user turn',
        occurredAt: '2026-12-20T02:00:00Z',
        context: { workId: 'main', rootSessionId: g1.rootSessionId, contextId: g1.contextId, invocationId: g1.invocationId, captureRole: 'primary_capture' },
      }],
    });
    assert.equal(syncTrusted.status, 200);
    const piEv = daemon.store.getEventById(owner, syncTrusted.body.results[0].eventId);
    assert.equal(piEv.context.captureRole, 'primary_capture');
    assert.equal(piEv.context.invocationId, g1.invocationId);

    const syncGrant = await reqJson(daemon.url, 'POST', '/v1/sync/events', g4.token, {
      events: [{
        sourceEventId: 'codex:sync:1', kind: 'assistant_note', actor: 'assistant', body: 'Codex sync note',
        occurredAt: '2026-12-20T02:01:00Z',
        context: { rootSessionId: 'spoof', contextId: 'spoof', invocationId: 'spoof', captureRole: 'spoof' },
      }],
    });
    assert.equal(syncGrant.status, 200);
    const codexSyncEv = daemon.store.getEventById(owner, syncGrant.body.results[0].eventId);
    assert.equal(codexSyncEv.context.rootSessionId, g4.rootSessionId);
    assert.equal(codexSyncEv.context.contextId, g4.contextId);
    assert.equal(codexSyncEv.context.invocationId, g4.invocationId);
    assert.equal(codexSyncEv.context.captureRole, 'delegated');

    // 3. Cascading revocation: revoking inv=2 (g2) IMMEDIATELY rejects g2, g3, g4 with HTTP 401 GRANT_REVOKED
    // Unauthorized child cannot revoke ancestor
    const badRevoke = await reqJson(daemon.url, 'POST', '/v1/grants/revoke', g4.token, { grantId: g2.grantId });
    assert.equal(badRevoke.status, 403);

    // Ancestor g1 revokes g2
    const revRes = await reqJson(daemon.url, 'POST', '/v1/grants/revoke', g1.token, { grantId: g2.grantId });
    assert.equal(revRes.status, 200);
    assert.equal(revRes.body.ok, true);
    assert.equal(revRes.body.grantId, g2.grantId);
    assert.ok(revRes.body.revokedAt);

    // g1 still works
    assert.equal((await mcpCall(daemon.url, g1.token, 'tools/list')).status, 200);
    // g2, g3, g4 ALL fail immediately with 401 GRANT_REVOKED
    for (const revokedTok of [g2.token, g3.token, g4.token]) {
      const r = await mcpCall(daemon.url, revokedTok, 'tools/list');
      assert.equal(r.status, 401);
      assert.equal(r.body.code, 'GRANT_REVOKED');
    }

    // Unknown grant token -> 401 GRANT_UNKNOWN
    const unk = await mcpCall(daemon.url, 'kms_g_definitely_unknown_token_value', 'tools/list');
    assert.equal(unk.status, 401);
    assert.equal(unk.body.code, 'GRANT_UNKNOWN');

    // Expired grant -> 401 GRANT_EXPIRED
    const shortChild = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g1.token, { principalId: 'short' })).body.grant;
    daemon.store.db.prepare('UPDATE memory_grants SET expires_at = ? WHERE grant_id = ?').run('2020-01-01T00:00:00.000Z', shortChild.grantId);
    const expRes = await mcpCall(daemon.url, shortChild.token, 'tools/list');
    assert.equal(expRes.status, 401);
    assert.equal(expRes.body.code, 'GRANT_EXPIRED');

    // 4. Generation bump immediately invalidates g1 with HTTP 401 GRANT_GENERATION_MISMATCH
    daemon.store.bumpDatasetEpoch('manual_epoch_bump');
    const genRes = await mcpCall(daemon.url, g1.token, 'tools/list');
    assert.equal(genRes.status, 401);
    assert.equal(genRes.body.code, 'GRANT_GENERATION_MISMATCH');
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P1.4: archive round-trip preserves contexts/invocations/capture_owners/delegation.v1, excludes memory_grants, and passes Python reader', async () => {
  const srcDir = tmpDir('kms-p1-arc-src-');
  const arcDir = tmpDir('kms-p1-arc-out-');
  const dstDir = tmpDir('kms-p1-arc-dst-');
  const owner = 'owner_arc';
  const daemon = await startMemoryDaemon({ dataDir: srcDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'pi_sync' }, 'sync').token;
    const open = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'pi', agentLabel: 'Pi', claimCapture: true, captureStreamKey: 'pi:arc:1', maxDepth: 4,
    });
    const g1 = open.body.grant;
    const g2 = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g1.token, { principalId: 'kith', agentLabel: 'Kith' })).body.grant;
    const g3 = (await reqJson(daemon.url, 'POST', '/v1/contexts/attach', g2.token, { principalId: 'agy', agentLabel: 'AGY' })).body.grant;
    const fork = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', g3.token, {
      principalId: 'codex', agentLabel: 'Codex', compartment: 'ws:codex',
    });
    const ctxB = fork.body.context;
    const g4 = fork.body.grant;

    // Record live event (with user extension + delegation lineage) AND a forgotten event (to test oblivion)
    const evLiveRes = await mcpCall(daemon.url, g4.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: {
        body: 'Codex archive round-trip event',
        extensions: { 'voice.v1': { lang: 'zh' } },
      },
    });
    const evLiveId = JSON.parse(evLiveRes.body.result.content[0].text).results[0].eventId;

    const evForgetRes = await mcpCall(daemon.url, g4.token, 'tools/call', {
      name: 'memory_record_event',
      arguments: { body: 'Secret to forget before export' },
    });
    const evForgetId = JSON.parse(evForgetRes.body.result.content[0].text).results[0].eventId;
    daemon.store.forgetSource(owner, { targetKind: 'event', targetId: evForgetId, operationId: 'op_p1_forget' });

    // Export archive
    const manifest = await exportArchive(daemon.store, arcDir);
    assert.equal(manifest.counts.contexts, 2);
    assert.equal(manifest.counts.invocations, 4);
    assert.equal(manifest.counts.capture_owners, 1);

    // NEVER exports memory_grants
    assert.ok(!fs.existsSync(path.join(arcDir, 'memory_grants.jsonl')));
    assert.ok(!fs.existsSync(path.join(arcDir, 'grants.jsonl')));
    assert.ok(!manifest.files.some((f) => f.path.includes('grant')));
    const snapDb = new DatabaseSync(path.join(arcDir, 'snapshot.db'), { readOnly: true });
    try {
      const snapTables = new Set(snapDb.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`).all().map((r) => r.name));
      assert.ok(!snapTables.has('memory_grants'), 'memory_grants must NEVER appear in snapshot.db');
      assert.ok(snapTables.has('memory_contexts'));
      assert.ok(snapTables.has('memory_invocations'));
      assert.ok(snapTables.has('capture_owners'));
    } finally {
      snapDb.close();
    }

    // Verify events.jsonl carries delegation.v1 on live event and null extensions on forgotten event
    const exportedEvents = fs.readFileSync(path.join(arcDir, 'events.jsonl'), 'utf8')
      .trim().split('\n').map((l) => JSON.parse(l));
    const liveRow = exportedEvents.find((e) => e.event_id === evLiveId);
    const forgetRow = exportedEvents.find((e) => e.event_id === evForgetId);
    const liveExt = JSON.parse(liveRow.extensions_json);
    assert.deepEqual(liveExt['voice.v1'], { lang: 'zh' });
    assert.deepEqual(liveExt['delegation.v1'], {
      root_session_id: g4.rootSessionId,
      context_id: g4.contextId,
      invocation_id: g4.invocationId,
      capture_role: 'delegated',
    });
    assert.equal(forgetRow.extensions_json, null);

    // JS verifyArchive + Python reference_reader.py BOTH pass on golden v1 AND new P1 archive
    assert.equal(verifyArchive(GOLDEN_DIR).ok, true);
    assert.equal(verifyArchive(arcDir).ok, true);

    const pyGolden = runPy(['verify', GOLDEN_DIR, '--json']);
    assert.equal(pyGolden.ok, true);

    const pyNew = runPy(['verify', arcDir, '--json']);
    assert.equal(pyNew.ok, true);
    assert.deepEqual(pyNew.unknownOptionalExtensions, ['voice.v1']);

    // Injecting stray memory_grants.jsonl causes BOTH verifyArchive and reference_reader.py to fail
    const leakPath = path.join(arcDir, 'memory_grants.jsonl');
    fs.writeFileSync(leakPath, '{"grant_id":"leak"}\n', 'utf8');
    assert.equal(verifyArchive(arcDir).ok, false);
    assert.throws(() => runPy(['verify', arcDir, '--json']));
    fs.rmSync(leakPath);

    // Import into clean target dataDir
    const imp = importArchive(arcDir, dstDir, { requireTombstoneLog: false });
    assert.equal(imp.ok, true);
    assert.ok(imp.epoch > manifest.epoch);
    assert.notEqual(imp.generation_id, manifest.generation_id);

    const restored = new MemoryCoreStore(dstDir);
    try {
      assert.equal(Number(restored.db.prepare('SELECT COUNT(*) AS c FROM memory_grants').get().c), 0);
      assert.equal(Number(restored.db.prepare('SELECT COUNT(*) AS c FROM memory_contexts').get().c), 2);
      assert.equal(Number(restored.db.prepare('SELECT COUNT(*) AS c FROM memory_invocations').get().c), 4);
      assert.equal(Number(restored.db.prepare('SELECT COUNT(*) AS c FROM capture_owners').get().c), 1);

      const restoredEv = restored.getEventById(owner, evLiveId);
      assert.deepEqual(restoredEv.extensions, { 'voice.v1': { lang: 'zh' } });
      assert.equal(restoredEv.context.rootSessionId, g4.rootSessionId);
      assert.equal(restoredEv.context.contextId, g4.contextId);
      assert.equal(restoredEv.context.invocationId, g4.invocationId);
      assert.equal(restoredEv.context.captureRole, 'delegated');
    } finally {
      restored.close();
    }

    // Boot daemon on restored dataDir: lineage reconstructs all 4 hops, old grant token fails
    const restoredDaemon = await startMemoryDaemon({ dataDir: dstDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
    try {
      const supTok2 = restoredDaemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup2').token;
      const lin = await reqJson(restoredDaemon.url, 'GET', `/v1/contexts/${ctxB.contextId}/lineage`, supTok2);
      assert.equal(lin.status, 200);
      assert.deepEqual(lin.body.invocations.map((i) => i.principalId), ['pi', 'kith', 'agy', 'codex']);

      // Old grant is unknown (never imported) -> 401 GRANT_UNKNOWN
      const oldGrantCall = await mcpCall(restoredDaemon.url, g1.token, 'tools/list');
      assert.equal(oldGrantCall.status, 401);
      assert.equal(oldGrantCall.body.code, 'GRANT_UNKNOWN');

      // Even if a pre-restore grant row were manually injected into restored DB, generation mismatch rejects it!
      const rawGrantRow = daemon.store.db.prepare('SELECT * FROM memory_grants WHERE grant_id = ?').get(g1.grantId);
      restoredDaemon.store.db.prepare(
        `INSERT INTO memory_grants (grant_id, token_hash, owner_id, dataset_id, epoch, generation_id, root_session_id, context_id, invocation_id, parent_grant_id, mode, audience, role, allowed_scopes_json, allowed_sensitivities_json, allowed_tools_json, can_write, can_delegate, max_depth, expires_at, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        rawGrantRow.grant_id, rawGrantRow.token_hash, rawGrantRow.owner_id, rawGrantRow.dataset_id, rawGrantRow.epoch,
        rawGrantRow.generation_id, rawGrantRow.root_session_id, rawGrantRow.context_id, rawGrantRow.invocation_id,
        rawGrantRow.parent_grant_id, rawGrantRow.mode, rawGrantRow.audience, rawGrantRow.role,
        rawGrantRow.allowed_scopes_json, rawGrantRow.allowed_sensitivities_json, rawGrantRow.allowed_tools_json,
        rawGrantRow.can_write, rawGrantRow.can_delegate, rawGrantRow.max_depth, rawGrantRow.expires_at,
        rawGrantRow.revoked_at, rawGrantRow.created_at
      );
      const staleAfterRestore = await mcpCall(restoredDaemon.url, g1.token, 'tools/list');
      assert.equal(staleAfterRestore.status, 401);
      assert.equal(staleAfterRestore.body.code, 'GRANT_GENERATION_MISMATCH');
    } finally {
      await restoredDaemon.stop();
    }
  } finally {
    await daemon.stop();
    for (const d of [srcDir, arcDir, dstDir]) fs.rmSync(d, { recursive: true, force: true });
  }
});
