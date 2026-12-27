import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { exportArchive, exportTombstoneLog, importArchive } from '../dist/archive.js';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import {
  computeEventTombstoneEntries,
  findCanonicalDuplicateInTx,
  tombstoneRowMatchesCandidate,
} from '../dist/event-identity.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';
import { sha256Hex } from '../dist/tokenizer.js';

const PY_READER = fileURLToPath(new URL('../reference-reader/reference_reader.py', import.meta.url));
const GOLDEN_V1 = fileURLToPath(new URL('../spec/golden/v1', import.meta.url));

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runPy(args) {
  const out = execFileSync('python3', [PY_READER, ...args], { encoding: 'utf8' });
  return JSON.parse(out);
}

async function reqJson(baseUrl, method, urlPath, token, body) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

async function mcpRpc(baseUrl, token, method, params) {
  return reqJson(baseUrl, 'POST', '/mcp', token, { jsonrpc: '2.0', id: 1, method, params });
}

test('Wave 1 P0 #1: activeConstraints isolates private Main/cross-workstream constraints and filters unrelated recall queries', async () => {
  const dir = tmpDir('kms-w1-p01-');
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  const owner = 'owner_w1_p01';
  try {
    daemon.store.registerWork(owner, 'ws:csdn-ops', 'csdn-ops', 'CSDN 运营');
    daemon.store.registerWork(owner, 'ws:x-ops', 'x-ops', 'X 运营');

    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sync').token;
    const supTok = daemon.authStore.issueToken({ ownerId: owner, role: 'supervisor-reader' }, 'sup').token;
    const csdnTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:csdn-ops' }, 'csdn').token;
    const csdnPubOnlyTok = daemon.authStore.issueToken({
      ownerId: owner, role: 'work-scoped-reader', workId: 'ws:csdn-ops', allowedSensitivities: ['public'],
    }, 'csdn-pub').token;
    const xTok = daemon.authStore.issueToken({ ownerId: owner, role: 'work-scoped-reader', workId: 'ws:x-ops' }, 'x').token;

    // Seed constraints across compartments & sensitivities via trusted live sync-writer:
    const seed = await reqJson(daemon.url, 'POST', '/v1/sync/events', syncTok, {
      ingest_mode: 'live',
      events: [
        // 1. Main personal private global directive -> MUST NEVER leak to work-scoped-reader
        {
          sourceEventId: 'c:main-priv-global', kind: 'chat.user', actor: 'user',
          body: '以后不要发送 SECRET_MEDICAL_DIARY 邮件',
          occurredAt: '2026-12-20T01:00:00.000Z', context: { workId: 'main' }, sensitivity: 'private',
        },
        // 2. Main personal private targeting ws:csdn-ops -> MUST STILL NEVER leak to ws:csdn-ops
        {
          sourceEventId: 'c:main-priv-csdn', kind: 'chat.user', actor: 'user',
          body: '以后 CSDN 不要自动发布 SECRET_CSDN_PRIVATE_BAN',
          occurredAt: '2026-12-20T01:01:00.000Z', context: { workId: 'main' }, sensitivity: 'private',
        },
        // 3. Main sensitive global directive -> blocked from default supervisor & workers
        {
          sourceEventId: 'c:main-sens', kind: 'chat.user', actor: 'user',
          body: '严禁执行 SECRET_VAULT_SANDBOX 沙箱脚本',
          occurredAt: '2026-12-20T01:02:00.000Z', context: { workId: 'main' }, sensitivity: 'sensitive',
        },
        // 4. Main public global directive -> visible to workers
        {
          sourceEventId: 'c:main-pub-global', kind: 'chat.user', actor: 'user',
          body: '所有平台不要自动发布 PUBLIC_PUBLISH_POLICY 文章',
          occurredAt: '2026-12-20T01:03:00.000Z', context: { workId: 'main' }, sensitivity: 'public',
        },
        // 5. ws:csdn-ops private directive claiming global scope -> visible ONLY to ws:csdn-ops (and privileged), NEVER ws:x-ops
        {
          sourceEventId: 'c:csdn-priv-global', kind: 'chat.user', actor: 'user',
          body: '所有平台禁止删除 CSDN_OWN_DELETE_POLICY 稿件',
          occurredAt: '2026-12-20T01:04:00.000Z', context: { workId: 'ws:csdn-ops' }, sensitivity: 'private',
        },
        // 6. ws:x-ops private directive -> visible ONLY to ws:x-ops (and privileged)
        {
          sourceEventId: 'c:x-priv', kind: 'chat.user', actor: 'user',
          body: '禁止自动回复 X_OWN_REPLY_POLICY 评论',
          occurredAt: '2026-12-20T01:05:00.000Z', context: { workId: 'ws:x-ops' }, sensitivity: 'private',
        },
        // 7. Older permissive event & memory in ws:csdn-ops to test suppression-triggered relevance
        {
          sourceEventId: 'c:csdn-old-allow', kind: 'chat.user', actor: 'user',
          body: '周报助手允许自动发布到专栏',
          occurredAt: '2026-12-19T01:00:00.000Z', context: { workId: 'ws:csdn-ops' }, sensitivity: 'public',
        },
        // 8. Unrelated Python knowledge in ws:csdn-ops
        {
          sourceEventId: 'c:csdn-python', kind: 'chat.user', actor: 'user',
          body: 'Python 脚手架使用 pyproject.toml 和 venv 管理依赖',
          occurredAt: '2026-12-20T02:00:00.000Z', context: { workId: 'ws:csdn-ops' }, sensitivity: 'public',
        },
      ],
    });
    assert.equal(seed.status, 200);
    const oldAllowEvId = seed.body.results[6].eventId;
    const pubGlobalEvId = seed.body.results[3].eventId;
    daemon.store.createMemory(owner, {
      memoryId: 'mem_weekly_allow', kind: 'rule', subjectKey: 'weekly:auto',
      subject: '周报助手策略', value: '允许自动发布周报', appliesTo: 'ws:csdn-ops',
      basis: 'user_explicit', generatorVersion: 'v1', validFrom: '2026-12-19T01:00:00.000Z',
      sourceEventIds: [oldAllowEvId], sensitivity: 'public',
    });
    // Ensure oldAllowEvId has a lower seq than the public publish constraint so suppression triggers:
    const pubCstSeq = daemon.store.db.prepare(
      `SELECT seq FROM constraints WHERE owner_id = ? AND source_event_id = ?`
    ).get(owner, pubGlobalEvId).seq;
    daemon.store.db.prepare('UPDATE events SET seq = ? WHERE owner_id = ? AND event_id = ?')
      .run(pubCstSeq - 1, owner, oldAllowEvId);

    // Also test delegated MemoryGrant scoped to ws:csdn-ops
    const rootOpen = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'main_root', canWrite: false, canDelegate: true, maxDepth: 2,
      sensitivities: ['public', 'private'],
    });
    assert.equal(rootOpen.status, 201);
    const forkedCsdn = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', rootOpen.body.grant.token, {
      principalId: 'worker_csdn', compartment: 'ws:csdn-ops', canWrite: false, canDelegate: false, maxDepth: 0,
      sensitivities: ['public', 'private'],
    });
    assert.equal(forkedCsdn.status, 201);
    const csdnGrantTok = forkedCsdn.body.grant.token;

    // 1. /v1/constraints/active compartment + sensitivity isolation across static & delegated tokens
    for (const tok of [csdnTok, csdnGrantTok]) {
      const csdnActive = await reqJson(daemon.url, 'GET', '/v1/constraints/active', tok);
      assert.equal(csdnActive.status, 200);
      const summaries = csdnActive.body.constraints.map((c) => c.summary);
      assert.equal(summaries.some((s) => s.includes('SECRET_MEDICAL_DIARY')), false);
      assert.equal(summaries.some((s) => s.includes('SECRET_CSDN_PRIVATE_BAN')), false);
      assert.equal(summaries.some((s) => s.includes('SECRET_VAULT_SANDBOX')), false);
      assert.equal(summaries.some((s) => s.includes('X_OWN_REPLY_POLICY')), false);
      assert.equal(summaries.some((s) => s.includes('PUBLIC_PUBLISH_POLICY')), true);
      assert.equal(summaries.some((s) => s.includes('CSDN_OWN_DELETE_POLICY')), true);
    }

    const csdnPubOnly = await reqJson(daemon.url, 'GET', '/v1/constraints/active', csdnPubOnlyTok);
    assert.equal(csdnPubOnly.body.constraints.length, 1);
    assert.ok(csdnPubOnly.body.constraints[0].summary.includes('PUBLIC_PUBLISH_POLICY'));

    const xActive = await reqJson(daemon.url, 'GET', '/v1/constraints/active', xTok);
    const xSummaries = xActive.body.constraints.map((c) => c.summary);
    assert.equal(xSummaries.some((s) => s.includes('CSDN_OWN_DELETE_POLICY')), false, 'Other workstream private global constraint must NOT leak');
    assert.equal(xSummaries.some((s) => s.includes('SECRET_MEDICAL_DIARY')), false);
    assert.equal(xSummaries.some((s) => s.includes('PUBLIC_PUBLISH_POLICY')), true);
    assert.equal(xSummaries.some((s) => s.includes('X_OWN_REPLY_POLICY')), true);

    // 2. Unrelated recall query MUST return activeConstraints = [] (zero unrelated noise pushed!)
    for (const tok of [csdnTok, csdnGrantTok, supTok]) {
      const pyRec = await mcpRpc(daemon.url, tok, 'tools/call', {
        name: 'memory_recall', arguments: { query: 'Python 脚手架' },
      });
      assert.equal(pyRec.status, 200);
      const payload = JSON.parse(pyRec.body.result.content[0].text);
      assert.ok(payload.items.some((i) => i.text.includes('pyproject.toml')));
      assert.deepEqual(payload.activeConstraints, [], 'Unrelated query "Python 脚手架" must not receive unrelated activeConstraints');
    }

    // 3. Related publish query returns ONLY relevant authorized publish constraint(s)
    const csdnPubRec = JSON.parse((await mcpRpc(daemon.url, csdnGrantTok, 'tools/call', {
      name: 'memory_recall', arguments: { query: '能否自动发布文章' },
    })).body.result.content[0].text);
    assert.equal(csdnPubRec.activeConstraints.length, 1);
    assert.ok(csdnPubRec.activeConstraints[0].text.includes('PUBLIC_PUBLISH_POLICY'));
    assert.equal(csdnPubRec.activeConstraints.some((c) => c.text.includes('SECRET_CSDN_PRIVATE_BAN')), false);
    assert.equal(csdnPubRec.activeConstraints.some((c) => c.text.includes('CSDN_OWN_DELETE_POLICY')), false);

    // 4. Suppression-triggered relevance: query "周报助手" does NOT say "发布", yet suppresses stale permissive memory -> returns PUBLIC_PUBLISH_POLICY
    const supTriggerRec = JSON.parse((await mcpRpc(daemon.url, csdnTok, 'tools/call', {
      name: 'memory_recall', arguments: { query: '周报助手' },
    })).body.result.content[0].text);
    assert.ok(supTriggerRec.suppressedStaleMemoryIds.includes('mem_weekly_allow'));
    assert.ok(supTriggerRec.activeConstraints.some((c) => c.text.includes('PUBLIC_PUBLISH_POLICY')));
    assert.equal(supTriggerRec.activeConstraints.some((c) => c.text.includes('CSDN_OWN_DELETE_POLICY')), false);

    // 5. Defense-in-depth: if source event has deleted_at set directly, constraint is excluded even if status='active'
    const csdnDelEvId = seed.body.results[4].eventId;
    daemon.store.db.prepare('UPDATE events SET deleted_at = ? WHERE owner_id = ? AND event_id = ?')
      .run('2026-12-21T00:00:00.000Z', owner, csdnDelEvId);
    const afterSoftDel = listApplicableActiveConstraints(daemon.store, owner, {
      ownerId: owner, role: 'work-scoped-reader', workId: 'ws:csdn-ops',
    });
    assert.equal(afterSoftDel.some((c) => c.summary.includes('CSDN_OWN_DELETE_POLICY')), false);
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave 1 P0 #4: v4 migration and conflict-aware canonical tombstones prevent incomplete-ID resurrection AND false deletion on restore/Python reader', async () => {
  const dirs = [];
  const mk = (p) => { const d = tmpDir(p); dirs.push(d); return d; };
  const migDir = mk('kms-w1-v4-mig-');
  const liveDir = mk('kms-w1-p04-live-');
  const preArcDir = mk('kms-w1-p04-prearc-');
  const postArcDir = mk('kms-w1-p04-postarc-');
  const restoredDir = mk('kms-w1-p04-restored-');
  const incArcDir = mk('kms-w1-p04-incarc-');
  const tombFile = path.join(liveDir, 'latest-tombstones.jsonl');

  const owner = 'owner_w1_p04';
  const daemon = await startMemoryDaemon({ dataDir: liveDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });

  try {
    // --- Part A: SQLite v3 -> v4 migration & legacy null key_kind compatibility ---
    const raw = new DatabaseSync(path.join(migDir, 'memory.db'));
    raw.exec(`
      CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE owners (owner_id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
      CREATE TABLE events (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_id TEXT NOT NULL, source_event_id TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, body TEXT, content_hash TEXT NOT NULL, occurred_at TEXT NOT NULL, occurred_tz TEXT, recorded_at TEXT NOT NULL, seq INTEGER NOT NULL, deleted_at TEXT, metadata_json TEXT, is_directive INTEGER NOT NULL DEFAULT 0, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      CREATE TABLE event_context (event_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, conversation_id TEXT, turn_id TEXT, origin_scope TEXT, origin_message_id TEXT, work_id TEXT, task_id TEXT, parent_task_id TEXT, mission_id TEXT, node_id TEXT, attempt INTEGER, root_session_id TEXT, context_id TEXT, invocation_id TEXT, capture_role TEXT);
      CREATE TABLE constraints (constraint_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, source_event_id TEXT NOT NULL, origin_work_id TEXT, applies_to TEXT NOT NULL, action_key TEXT NOT NULL, polarity TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, seq INTEGER NOT NULL, occurred_at TEXT NOT NULL, recorded_at TEXT NOT NULL);
      CREATE TABLE memories (memory_id TEXT NOT NULL, revision INTEGER NOT NULL, owner_id TEXT NOT NULL, kind TEXT NOT NULL, subject_key TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL, applies_to TEXT NOT NULL, basis TEXT NOT NULL, status TEXT NOT NULL, generator_version TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT, recorded_at TEXT NOT NULL, recorded_to TEXT, seq INTEGER NOT NULL, source_event_ids_json TEXT NOT NULL, artifact_ids_json TEXT NOT NULL, metadata_json TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT, PRIMARY KEY (memory_id, revision));
      CREATE TABLE artifacts (artifact_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, digest TEXT NOT NULL, bytes INTEGER NOT NULL, media_type TEXT NOT NULL, filename TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL, recorded_at TEXT NOT NULL, deleted_at TEXT, sensitivity TEXT NOT NULL DEFAULT 'private', extensions_json TEXT, critical_extensions_json TEXT);
      CREATE TABLE tombstones (owner_id TEXT NOT NULL, key_hash TEXT NOT NULL, target_kind TEXT NOT NULL, target_id TEXT NOT NULL, operation_id TEXT, recorded_at TEXT NOT NULL, PRIMARY KEY (owner_id, key_hash));
      INSERT INTO owners VALUES ('o_mig', '2026-01-01T00:00:00Z');
      INSERT INTO tombstones VALUES ('o_mig', '${sha256Hex('o_mig|s1|legacy_ev')}', 'event', 'evt_legacy', 'op_leg', '2026-01-01T00:00:00Z');
      PRAGMA user_version = 3;
    `);
    raw.close();

    const migrated = new MemoryCoreStore(migDir);
    try {
      assert.equal(Number(migrated.db.prepare('PRAGMA user_version').get().user_version), 4);
      const cols = migrated.db.prepare('PRAGMA table_info(tombstones)').all().map((c) => c.name);
      assert.ok(cols.includes('key_kind'));
      assert.ok(cols.includes('origin_msg_hash'));
      assert.ok(cols.includes('turn_hash'));
      const [legReplay] = migrated.appendEvents('o_mig', 's1', [{
        sourceEventId: 'legacy_ev', kind: 'chat.user', actor: 'user',
        body: 'legacy deleted event', occurredAt: '2026-01-01T00:00:00Z',
      }]);
      assert.equal(legReplay.status, 'tombstoned', 'Legacy null key_kind tombstone must remain enforced');
    } finally {
      migrated.close();
    }

    // Unit check for computeEventTombstoneEntries & tombstoneRowMatchesCandidate
    const sampleEntries = computeEventTombstoneEntries({
      ownerId: owner, sourceId: 's1', sourceEventId: 'ev1', kind: 'chat.user', actor: 'user',
      body: 'secret', occurredAt: '2026-12-25T10:00:00.000Z', conversationId: 'conv_u',
      turnId: 't1', originMessageId: 'm1',
    });
    assert.deepEqual(sampleEntries.map((e) => e.keyKind), ['primary', 'canonical_msg', 'canonical_turn_body', 'canonical_utterance']);
    assert.equal(sampleEntries[0].originMsgHash, sha256Hex('m1'));
    assert.equal(sampleEntries[0].turnHash, sha256Hex('t1'));
    assert.equal(tombstoneRowMatchesCandidate({ key_kind: 'canonical_turn_body', origin_msg_hash: sha256Hex('m1'), turn_hash: sha256Hex('t1') }, { originMsgHash: null, turnHash: sha256Hex('t1') }), true);
    assert.equal(tombstoneRowMatchesCandidate({ key_kind: 'canonical_turn_body', origin_msg_hash: sha256Hex('m1'), turn_hash: sha256Hex('t1') }, { originMsgHash: sha256Hex('m2'), turnHash: sha256Hex('t1') }), false);
    assert.equal(tombstoneRowMatchesCandidate({ key_kind: 'canonical_utterance', origin_msg_hash: sha256Hex('m1'), turn_hash: sha256Hex('t1') }, { originMsgHash: sha256Hex('m2'), turnHash: sha256Hex('t2') }), false);
    assert.equal(tombstoneRowMatchesCandidate({ key_kind: 'canonical_utterance', origin_msg_hash: null, turn_hash: sha256Hex('t1') }, { originMsgHash: null, turnHash: sha256Hex('t2') }), false);

    // --- Part B: Cross-client incomplete IDs (ZERO resurrection) + Independent messages (ZERO false deletion) ---
    const store = daemon.store;
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sw').token;
    const codexTok = daemon.authStore.issueToken({ ownerId: owner, role: 'harness-client', sourceId: 'codex_local' }, 'cx').token;

    const [eSecret] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'inc:1', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload',
      occurredAt: '2026-12-25T10:00:00.000Z',
      context: { conversationId: 'conv_inc', turnId: 't1', originMessageId: 'm1', workId: 'main' },
    }]);

    // Independent messages with IDENTICAL body & IDENTICAL occurredAt:
    const [e1, e2, e3] = store.appendEvents(owner, 'kith_local', [
      {
        sourceEventId: 'dup:1', kind: 'chat.user', actor: 'user', body: '确认',
        occurredAt: '2026-12-25T10:00:00.000Z',
        context: { conversationId: 'conv_same', turnId: 't1', originMessageId: 'm1', workId: 'main' },
      },
      {
        sourceEventId: 'dup:2', kind: 'chat.user', actor: 'user', body: '确认',
        occurredAt: '2026-12-25T10:00:00.000Z',
        context: { conversationId: 'conv_same', turnId: 't2', originMessageId: 'm2', workId: 'main' },
      },
      {
        sourceEventId: 'dup:3', kind: 'chat.user', actor: 'user', body: '确认',
        occurredAt: '2026-12-25T10:00:00.000Z',
        context: { conversationId: 'conv_same', turnId: 't1', originMessageId: 'm3', workId: 'main' },
      },
    ]);
    assert.equal(e1.status, 'inserted');
    assert.equal(e2.status, 'inserted');
    assert.equal(e3.status, 'inserted');
    assert.equal(new Set([e1.eventId, e2.eventId, e3.eventId]).size, 3);

    // 3 distinct notes in same turn
    const [n1, n2, n3] = store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'note:1', kind: 'assistant_note', actor: 'assistant', body: '同轮笔记 A', occurredAt: '2026-12-25T11:00:00.000Z', context: { conversationId: 'conv_notes', turnId: 'tn1', originMessageId: 'nm1' } },
      { sourceEventId: 'note:2', kind: 'assistant_note', actor: 'assistant', body: '同轮笔记 B', occurredAt: '2026-12-25T11:00:00.000Z', context: { conversationId: 'conv_notes', turnId: 'tn1', originMessageId: 'nm2' } },
      { sourceEventId: 'note:3', kind: 'assistant_note', actor: 'assistant', body: '同轮笔记 C', occurredAt: '2026-12-25T11:00:00.000Z', context: { conversationId: 'conv_notes', turnId: 'tn1', originMessageId: 'nm3' } },
    ]);

    // findCanonicalDuplicateInTx must NEVER merge events with conflicting non-null turnId even with same originMessageId
    const conflictTurnDup = findCanonicalDuplicateInTx(store.db, owner, {
      sourceEventId: 'dup:conflict-turn', kind: 'chat.user', actor: 'user', body: '确认',
      occurredAt: '2026-12-25T10:00:00.000Z',
      context: { conversationId: 'conv_same', turnId: 't_other', originMessageId: 'm1' },
    });
    assert.equal(conflictTurnDup, undefined, 'Conflicting non-null turnId must NEVER merge');

    // Export pre-forget archive BEFORE forgetting eSecret, e1, n1
    await exportArchive(store, preArcDir);

    // Also create an archive containing an incomplete-ID mirror of eSecret (for Python reader anti-resurrection check)
    const incStore = new MemoryCoreStore(mk('kms-w1-inc-src-'));
    try {
      incStore.appendEvents(owner, 'codex_local', [{
        sourceEventId: 'cx:inc-old', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload',
        occurredAt: '2026-12-25T10:00:01.000Z',
        context: { conversationId: 'conv_inc', turnId: 't1', workId: 'main' },
      }]);
      await exportArchive(incStore, incArcDir);
    } finally {
      incStore.close();
    }

    // Forget eSecret, e1, and n1
    const fgSecret = store.forgetSource(owner, { targetKind: 'event', targetId: eSecret.eventId, operationId: 'op_fg_secret' });
    assert.deepEqual(fgSecret.affectedEventIds, [eSecret.eventId]);

    // Verify tombstones table stores zero plaintext and all 4 key_kinds for eSecret
    const secretTombRows = store.db.prepare(
      'SELECT key_kind, origin_msg_hash, turn_hash FROM tombstones WHERE owner_id = ? AND target_id = ?'
    ).all(owner, eSecret.eventId);
    assert.deepEqual(secretTombRows.map((r) => r.key_kind).sort(), ['canonical_msg', 'canonical_turn_body', 'canonical_utterance', 'primary']);
    for (const r of secretTombRows) {
      assert.equal(r.origin_msg_hash, sha256Hex('m1'));
      assert.equal(r.turn_hash, sha256Hex('t1'));
    }
    assert.equal(JSON.stringify(secretTombRows).includes('secret_incomplete_payload'), false);

    // Client 2 re-imports eSecret WITHOUT originMessageId and with 1s occurredAt skew -> TOMBSTONED (ZERO resurrection!)
    const [incReplay] = store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'cx:inc-replay', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload',
      occurredAt: '2026-12-25T10:00:01.000Z',
      context: { conversationId: 'conv_inc', turnId: 't1', workId: 'main' },
    }]);
    assert.equal(incReplay.status, 'tombstoned', 'Incomplete-ID replay lacking originMessageId MUST be tombstoned via canonical_turn_body');

    // Client 3 re-imports eSecret WITHOUT originMessageId AND WITHOUT turnId -> TOMBSTONED via canonical_utterance
    const [uttReplay] = store.appendEvents(owner, 'agy_local', [{
      sourceEventId: 'agy:inc-replay', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload',
      occurredAt: '2026-12-25T10:00:00.000Z',
      context: { conversationId: 'conv_inc', workId: 'main' },
    }]);
    assert.equal(uttReplay.status, 'tombstoned');

    // Forget e1 -> e2 and e3 MUST stay alive!
    const fgE1 = store.forgetSource(owner, { targetKind: 'event', targetId: e1.eventId, operationId: 'op_fg_e1' });
    assert.deepEqual(fgE1.affectedEventIds, [e1.eventId]);
    assert.equal(store.getEventById(owner, e2.eventId).deletedAt, null);
    assert.equal(store.getEventById(owner, e2.eventId).body, '确认');
    assert.equal(store.getEventById(owner, e3.eventId).deletedAt, null);
    assert.equal(store.getEventById(owner, e3.eventId).body, '确认');

    // Independent new message with same body & timestamp (different m4/t4) AND same turn t1 (different m5) insert cleanly!
    const [e4, e5] = store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'dup:4', kind: 'chat.user', actor: 'user', body: '确认', occurredAt: '2026-12-25T10:00:00.000Z', context: { conversationId: 'conv_same', turnId: 't4', originMessageId: 'm4', workId: 'main' } },
      { sourceEventId: 'dup:5', kind: 'chat.user', actor: 'user', body: '确认', occurredAt: '2026-12-25T10:00:00.000Z', context: { conversationId: 'conv_same', turnId: 't1', originMessageId: 'm5', workId: 'main' } },
    ]);
    assert.equal(e4.status, 'inserted');
    assert.equal(e5.status, 'inserted');

    // Forget n1 -> n2 and n3 stay alive and n4 inserts cleanly!
    const fgN1 = store.forgetSource(owner, { targetKind: 'event', targetId: n1.eventId, operationId: 'op_fg_n1' });
    assert.deepEqual(fgN1.affectedEventIds, [n1.eventId]);
    assert.equal(store.getEventById(owner, n2.eventId).deletedAt, null);
    assert.equal(store.getEventById(owner, n3.eventId).deletedAt, null);
    const [n4] = store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'note:4', kind: 'assistant_note', actor: 'assistant', body: '同轮笔记 D', occurredAt: '2026-12-25T11:00:00.000Z', context: { conversationId: 'conv_notes', turnId: 'tn1', originMessageId: 'nm4' } },
    ]);
    assert.equal(n4.status, 'inserted');

    // Verify /v1/sync/check-events uses conflict-aware tombstone matching!
    const chk = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', codexTok, {
      sourceId: 'codex_local',
      items: [
        // Incomplete-ID replay of eSecret -> tombstoned
        { sourceEventId: 'cx:chk:secret', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload', occurredAt: '2026-12-25T10:00:01.000Z', conversationId: 'conv_inc', turnId: 't1' },
        // Independent unsynced message with same body & timestamp as e1 -> missing (NOT tombstoned!)
        { sourceEventId: 'cx:chk:indep', kind: 'chat.user', actor: 'user', body: '确认', occurredAt: '2026-12-25T10:00:00.000Z', conversationId: 'conv_same', turnId: 't6', originMessageId: 'm6' },
        // Canonical mirror of live e2 -> present (NOT tombstoned!)
        { sourceEventId: 'cx:chk:e2', kind: 'chat.user', actor: 'user', body: '确认', occurredAt: '2026-12-25T10:00:00.000Z', conversationId: 'conv_same', turnId: 't2', originMessageId: 'm2' },
      ],
    });
    assert.equal(chk.status, 200);
    assert.deepEqual(chk.body.tombstoned, ['cx:chk:secret']);
    assert.deepEqual(chk.body.missing, ['cx:chk:indep']);
    assert.deepEqual(chk.body.present, ['cx:chk:e2']);

    // Export latest tombstone log + post-forget archive
    exportTombstoneLog(store, tombFile);
    await exportArchive(store, postArcDir);

    // Restore pre-forget archive + latest tombstones -> E1 & eSecret stay deleted, E2 & E3 & n2 & n3 stay ALIVE!
    importArchive(preArcDir, restoredDir, { tombstoneLogPath: tombFile });
    const restored = new MemoryCoreStore(restoredDir);
    try {
      assert.ok(restored.getEventById(owner, eSecret.eventId).deletedAt);
      assert.equal(restored.getEventById(owner, eSecret.eventId).body, null);
      assert.ok(restored.getEventById(owner, e1.eventId).deletedAt);
      assert.equal(restored.getEventById(owner, e1.eventId).body, null);
      assert.equal(restored.getEventById(owner, e2.eventId).deletedAt, null, 'E2 must NOT be falsely deleted on restore');
      assert.equal(restored.getEventById(owner, e2.eventId).body, '确认');
      assert.equal(restored.getEventById(owner, e3.eventId).deletedAt, null, 'E3 must NOT be falsely deleted on restore');
      assert.equal(restored.getEventById(owner, e3.eventId).body, '确认');
      assert.equal(restored.getEventById(owner, n2.eventId).deletedAt, null);
      assert.equal(restored.getEventById(owner, n3.eventId).deletedAt, null);
      // Restored DB also preserves key_kind/origin_msg_hash/turn_hash so incomplete-ID replay stays tombstoned!
      const [postRestInc] = restored.appendEvents(owner, 'codex_local', [{
        sourceEventId: 'cx:post-rest', kind: 'chat.user', actor: 'user', body: 'secret_incomplete_payload',
        occurredAt: '2026-12-25T10:00:05.000Z', context: { conversationId: 'conv_inc', turnId: 't1' },
      }]);
      assert.equal(postRestInc.status, 'tombstoned');
    } finally {
      restored.close();
    }

    // Python reference_reader.py verification:
    assert.equal(runPy(['verify', GOLDEN_V1, '--json']).ok, true, 'v1 golden archive must remain 100% compatible');
    assert.equal(runPy(['verify', postArcDir, '--json']).ok, true, 'post-forget archive with alive E2/E3 must verify cleanly');
    const pyPreTl = runPy(['timeline', preArcDir, '--tombstones', tombFile, '--json']);
    const pyPreIds = pyPreTl.items.map((it) => it.event_id);
    assert.equal(pyPreIds.includes(eSecret.eventId), false);
    assert.equal(pyPreIds.includes(e1.eventId), false);
    assert.equal(pyPreIds.includes(e2.eventId), true, 'Python reader must keep E2 alive');
    assert.equal(pyPreIds.includes(e3.eventId), true, 'Python reader must keep E3 alive');

    const pyPreQ = runPy(['query', preArcDir, '确认', '--tombstones', tombFile, '--json']);
    assert.deepEqual(pyPreQ.events.map((e) => e.event_id).sort(), [e2.eventId, e3.eventId].sort());

    const pyIncTl = runPy(['timeline', incArcDir, '--tombstones', tombFile, '--json']);
    assert.equal(pyIncTl.count, 0, 'Python reader must suppress incomplete-ID event lacking originMessageId via canonical_turn_body');

    // Also verify sibling cascade when one side lacks originMessageId (direct DB seed):
    const [sib1] = store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'sib:1', kind: 'chat.user', actor: 'user', body: 'sibling_cascade_secret',
      occurredAt: '2026-12-26T01:00:00.000Z',
      context: { conversationId: 'conv_sib', turnId: 'tsib', originMessageId: 'msib' },
    }]);
    const nowIso = new Date().toISOString();
    const sib2Seq = store.nextSeq(owner);
    store.db.prepare(
      `INSERT INTO events (event_id, owner_id, source_id, source_event_id, kind, actor, body, content_hash, occurred_at, recorded_at, seq, sensitivity)
       VALUES ('evt_sib_2', ?, 'codex_local', 'cx:sib:2', 'chat.user', 'user', 'sibling_cascade_secret', 'h_sib2', '2026-12-26T01:00:02.000Z', ?, ?, 'private')`
    ).run(owner, nowIso, sib2Seq);
    store.db.prepare(
      `INSERT INTO event_context (event_id, owner_id, conversation_id, turn_id, origin_message_id) VALUES ('evt_sib_2', ?, 'conv_sib', 'tsib', NULL)`
    ).run(owner);
    const fgSib = store.forgetSource(owner, { targetKind: 'event', targetId: sib1.eventId, operationId: 'op_fg_sib' });
    assert.deepEqual(fgSib.affectedEventIds.sort(), ['evt_sib_2', sib1.eventId].sort());
    assert.ok(store.getEventById(owner, 'evt_sib_2').deletedAt);

    // Silence unused variable lint
    assert.ok(syncTok);
  } finally {
    await daemon.stop();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('Wave 1 P0 #5 (server-side): /v1/sync/check-events enforces deduplicated MAX_CHECK_ITEMS = 500', async () => {
  const dir = tmpDir('kms-w1-p05-');
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  const owner = 'owner_w1_p05';
  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sw').token;
    daemon.store.appendEvents(owner, 'kith_local', [
      { sourceEventId: 'ev_0', kind: 'chat.user', actor: 'user', body: 'hello 0', occurredAt: '2026-12-25T00:00:00.000Z' },
      { sourceEventId: 'ev_299', kind: 'chat.user', actor: 'user', body: 'hello 299', occurredAt: '2026-12-25T00:01:00.000Z' },
    ]);

    // 300 overlapping IDs in sourceEventIds + 300 same items -> 200 (was false 400 when 300+300=600 > 500!)
    const ids300 = Array.from({ length: 300 }, (_, i) => `ev_${i}`);
    const items300 = ids300.map((id) => ({ sourceEventId: id }));
    const res300 = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', syncTok, {
      sourceId: 'kith_local', sourceEventIds: ids300, items: items300,
    });
    assert.equal(res300.status, 200);
    assert.deepEqual(res300.body.present.sort(), ['ev_0', 'ev_299']);
    assert.equal(res300.body.missing.length, 298);

    // 500 overlapping IDs in sourceEventIds + 500 same items -> 200
    const ids500 = Array.from({ length: 500 }, (_, i) => `ev_${i}`);
    const items500 = ids500.map((id) => ({ sourceEventId: id }));
    const res500 = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', syncTok, {
      sourceId: 'kith_local', sourceEventIds: ids500, items: items500,
    });
    assert.equal(res500.status, 200);
    assert.equal(res500.body.present.length + res500.body.missing.length + res500.body.tombstoned.length, 500);

    // 300 IDs + 201 DIFFERENT items -> 501 unique -> 400
    const diff201 = Array.from({ length: 201 }, (_, i) => ({ sourceEventId: `other_${i}` }));
    const res501Unique = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', syncTok, {
      sourceId: 'kith_local', sourceEventIds: ids300, items: diff201,
    });
    assert.equal(res501Unique.status, 400);

    // 501 items -> 400; 501 sourceEventIds -> 400
    const res501Items = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', syncTok, {
      sourceId: 'kith_local', items: Array.from({ length: 501 }, (_, i) => ({ sourceEventId: `x_${i}` })),
    });
    assert.equal(res501Items.status, 400);
    const res501Ids = await reqJson(daemon.url, 'POST', '/v1/sync/check-events', syncTok, {
      sourceId: 'kith_local', sourceEventIds: Array.from({ length: 501 }, (_, i) => `y_${i}`),
    });
    assert.equal(res501Ids.status, 400);
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave 1 P0 #2/#3 server readiness: MemoryGrant direct /mcp immediate 401 on revoke and strict multi-hop fork enforcement', async () => {
  const dir = tmpDir('kms-w1-p023-');
  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  const owner = 'owner_w1_p023';
  try {
    const syncTok = daemon.authStore.issueToken({ ownerId: owner, role: 'sync-writer', sourceId: 'kith_local' }, 'sw').token;
    daemon.store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'n:1', kind: 'chat.user', actor: 'user', body: 'NEST_READY_TOKEN',
      occurredAt: '2026-12-25T00:00:00.000Z', context: { workId: 'ws:nest' }, sensitivity: 'private',
    }]);

    // Open root context with maxDepth: 3
    const open = await reqJson(daemon.url, 'POST', '/v1/contexts/open', syncTok, {
      principalId: 'main_session', canWrite: false, canDelegate: true, maxDepth: 3,
      sensitivities: ['public', 'private'],
    });
    assert.equal(open.status, 201);
    const rootGrant = open.body.grant;

    // Fork A1 (canDelegate: false, maxDepth: 0)
    const aNoDel = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: rootGrant.grantId, principalId: 'task_a_nodel', compartment: 'ws:nest',
      canWrite: false, canDelegate: false, maxDepth: 0,
    });
    assert.equal(aNoDel.status, 201);

    // Fork from A1 (canDelegate: false) -> 403 GRANT_ESCALATION_DENIED (both static caller & grant caller)
    const f1Static = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: aNoDel.body.grant.grantId, principalId: 'task_b1', compartment: 'ws:nest',
    });
    assert.equal(f1Static.status, 403);
    assert.equal(f1Static.body.code, 'GRANT_ESCALATION_DENIED');

    const f1Grant = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', aNoDel.body.grant.token, {
      parentGrantId: aNoDel.body.grant.grantId, principalId: 'task_b1', compartment: 'ws:nest',
    });
    assert.equal(f1Grant.status, 403);
    assert.equal(f1Grant.body.code, 'GRANT_ESCALATION_DENIED');

    // Fork A2 (canDelegate: true, maxDepth: 2) -> Fork B from A2 succeeds with parentInvocationId = A2.invocationId, maxDepth = 1
    const aNest = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: rootGrant.grantId, principalId: 'task_a_nest', compartment: 'ws:nest',
      canWrite: false, canDelegate: true, maxDepth: 2,
    });
    assert.equal(aNest.status, 201);
    assert.equal(aNest.body.grant.maxDepth, 2);

    const bChild = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: aNest.body.grant.grantId, principalId: 'task_b_child', compartment: 'ws:nest',
      canWrite: false,
    });
    assert.equal(bChild.status, 201);
    assert.equal(bChild.body.invocation.parentInvocationId, aNest.body.invocation.invocationId);
    assert.equal(bChild.body.context.parentContextId, aNest.body.context.contextId);
    assert.equal(bChild.body.grant.parentGrantId, aNest.body.grant.grantId);
    assert.equal(bChild.body.grant.maxDepth, 1);

    // Fork C from B (maxDepth 1 -> 0), then fork D from C (maxDepth 0) -> 403 GRANT_ESCALATION_DENIED
    const cGrand = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: bChild.body.grant.grantId, principalId: 'task_c_grand', compartment: 'ws:nest',
      canWrite: false,
    });
    assert.equal(cGrand.status, 201);
    assert.equal(cGrand.body.grant.maxDepth, 0);
    assert.equal(cGrand.body.grant.canDelegate, false);

    const dDenied = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: cGrand.body.grant.grantId, principalId: 'task_d_denied', compartment: 'ws:nest',
    });
    assert.equal(dDenied.status, 403);
    assert.equal(dDenied.body.code, 'GRANT_ESCALATION_DENIED');

    // Direct /mcp call with Bearer kms_g_* works before revoke
    const bBefore = await mcpRpc(daemon.url, bChild.body.grant.token, 'tools/call', {
      name: 'memory_recall', arguments: { query: 'NEST_READY_TOKEN' },
    });
    assert.equal(bBefore.status, 200);
    assert.ok(JSON.parse(bBefore.body.result.content[0].text).items.some((i) => i.text.includes('NEST_READY_TOKEN')));

    // Revoke A2 -> immediate HTTP 401 GRANT_REVOKED on /mcp for A2, B, and C, and HTTP 403 GRANT_REVOKED on fork(parentGrantId=A2)
    const revA = await reqJson(daemon.url, 'POST', '/v1/grants/revoke', syncTok, { grantId: aNest.body.grant.grantId });
    assert.equal(revA.status, 200);

    for (const tok of [aNest.body.grant.token, bChild.body.grant.token, cGrand.body.grant.token]) {
      const mcpAfter = await mcpRpc(daemon.url, tok, 'tools/call', {
        name: 'memory_recall', arguments: { query: 'NEST_READY_TOKEN' },
      });
      assert.equal(mcpAfter.status, 401);
      assert.equal(mcpAfter.body.code, 'GRANT_REVOKED');
    }

    const forkRevoked = await reqJson(daemon.url, 'POST', '/v1/contexts/fork', syncTok, {
      parentGrantId: aNest.body.grant.grantId, principalId: 'task_after_revoke', compartment: 'ws:nest',
    });
    assert.equal(forkRevoked.status, 403);
    assert.equal(forkRevoked.body.code, 'GRANT_REVOKED');

    // Direct self-revoke of A1 also immediately returns 401 GRANT_REVOKED on /mcp
    const revA1 = await reqJson(daemon.url, 'POST', '/v1/grants/revoke', syncTok, { grantId: aNoDel.body.grant.grantId });
    assert.equal(revA1.status, 200);
    const a1After = await mcpRpc(daemon.url, aNoDel.body.grant.token, 'tools/list', {});
    assert.equal(a1After.status, 401);
    assert.equal(a1After.body.code, 'GRANT_REVOKED');

    // Ensure unused MemoryQueryEngine import check isn't needed; verify direct engine matches
    const q = new MemoryQueryEngine(daemon.store);
    assert.equal(q.recall({ query: 'NEST_READY_TOKEN' }, { ownerId: owner, role: 'work-scoped-reader', workId: 'ws:nest' }).items.length, 1);
  } finally {
    await daemon.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
