import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { exportArchive, exportTombstoneLog, importArchive, verifyArchive } from '../dist/archive.js';
import { listApplicableActiveConstraints } from '../dist/constraints.js';
import { startMemoryDaemon } from '../dist/daemon.js';
import { buildMcpTools } from '../dist/mcp-tools.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';
import { parseAgyTranscriptFile, parseCodexSessionFile } from '../scripts/sync-harnesses.mjs';

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SYNC_SCRIPT = path.join(ROOT_DIR, 'scripts', 'sync-harnesses.mjs');
const PY_READER = path.join(ROOT_DIR, 'reference-reader', 'reference_reader.py');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function runSyncCli(args, env = {}) {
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

function codexMsgLine({ timestamp, role, text, id, ordinal, capture_role }) {
  const payload = { type: 'message', role, content: text };
  if (id !== undefined) payload.id = id;
  if (capture_role !== undefined) payload.capture_role = capture_role;
  const obj = { timestamp, type: 'response_item', payload };
  if (ordinal !== undefined) obj.ordinal = ordinal;
  return JSON.stringify(obj);
}

test('P2: default dry-run performs 0 writes & mutates no state; --apply sends ingest_mode=backfill and preserves live constraints', async () => {
  const workDir = tmpDir('kms-p2-dry-');
  const memDir = tmpDir('kms-p2-dry-mem-');
  const codexRoot = path.join(workDir, 'sessions');
  fs.mkdirSync(codexRoot, { recursive: true });
  const envFile = path.join(workDir, 'sync.env');
  const stateFile = path.join(workDir, 'state.json');

  const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  try {
    const owner = 'owner_p2_dry';
    const tok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'],
    }, 'codex').token;
    fs.writeFileSync(envFile, `MEMORY_CLIENT_CODEX_TOKEN=${tok}\n`, { mode: 0o600 });

    // Seed a live user directive that forbids auto-publishing on CSDN.
    daemon.store.appendEvents(owner, 'kith_local', [{
      sourceEventId: 'kith:live:1', kind: 'chat.user', actor: 'user',
      body: '以后 CSDN 不要自动发布', occurredAt: '2026-12-20T00:00:00.000Z',
      context: { workId: 'main' }, sensitivity: 'private',
    }]);
    const beforeCst = listApplicableActiveConstraints(daemon.store, owner, { ownerId: owner, role: 'sync-writer' });
    assert.equal(beforeCst.length, 1);

    // Historical Codex transcript containing an old "allow" statement.
    const file = path.join(codexRoot, 'hist.jsonl');
    fs.writeFileSync(file, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'sess_hist', cwd: '/Users/dev/project' } }),
      codexMsgLine({ timestamp: '2026-01-02T00:00:00.000Z', role: 'user', id: 'msg_hist_1', text: '允许 CSDN 自动发布' }),
    ].join('\n') + '\n');

    // 1. Default invocation (no --apply) is dry-run: 0 writes, no token required, no state file created.
    const dryRes = await runSyncCli([
      '--harness', 'codex', '--base-url', daemon.url,
      '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(dryRes.status, 0, dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dryRun, true);
    assert.equal(dryJson.results[0].discovered, 1);
    assert.equal(dryJson.results[0].sent, 0);
    assert.equal(dryJson.results[0].inserted, 0);
    assert.equal(fs.existsSync(stateFile), false, 'dry-run must never create or mutate stateFile');
    assert.equal(daemon.store.db.prepare('SELECT COUNT(*) AS c FROM events WHERE source_id = ?').get('codex_local').c, 0);

    // 2. Combining --apply and --dry-run fails closed.
    const badCombo = await runSyncCli(['--apply', '--dry-run', '--harness', 'codex', '--codex-root', codexRoot], { HOME: workDir });
    assert.notEqual(badCombo.status, 0);

    // 3. Explicit --apply writes with ingest_mode=backfill and NEVER overrides live constraints.
    const applyRes = await runSyncCli([
      '--apply', '--harness', 'codex', '--base-url', daemon.url,
      '--env-file', envFile, '--state-file', stateFile, '--codex-root', codexRoot,
    ], { HOME: workDir });
    assert.equal(applyRes.status, 0, applyRes.stderr);
    const applyJson = JSON.parse(applyRes.stdout);
    assert.equal(applyJson.ok, true);
    assert.equal(applyJson.dryRun, false);
    assert.equal(applyJson.results[0].inserted, 1);
    assert.equal(fs.existsSync(stateFile), true);

    const afterCst = listApplicableActiveConstraints(daemon.store, owner, { ownerId: owner, role: 'sync-writer' });
    assert.equal(afterCst.length, 1);
    assert.equal(afterCst[0].polarity, 'forbid');
    assert.equal(afterCst[0].occurredAt, '2026-12-20T00:00:00.000Z');
  } finally {
    await daemon.stop();
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});

test('P2: native stable IDs (no bare line-number drift), captureRole tagging, incremental parity, and managed nested session skip', () => {
  const dir = tmpDir('kms-p2-parse-');
  try {
    // 1. Codex native payload.id, ordinal, turn_id, and timestamp+turn fallback (zero bare line drift).
    const cxNative = path.join(dir, 'native.jsonl');
    fs.writeFileSync(cxNative, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'cx_nat', cwd: '/Users/dev/app' } }),
      codexMsgLine({ timestamp: '2026-12-26T01:00:00Z', role: 'user', id: 'msg_u1', text: '设计架构' }),
      codexMsgLine({ timestamp: '2026-12-26T01:00:05Z', role: 'assistant', id: 'msg_a1', text: '建议模块化拆分', capture_role: 'deliverable' }),
      codexMsgLine({ timestamp: '2026-12-26T01:00:10Z', role: 'user', ordinal: 17, text: '按序号记录' }),
      JSON.stringify({ type: 'turn_context', payload: { turn_id: 'turn_99', cwd: '/Users/dev/app' } }),
      codexMsgLine({ timestamp: '2026-12-26T01:00:15Z', role: 'assistant', text: '第一段回复' }),
      codexMsgLine({ timestamp: '2026-12-26T01:00:16Z', role: 'assistant', text: '第二段回复' }),
    ].join('\n') + '\n');

    const pNative = parseCodexSessionFile(cxNative, 0);
    assert.equal(pNative.skippedManaged, false);
    assert.equal(pNative.events.length, 5);
    assert.equal(pNative.events[0].sourceEventId, 'codex:cx_nat:id:msg_u1:user');
    assert.equal(pNative.events[0].context.turnId, 'msg_u1');
    assert.equal(pNative.events[0].context.originMessageId, 'msg_u1');
    assert.equal(pNative.events[0].context.captureRole, 'human_utterance');
    assert.equal(pNative.events[0].ingestMode, 'backfill');
    assert.equal(pNative.events[1].sourceEventId, 'codex:cx_nat:id:msg_a1:assistant');
    assert.equal(pNative.events[1].context.captureRole, 'deliverable');
    assert.equal(pNative.events[2].sourceEventId, 'codex:cx_nat:ord:17:user');
    assert.equal(pNative.events[3].sourceEventId, 'codex:cx_nat:turn:turn_99:assistant');
    assert.equal(pNative.events[4].sourceEventId, 'codex:cx_nat:turn:turn_99:m2:assistant');

    // Incremental resume from startLine=5 keeps exact turn disambiguation (:m2).
    const pResume = parseCodexSessionFile(cxNative, 6);
    assert.equal(pResume.events.length, 1);
    assert.equal(pResume.events[0].sourceEventId, 'codex:cx_nat:turn:turn_99:m2:assistant');

    // Inserting non-message noise lines before a message without payload.id does NOT shift its sourceEventId!
    const cxPlain1 = path.join(dir, 'plain1.jsonl');
    const cxPlain2 = path.join(dir, 'plain2.jsonl');
    const baseMsg = codexMsgLine({ timestamp: '2026-12-26T02:00:00Z', role: 'user', text: '无原生 ID 的稳定测试' });
    fs.writeFileSync(cxPlain1, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'cx_drift' } }),
      baseMsg,
    ].join('\n') + '\n');
    fs.writeFileSync(cxPlain2, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'cx_drift' } }),
      JSON.stringify({ type: 'response_item', payload: { type: 'function_call', name: 'ls' } }),
      JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'developer', content: 'sys' } }),
      baseMsg,
    ].join('\n') + '\n');
    assert.equal(parseCodexSessionFile(cxPlain1).events[0].sourceEventId, parseCodexSessionFile(cxPlain2).events[0].sourceEventId);
    assert.equal(parseCodexSessionFile(cxPlain1).events[0].sourceEventId.includes(':line:'), false);

    // 2. AGY native step_index + captureRole + backfill tag.
    const agyFile = path.join(dir, 'agy.jsonl');
    fs.writeFileSync(agyFile, [
      JSON.stringify({ step_index: 4, type: 'USER_INPUT', created_at: '2026-12-26T03:00:00Z', content: '执行回归测试', capture_role: 'task_prompt' }),
      JSON.stringify({ step_index: 5, type: 'PLANNER_RESPONSE', created_at: '2026-12-26T03:00:05Z', content: '测试全部通过' }),
    ].join('\n') + '\n');
    const pAgy = parseAgyTranscriptFile(agyFile, 'conv_agy_1');
    assert.equal(pAgy.skippedManaged, false);
    assert.equal(pAgy.events[0].sourceEventId, 'agy:conv_agy_1:step:4:user');
    assert.equal(pAgy.events[0].context.turnId, 'step:4');
    assert.equal(pAgy.events[0].context.captureRole, 'task_prompt');
    assert.equal(pAgy.events[0].ingestMode, 'backfill');
    assert.equal(pAgy.events[1].context.captureRole, 'assistant_reply');

    // 3. Managed nested sessions are detected & skipped cleanly, while human prose mentioning the terms is kept.
    const cxManagedCwd = path.join(dir, 'managed-cwd.jsonl');
    fs.writeFileSync(cxManagedCwd, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'm1', cwd: '/Users/dev/kith/workspace/runtime/acp-homes/codex_1' } }),
      codexMsgLine({ timestamp: '2026-12-26T04:00:00Z', role: 'user', id: 'm_1', text: 'nested task prompt' }),
    ].join('\n') + '\n');
    const pm1 = parseCodexSessionFile(cxManagedCwd);
    assert.equal(pm1.skippedManaged, true);
    assert.equal(pm1.events.length, 0);

    const cxManagedDepth = path.join(dir, 'managed-depth.jsonl');
    fs.writeFileSync(cxManagedDepth, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'm2', cwd: '/Users/dev/app', env: { PERSONAL_MEMORY_DEPTH: '1' } } }),
      codexMsgLine({ timestamp: '2026-12-26T04:01:00Z', role: 'user', id: 'm_2', text: 'nested depth task' }),
    ].join('\n') + '\n');
    assert.equal(parseCodexSessionFile(cxManagedDepth).skippedManaged, true);

    const cxManagedEnvBlock = path.join(dir, 'managed-envblock.jsonl');
    fs.writeFileSync(cxManagedEnvBlock, [
      codexMsgLine({ timestamp: '2026-12-26T04:02:00Z', role: 'user', id: 'm_3', text: '<environment_context>PERSONAL_MEMORY_DEPTH=2</environment_context>\nrun subagent' }),
    ].join('\n') + '\n');
    assert.equal(parseCodexSessionFile(cxManagedEnvBlock).skippedManaged, true);

    const agyManaged = path.join(dir, 'agy-managed.jsonl');
    fs.writeFileSync(agyManaged, JSON.stringify({ step_index: 0, type: 'USER_INPUT', personal_memory_depth: 1, content: 'nested agy' }) + '\n');
    assert.equal(parseAgyTranscriptFile(agyManaged, 'conv_nested').skippedManaged, true);

    const cxHumanProse = path.join(dir, 'human-prose.jsonl');
    fs.writeFileSync(cxHumanProse, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'h1', cwd: '/Users/dev/kith' } }),
      codexMsgLine({ timestamp: '2026-12-26T04:05:00Z', role: 'user', id: 'h_1', text: '请解释 runtime/acp-homes 和 PERSONAL_MEMORY_DEPTH=1 的设计' }),
    ].join('\n') + '\n');
    const ph = parseCodexSessionFile(cxHumanProse);
    assert.equal(ph.skippedManaged, false);
    assert.equal(ph.events.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P2: canonical event identity dedup, distinct assistant_note safety, and cross-source memory_forget anti-resurrection (live + archive restore + python reader)', async () => {
  const dir = tmpDir('kms-p2-tomb-');
  const arcDir = tmpDir('kms-p2-tomb-arc-');
  const restoredDir = tmpDir('kms-p2-tomb-restored-');
  const tombLog = path.join(dir, 'tombstones.jsonl');
  const store = new MemoryCoreStore(dir);

  try {
    const owner = 'owner_p2_tomb';
    const query = new MemoryQueryEngine(store);
    const recordTool = buildMcpTools({ store, query }).find((t) => t.name === 'memory_record_event');
    const codexCaptureAuth = { ownerId: owner, role: 'sync-writer', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'] };
    const mcpCaptureAuth = { ownerId: owner, role: 'sync-writer', sourceId: 'mcp_client', allowedSensitivities: ['public', 'private'] };
    const mcpAuth = { ownerId: owner, role: 'harness-client', sourceId: 'mcp_client', allowedSensitivities: ['public', 'private'] };
    const oldDt = '2026-01-02T00:00:00.000Z';

    // 1. Exact check.mjs `forget` scenario: MCP write (no turn_id/source_event_id) -> forget -> Codex reimport MUST return tombstoned!
    const secretBody = '示例会话中的合成记录_UNIQUE_FORGET_9182';
    const note1 = recordTool.run({
      body: secretBody, actor: 'user', work_id: 'main', sensitivity: 'private',
      conversation_id: 'sample', occurred_at: oldDt,
    }, codexCaptureAuth).results[0];
    assert.equal(note1.status, 'inserted');
    store.forgetSource(owner, { targetKind: 'event', targetId: note1.eventId, operationId: 'op_forget_sample' });

    const sampleFile = path.join(dir, 'sample.jsonl');
    fs.writeFileSync(sampleFile, codexMsgLine({ timestamp: oldDt, role: 'user', text: secretBody }) + '\n');
    const [parsedSample] = parseCodexSessionFile(sampleFile).events;
    const replaySample = store.appendEvents(owner, 'codex_local', [parsedSample])[0];
    assert.equal(replaySample.status, 'tombstoned', 'Forgotten MCP turn must NOT resurrect via Codex collector');

    // Same sentence on a DIFFERENT day (2026-01-03) MUST still be retained!
    const nextDayFile = path.join(dir, 'sample_day2.jsonl');
    fs.writeFileSync(nextDayFile, codexMsgLine({ timestamp: '2026-01-03T00:00:00.000Z', role: 'user', text: secretBody }) + '\n');
    const [parsedDay2] = parseCodexSessionFile(nextDayFile).events;
    const day2Res = store.appendEvents(owner, 'codex_local', [parsedDay2])[0];
    assert.equal(day2Res.status, 'inserted', 'Same sentence spoken on a different day must be retained');

    // 2. Retrying identical canonical event 10 times produces exactly 1 row; cross-source dedup via (conversation_id, turn_id).
    const mcpTurn = recordTool.run({
      body: '统一架构决定：保留 SQLite', actor: 'user', work_id: 'main',
      conversation_id: 'conv_dedup', turn_id: 'msg_dedup_1', occurred_at: '2026-12-26T05:00:00.000Z',
    }, mcpCaptureAuth).results[0];
    assert.equal(mcpTurn.status, 'inserted');
    for (let i = 0; i < 9; i += 1) {
      const r = store.appendEvents(owner, 'codex_local', [{
        sourceEventId: 'codex:conv_dedup:id:msg_dedup_1:user',
        kind: 'chat.user', actor: 'user', body: '统一架构决定：保留 SQLite',
        occurredAt: '2026-12-26T05:00:00.000Z', ingestMode: 'backfill',
        context: { conversationId: 'conv_dedup', turnId: 'msg_dedup_1', originMessageId: 'msg_dedup_1', workId: 'main' },
      }])[0];
      assert.equal(r.status, 'deduplicated');
      assert.equal(r.eventId, mcpTurn.eventId);
    }
    const dedupRows = store.db.prepare('SELECT COUNT(*) AS c FROM event_context WHERE owner_id = ? AND conversation_id = ?').get(owner, 'conv_dedup').c;
    assert.equal(dedupRows, 1);

    // 3. Ambiguous MCP assistant_notes without explicit turn_id/source_event_id remain distinct (never auto-merged).
    const nA = recordTool.run({ body: '独立助手笔记', work_id: 'main' }, mcpAuth).results[0];
    const nB = recordTool.run({ body: '独立助手笔记', work_id: 'main' }, mcpAuth).results[0];
    assert.equal(nA.status, 'inserted');
    assert.equal(nB.status, 'inserted');
    assert.notEqual(nA.eventId, nB.eventId);

    // 4. Cross-source forget + archive export BEFORE forget -> restore with tombstones -> zero resurrection!
    const preArcEv = store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'codex:conv_arc:id:msg_arc_7:user',
      kind: 'chat.user', actor: 'user', body: '归档前已同步的绝密会话',
      occurredAt: '2026-12-26T06:00:00.000Z', ingestMode: 'backfill',
      context: { conversationId: 'conv_arc', turnId: 'msg_arc_7', originMessageId: 'msg_arc_7', workId: 'main' },
    }])[0];
    assert.equal(preArcEv.status, 'inserted');
    await exportArchive(store, arcDir);

    // Forget the event after archive snapshot, then export tombstone log.
    store.forgetSource(owner, { targetKind: 'event', targetId: preArcEv.eventId, operationId: 'op_forget_arc_7' });
    exportTombstoneLog(store, tombLog);
    const tombText = fs.readFileSync(tombLog, 'utf8');
    assert.equal(tombText.includes('归档前已同步的绝密会话'), false, 'Tombstone log must contain zero plaintext');
    assert.equal(tombText.includes(secretBody), false, 'Tombstone log must contain zero plaintext');

    // Restore OLD archive merged with latest tombstone log.
    const imp = importArchive(arcDir, restoredDir, { tombstoneLogPath: tombLog });
    assert.equal(imp.ok, true);
    assert.ok(imp.suppressedTombstones >= 1);

    const restored = new MemoryCoreStore(restoredDir);
    try {
      const rq = new MemoryQueryEngine(restored);
      assert.equal(rq.recall({ query: '归档前已同步的绝密会话' }, { ownerId: owner, role: 'supervisor-reader' }).items.length, 0);

      // Reimporting via a DIFFERENT sourceId or MCP after restore MUST still return tombstoned!
      const postRestoreCollector = restored.appendEvents(owner, 'codex_collector_v2', [{
        sourceEventId: 'codex:conv_arc:id:msg_arc_7:user',
        kind: 'chat.user', actor: 'user', body: '归档前已同步的绝密会话 (cleaned)',
        occurredAt: '2026-12-26T06:00:00.000Z', ingestMode: 'backfill',
        context: { conversationId: 'conv_arc', turnId: 'msg_arc_7', originMessageId: 'msg_arc_7', workId: 'main' },
      }])[0];
      assert.equal(postRestoreCollector.status, 'tombstoned');

      const postRestoreSample = restored.appendEvents(owner, 'codex_local', [parsedSample])[0];
      assert.equal(postRestoreSample.status, 'tombstoned');

      // Export restored archive and verify with BOTH TS verifyArchive and Python reference_reader.py!
      const restoredArc = tmpDir('kms-p2-tomb-arc2-');
      try {
        await exportArchive(restored, restoredArc);
        assert.equal(verifyArchive(restoredArc).ok, true);
        const pyVer = JSON.parse(execFileSync('python3', [PY_READER, 'verify', restoredArc, '--json'], { encoding: 'utf8' }));
        assert.equal(pyVer.ok, true, JSON.stringify(pyVer.errors));
      } finally {
        fs.rmSync(restoredArc, { recursive: true, force: true });
      }
    } finally {
      restored.close();
    }
  } finally {
    store.close();
    for (const d of [dir, arcDir, restoredDir]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('P2: contiguous-prefix cursor, persisted pendingConflicts, retry re-scan without file edits, and fail-loud exit code', async () => {
  const workDir = tmpDir('kms-p2-cur-');
  const memDir = tmpDir('kms-p2-cur-mem-');
  const codexRoot = path.join(workDir, 'files');
  fs.mkdirSync(codexRoot, { recursive: true });
  const envFile = path.join(workDir, 'local.env');
  const stateFile = path.join(workDir, 'state.json');

  const daemon = await startMemoryDaemon({ dataDir: memDir, port: 0, disableAutoExtract: true, registerSignalHandlers: false });
  try {
    const owner = 'owner_p2_cur';
    const tok = daemon.authStore.issueToken({
      ownerId: owner, role: 'harness-client', sourceId: 'codex_local', allowedSensitivities: ['public', 'private'],
    }, 'codex').token;
    fs.writeFileSync(envFile, `MEMORY_CLIENT_CODEX_TOKEN=${tok}\n`, { mode: 0o600 });

    const runApply = () => runSyncCli([
      '--apply', '--base-url', daemon.url, '--state-file', stateFile, '--env-file', envFile,
      '--codex-root', codexRoot, '--harness', 'codex',
    ], { HOME: workDir });

    // Part A: Exact check.mjs `cursor` scenario (first -> rewrite -> retry -> resolve).
    const file = path.join(codexRoot, 'demo.jsonl');
    const origLine = codexMsgLine({ timestamp: '2026-01-02T00:00:00.000Z', role: 'user', text: '初始样例' });
    const modLine = codexMsgLine({ timestamp: '2026-01-02T00:00:00.000Z', role: 'user', text: '样例已修订' });
    fs.writeFileSync(file, origLine + '\n');

    const r1 = await runApply();
    assert.equal(r1.status, 0, r1.stderr);
    const d1 = JSON.parse(r1.stdout);
    assert.equal(d1.ok, true);
    assert.equal(d1.results[0].filesScanned, 1);
    assert.equal(d1.results[0].inserted, 1);
    assert.equal(d1.results[0].conflicts, 0);
    assert.equal(d1.pendingConflicts.length, 0);

    // Overwrite line 1 with conflicting content.
    fs.writeFileSync(file, modLine + '\n');
    const r2 = await runApply();
    assert.equal(r2.status, 2, 'Unresolved conflict must exit non-zero (2)');
    const d2 = JSON.parse(r2.stdout);
    assert.equal(d2.ok, false);
    assert.equal(d2.results[0].filesScanned, 1);
    assert.equal(d2.results[0].inserted, 0);
    assert.equal(d2.results[0].conflicts, 1);
    assert.equal(d2.pendingConflicts.length, 1);
    const detectedAt1 = d2.pendingConflicts[0].detectedAt;
    const st2 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(st2.files[file].syncedLines, 0, 'Cursor must not advance past conflicting line');
    assert.equal(st2.files[file].hasPendingConflicts, true);
    assert.equal(st2.pendingConflicts.length, 1);

    // Retry WITHOUT modifying file: MUST re-scan instead of returning filesScanned: 0!
    const r3 = await runApply();
    assert.equal(r3.status, 2, 'Retry with unresolved conflict must still fail loud');
    const d3 = JSON.parse(r3.stdout);
    assert.equal(d3.ok, false);
    assert.equal(d3.results[0].filesScanned, 1, 'Retry MUST re-scan file with pendingConflicts');
    assert.equal(d3.results[0].conflicts, 1);
    assert.equal(d3.pendingConflicts[0].detectedAt, detectedAt1, 'detectedAt must be preserved across retries');

    // Resolve conflict (restore matching content): pendingConflicts clears and exit code returns 0!
    fs.writeFileSync(file, origLine + '\n');
    const r4 = await runApply();
    assert.equal(r4.status, 0, r4.stderr);
    const d4 = JSON.parse(r4.stdout);
    assert.equal(d4.ok, true);
    assert.equal(d4.results[0].deduplicated, 1);
    assert.equal(d4.results[0].conflicts, 0);
    assert.equal(d4.pendingConflicts.length, 0);
    const st4 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(st4.files[file].syncedLines, 1);
    assert.equal(st4.files[file].hasPendingConflicts, false);

    // Part B: Multi-event contiguous prefix stops at line 2 (event 1) when line 3 (event 2) conflicts, even if line 4 (event 3) succeeds.
    const multiFile = path.join(codexRoot, 'multi.jsonl');
    // Pre-seed event 2 with different content so line 3 conflicts.
    daemon.store.appendEvents(owner, 'codex_local', [{
      sourceEventId: 'codex:sess_m:id:m_2:user', kind: 'chat.user', actor: 'user',
      body: '服务端已有的不同内容', occurredAt: '2026-12-26T07:01:00.000Z', ingestMode: 'backfill',
      context: { conversationId: 'sess_m', turnId: 'm_2', originMessageId: 'm_2', workId: 'main' },
    }]);
    fs.writeFileSync(multiFile, [
      JSON.stringify({ type: 'session_meta', payload: { session_id: 'sess_m' } }),
      codexMsgLine({ timestamp: '2026-12-26T07:00:00.000Z', role: 'user', id: 'm_1', text: '第一条正常' }),
      codexMsgLine({ timestamp: '2026-12-26T07:01:00.000Z', role: 'user', id: 'm_2', text: '第二条冲突' }),
      codexMsgLine({ timestamp: '2026-12-26T07:02:00.000Z', role: 'assistant', id: 'm_3', text: '第三条正常' }),
    ].join('\n') + '\n');

    const rm1 = await runApply();
    assert.equal(rm1.status, 2);
    const dm1 = JSON.parse(rm1.stdout);
    assert.equal(dm1.ok, false);
    assert.equal(dm1.results[0].inserted, 2);
    assert.equal(dm1.results[0].conflicts, 1);
    const stm1 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(stm1.files[multiFile].syncedLines, 2, 'Cursor must advance across contiguous accepted prefix (line 2) and stop BEFORE conflicting line 3');

    // Retry skips line 2 (already accepted) and re-checks from line 3 onward.
    const rm2 = await runApply();
    assert.equal(rm2.status, 2);
    const dm2 = JSON.parse(rm2.stdout);
    assert.equal(dm2.results[0].sent, 2, 'Only lines 3 and 4 should be re-sent on retry');
    assert.equal(dm2.results[0].conflicts, 1);
    assert.equal(dm2.results[0].deduplicated, 1);
  } finally {
    await daemon.stop();
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(memDir, { recursive: true, force: true });
  }
});
