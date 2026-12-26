#!/usr/bin/env node
// Zero-dependency incremental transcript sync for AGY and Codex -> kith-memory-service.
// Safe by default: runs in --dry-run preview mode unless --apply is explicitly passed.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_BATCH = 50;
const BOILERPLATE_BLOCK_RE = /<(?:environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions|user_instructions)>[\s\S]*?<\/(?:environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions|user_instructions)>/gi;
const ENV_CONTEXT_RE = /<environment_context>([\s\S]*?)<\/environment_context>/gi;
const MANAGED_ACP_HOME_RE = /(?:^|[\\/])runtime[\\/]acp-homes(?:[\\/]|$)/i;
const MANAGED_DEPTH_TEXT_RE = /\bPERSONAL_MEMORY_DEPTH\s*[:=]\s*([1-9]\d*)\b/;
const MANAGED_ORIGINATORS = new Set(['kith_acp', 'kith-acp', 'kith_managed', 'kith-managed']);
const VALID_CAPTURE_ROLES = new Set(['human_utterance', 'assistant_reply', 'task_prompt', 'work_trace', 'deliverable']);

function nonEmptyStr(v) {
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined;
}

function normalizeIso(raw, fallbackIso) {
  const s = nonEmptyStr(raw);
  if (!s) return fallbackIso;
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : s;
}

function normalizeCaptureRole(raw, role) {
  const s = nonEmptyStr(raw);
  if (s && VALID_CAPTURE_ROLES.has(s)) return s;
  return role === 'user' ? 'human_utterance' : 'assistant_reply';
}

function parsePositiveDepth(raw) {
  if (typeof raw === 'number') return Number.isFinite(raw) && raw > 0 ? Math.trunc(raw) : 0;
  if (typeof raw === 'string') {
    const n = Number.parseInt(raw.trim(), 10);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }
  return 0;
}

function detectManagedPath(value) {
  return typeof value === 'string' && MANAGED_ACP_HOME_RE.test(value);
}

export function detectManagedMarkerInObject(obj, filePath = '') {
  if (detectManagedPath(filePath)) return 'file_path_inside_managed_acp_home';
  if (!obj || typeof obj !== 'object') return null;

  const payload = obj.payload && typeof obj.payload === 'object' ? obj.payload : null;
  const metadata = obj.metadata && typeof obj.metadata === 'object' ? obj.metadata : null;
  const envObjs = [obj.env, payload?.env, metadata?.env].filter((e) => e && typeof e === 'object');

  for (const depthVal of [
    obj.personal_memory_depth, obj.PERSONAL_MEMORY_DEPTH,
    payload?.personal_memory_depth, payload?.PERSONAL_MEMORY_DEPTH,
    metadata?.personal_memory_depth, metadata?.PERSONAL_MEMORY_DEPTH,
    ...envObjs.map((e) => e.PERSONAL_MEMORY_DEPTH),
  ]) {
    if (parsePositiveDepth(depthVal) > 0) return 'personal_memory_depth_gt_0';
  }

  if (obj.managed_agent === true || payload?.managed_agent === true || metadata?.managed_agent === true) {
    return 'managed_agent_flag';
  }
  const originator = nonEmptyStr(payload?.originator ?? obj.originator ?? metadata?.originator)?.toLowerCase();
  if (originator && MANAGED_ORIGINATORS.has(originator)) return `managed_originator:${originator}`;

  const pathCandidates = [
    obj.cwd, obj.home, payload?.cwd, payload?.home, metadata?.cwd, metadata?.home,
    ...envObjs.map((e) => e.HOME),
    ...envObjs.map((e) => e.XDG_CONFIG_HOME),
  ];
  if (Array.isArray(payload?.runtime_workspace_roots)) {
    pathCandidates.push(...payload.runtime_workspace_roots);
  }
  for (const p of pathCandidates) {
    if (detectManagedPath(p)) return 'managed_acp_home_path';
  }
  return null;
}

function detectManagedInEnvContextText(rawText) {
  if (typeof rawText !== 'string' || !rawText.includes('<environment_context>')) return null;
  ENV_CONTEXT_RE.lastIndex = 0;
  let m;
  while ((m = ENV_CONTEXT_RE.exec(rawText)) !== null) {
    const block = m[1];
    if (MANAGED_DEPTH_TEXT_RE.test(block)) return 'env_context_personal_memory_depth';
    if (MANAGED_ACP_HOME_RE.test(block)) return 'env_context_managed_acp_home';
  }
  return null;
}

function loadEnvValue(filePath, key) {
  if (!fs.existsSync(filePath)) return undefined;
  for (const raw of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0 || line.slice(0, eq).trim() !== key) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      try { val = val.startsWith('"') ? JSON.parse(val) : val.slice(1, -1); }
      catch { val = val.slice(1, -1); }
    }
    return val || undefined;
  }
  return undefined;
}

function cleanUserText(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(BOILERPLATE_BLOCK_RE, '').trim();
}

function extractTextFromContent(content) {
  if (typeof content === 'string') return content.trim();
  if (!Array.isArray(content)) return '';
  const parts = [];
  for (const item of content) {
    if (typeof item === 'string') {
      parts.push(item);
    } else if (item && typeof item === 'object') {
      if (item.type === 'input_text' || item.type === 'output_text' || item.type === 'text') {
        if (typeof item.text === 'string' && item.text.trim()) parts.push(item.text);
      }
    }
  }
  return parts.join('\n').trim();
}

export function firstLineHash(filePath) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunks = [];
    const buf = Buffer.alloc(4096);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      const nl = buf.subarray(0, n).indexOf(0x0a);
      if (nl >= 0) {
        chunks.push(buf.subarray(0, nl));
        break;
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    const line = Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
    if (line.length === 0) return null;
    return createHash('sha256').update(line).digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

export function parseAgyTranscriptFile(filePath, convId, startLine = 0) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const events = [];
  const eventLines = [];
  const seenStepRoles = new Map();
  const totalLines = lines.length > 0 && lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;
  let lastParsedLine = Math.min(startLine, totalLines);
  let msgCount = 0;
  let sessionCwd;
  let skipReason = detectManagedPath(filePath) ? 'file_path_inside_managed_acp_home' : null;
  const fileMtimeIso = new Date(fs.statSync(filePath).mtimeMs).toISOString();

  for (let i = 0; i < totalLines; i += 1) {
    const line = lines[i].trim();
    if (!line) {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    let obj;
    try { obj = JSON.parse(line); }
    catch {
      if (i >= startLine && i === totalLines - 1) break;
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (!obj || typeof obj !== 'object') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (!sessionCwd) sessionCwd = nonEmptyStr(obj.cwd ?? obj.metadata?.cwd);
    if (!skipReason) skipReason = detectManagedMarkerInObject(obj);
    const rawContent = typeof obj.content === 'string' ? obj.content : (typeof obj.text === 'string' ? obj.text : '');
    if (!skipReason && rawContent) skipReason = detectManagedInEnvContextText(rawContent);
    if (skipReason) {
      return { events: [], eventLines: [], totalLines, lastParsedLine: totalLines, skippedManaged: true, skipReason, sessionCwd };
    }

    const type = obj.type;
    if (type !== 'USER_INPUT' && type !== 'PLANNER_RESPONSE') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    const text = type === 'USER_INPUT'
      ? cleanUserText(rawContent)
      : (typeof obj.content === 'string' ? obj.content.trim() : '');
    if (!text) {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    msgCount += 1;
    const role = type === 'USER_INPUT' ? 'user' : 'assistant';
    const occurredAt = nonEmptyStr(obj.created_at) ?? fileMtimeIso;
    const normTs = normalizeIso(occurredAt, fileMtimeIso);
    const nativeId = nonEmptyStr(obj.id) ?? nonEmptyStr(obj.step_id) ?? nonEmptyStr(obj.turn_id);
    const baseStep = Number.isInteger(obj.step_index)
      ? `step:${obj.step_index}`
      : (nativeId ? `id:${nativeId}` : `ts:${normTs}:m${msgCount}`);
    const dupKey = `${baseStep}:${role}`;
    const occ = seenStepRoles.get(dupKey) ?? 0;
    seenStepRoles.set(dupKey, occ + 1);
    if (i < startLine) continue;

    const suffix = occ === 0 ? '' : `:dup:${occ}`;
    const turnId = `${baseStep}${suffix}`;
    const captureRole = normalizeCaptureRole(obj.capture_role ?? obj.metadata?.capture_role, role);

    events.push({
      sourceEventId: `agy:${convId}:${baseStep}:${role}${suffix}`,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      ingestMode: 'backfill',
      context: {
        conversationId: convId,
        turnId,
        originMessageId: turnId,
        originScope: 'agy_local',
        workId: 'main',
        captureRole,
      },
    });
    eventLines.push(i + 1);
    lastParsedLine = i + 1;
  }
  return { events, eventLines, totalLines, lastParsedLine, skippedManaged: false, sessionCwd };
}

export function parseCodexSessionFile(filePath, startLine = 0) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const events = [];
  const eventLines = [];
  const totalLines = lines.length > 0 && lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;
  let lastParsedLine = Math.min(startLine, totalLines);
  let sessionId = path.basename(filePath, '.jsonl');
  let sessionCwd;
  let currentTurnId;
  let skipReason = detectManagedPath(filePath) ? 'file_path_inside_managed_acp_home' : null;
  const roleTurnCounts = { user: 0, assistant: 0 };
  const seenTurnRoles = new Map();
  const seenSourceIds = new Map();
  const fileMtimeIso = new Date(fs.statSync(filePath).mtimeMs).toISOString();

  for (let i = 0; i < totalLines; i += 1) {
    const line = lines[i].trim();
    if (!line) {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    let obj;
    try { obj = JSON.parse(line); }
    catch {
      if (i >= startLine && i === totalLines - 1) break;
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (!obj || typeof obj !== 'object') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (!skipReason) skipReason = detectManagedMarkerInObject(obj);
    if (skipReason) {
      return { events: [], eventLines: [], totalLines, lastParsedLine: totalLines, skippedManaged: true, skipReason, sessionCwd };
    }

    if (obj.type === 'session_meta' && obj.payload && typeof obj.payload === 'object') {
      const sid = nonEmptyStr(obj.payload.session_id) ?? nonEmptyStr(obj.payload.id);
      if (sid) sessionId = sid;
      if (!sessionCwd) {
        sessionCwd = nonEmptyStr(obj.payload.cwd)
          ?? (Array.isArray(obj.payload.runtime_workspace_roots) ? nonEmptyStr(obj.payload.runtime_workspace_roots[0]) : undefined);
      }
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (obj.type === 'turn_context' && obj.payload && typeof obj.payload === 'object') {
      const tid = nonEmptyStr(obj.payload.turn_id);
      if (tid) currentTurnId = tid;
      if (!sessionCwd) sessionCwd = nonEmptyStr(obj.payload.cwd);
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (obj.type === 'event_msg' && obj.payload && typeof obj.payload === 'object') {
      const tid = nonEmptyStr(obj.payload.turn_id);
      if (tid) currentTurnId = tid;
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (obj.type !== 'response_item' || !obj.payload || typeof obj.payload !== 'object' || obj.payload.type !== 'message') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    const role = obj.payload.role;
    if (role !== 'user' && role !== 'assistant') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    const extracted = extractTextFromContent(obj.payload.content);
    const envSkip = detectManagedInEnvContextText(extracted);
    if (envSkip) {
      return { events: [], eventLines: [], totalLines, lastParsedLine: totalLines, skippedManaged: true, skipReason: envSkip, sessionCwd };
    }
    const text = role === 'user' ? cleanUserText(extracted) : extracted;
    if (!text) {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    roleTurnCounts[role] += 1;
    const occurredAt = nonEmptyStr(obj.timestamp) ?? fileMtimeIso;
    const normTs = normalizeIso(occurredAt, fileMtimeIso);
    const nativeId = nonEmptyStr(obj.payload.id) ?? nonEmptyStr(obj.id) ?? nonEmptyStr(obj.payload.call_id);
    const explicitTurnId = nonEmptyStr(obj.payload.turn_id) ?? nonEmptyStr(obj.turn_id) ?? currentTurnId;

    let baseKey;
    let baseTurnId;
    let baseOriginMsgId;
    if (nativeId) {
      baseKey = `id:${nativeId}`;
      baseTurnId = nativeId;
      baseOriginMsgId = nativeId;
    } else if (Number.isInteger(obj.ordinal)) {
      baseKey = `ord:${obj.ordinal}`;
      baseTurnId = `ord:${obj.ordinal}`;
      baseOriginMsgId = `ord:${obj.ordinal}`;
    } else if (explicitTurnId) {
      const trKey = `${explicitTurnId}:${role}`;
      const trOcc = seenTurnRoles.get(trKey) ?? 0;
      seenTurnRoles.set(trKey, trOcc + 1);
      const trSuf = trOcc === 0 ? '' : `:m${trOcc + 1}`;
      baseKey = `turn:${explicitTurnId}${trSuf}`;
      baseTurnId = `${explicitTurnId}${trSuf}`;
    } else {
      const tIdx = roleTurnCounts[role];
      baseKey = `ts:${normTs}:t${tIdx}`;
      baseTurnId = `ts:${normTs}:t${tIdx}`;
    }

    const rawSourceEventId = `codex:${sessionId}:${baseKey}:${role}`;
    const occ = seenSourceIds.get(rawSourceEventId) ?? 0;
    seenSourceIds.set(rawSourceEventId, occ + 1);
    if (i < startLine) continue;

    const dupSuffix = occ === 0 ? '' : `:dup:${occ}`;
    const sourceEventId = `${rawSourceEventId}${dupSuffix}`;
    const turnId = `${baseTurnId}${dupSuffix}`;
    const originMessageId = baseOriginMsgId ? `${baseOriginMsgId}${dupSuffix}` : undefined;
    const captureRole = normalizeCaptureRole(obj.payload.capture_role ?? obj.capture_role ?? obj.metadata?.capture_role, role);

    events.push({
      sourceEventId,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      ingestMode: 'backfill',
      context: {
        conversationId: sessionId,
        turnId,
        ...(originMessageId ? { originMessageId } : {}),
        originScope: 'codex_local',
        workId: 'main',
        captureRole,
      },
    });
    eventLines.push(i + 1);
    lastParsedLine = i + 1;
  }
  return { events, eventLines, totalLines, lastParsedLine, skippedManaged: false, sessionCwd };
}

function collectAgyFiles(agyRoot, sinceMs) {
  if (!fs.existsSync(agyRoot)) return [];
  const out = [];
  for (const entry of fs.readdirSync(agyRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const p = path.join(agyRoot, entry.name, '.system_generated', 'logs', 'transcript.jsonl');
    if (!fs.existsSync(p)) continue;
    const st = fs.statSync(p);
    if (sinceMs && st.mtimeMs < sinceMs) continue;
    out.push({ path: p, convId: entry.name, mtimeMs: st.mtimeMs, size: st.size, ino: st.ino });
  }
  return out.sort((a, b) => a.mtimeMs - b.mtimeMs);
}

function collectCodexFiles(codexRoot, sinceMs) {
  if (!fs.existsSync(codexRoot)) return [];
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(p);
      else if (entry.isFile() && entry.name.endsWith('.jsonl')) {
        const st = fs.statSync(p);
        if (sinceMs && st.mtimeMs < sinceMs) continue;
        out.push({ path: p, mtimeMs: st.mtimeMs, size: st.size, ino: st.ino });
      }
    }
  };
  walk(codexRoot);
  return out.sort((a, b) => a.mtimeMs - b.mtimeMs);
}

function flagValue(args, name) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

function writeJsonAtomic(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, filePath);
  fs.chmodSync(filePath, 0o600);
}

async function postBatch(baseUrl, token, sourceId, events) {
  const res = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/sync/events`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ sourceId, ingest_mode: 'backfill', events }),
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`sync/events HTTP ${res.status}: ${body.slice(0, 200)}`);
  }
  return res.json();
}

function replacePendingConflictsForFile(state, filePath, freshConflicts) {
  const prevByEventId = new Map();
  const kept = [];
  for (const item of state.pendingConflicts) {
    if (item.file === filePath) prevByEventId.set(item.sourceEventId, item);
    else kept.push(item);
  }
  for (const next of freshConflicts) {
    const prev = prevByEventId.get(next.sourceEventId);
    kept.push(prev ? { ...next, detectedAt: prev.detectedAt } : next);
  }
  state.pendingConflicts = kept;
}

async function syncTarget({ harness, files, state, stateFile, dryRun, baseUrl, token, sourceId, maxEvents, projectFilter }) {
  const stateFiles = state.files;
  let discovered = 0;
  let sent = 0;
  let inserted = 0;
  let deduplicated = 0;
  let conflicts = 0;
  let tombstoned = 0;
  let missingArtifact = 0;
  let errors = 0;
  let filesScanned = 0;
  let skippedManagedSessions = 0;

  for (const f of files) {
    if (maxEvents !== undefined && discovered >= maxEvents) break;
    const prev = stateFiles[f.path];
    const fileHasPending = state.pendingConflicts.some((c) => c.file === f.path);
    const fHash = firstLineHash(f.path);
    if (
      prev && !prev.partial && !prev.hasPendingConflicts && !fileHasPending
      && prev.mtimeMs === f.mtimeMs
      && prev.size === f.size
      && prev.ino === f.ino
      && prev.firstLineHash === fHash
    ) continue;

    const rotated = !prev || prev.size > f.size || prev.ino !== f.ino || prev.firstLineHash !== fHash;
    const startLine = rotated ? 0 : (prev.syncedLines ?? 0);
    const parsed = harness === 'agy'
      ? parseAgyTranscriptFile(f.path, f.convId, startLine)
      : parseCodexSessionFile(f.path, startLine);

    if (projectFilter) {
      const needle = projectFilter.toLowerCase();
      const hay = `${parsed.sessionCwd ?? ''} ${f.path}`.toLowerCase();
      if (!hay.includes(needle)) continue;
    }

    if (parsed.skippedManaged) {
      skippedManagedSessions += 1;
      if (!dryRun) {
        replacePendingConflictsForFile(state, f.path, []);
        stateFiles[f.path] = {
          mtimeMs: f.mtimeMs, size: f.size, ino: f.ino, firstLineHash: fHash,
          syncedLines: parsed.totalLines, partial: false, hasPendingConflicts: false, skippedManaged: true,
        };
        if (stateFile) writeJsonAtomic(stateFile, state);
      }
      continue;
    }

    filesScanned += 1;
    let events = parsed.events;
    let eventLines = parsed.eventLines;
    let truncated = false;
    if (maxEvents !== undefined) {
      const remaining = Math.max(0, maxEvents - discovered);
      if (events.length > remaining) {
        events = events.slice(0, remaining);
        eventLines = eventLines.slice(0, remaining);
        truncated = true;
      }
    }
    discovered += events.length;
    if (dryRun) {
      if (maxEvents !== undefined && discovered >= maxEvents) break;
      continue;
    }

    let contiguousLine = startLine;
    let prefixBroken = false;
    const fileNewConflicts = [];
    const nowIso = new Date().toISOString();

    if (events.length > 0) {
      if (!token) throw new Error(`Missing token for ${harness}`);
      for (let i = 0; i < events.length; i += MAX_BATCH) {
        if (prefixBroken) break;
        const batch = events.slice(i, i + MAX_BATCH);
        const batchLines = eventLines.slice(i, i + MAX_BATCH);
        let r;
        try {
          r = await postBatch(baseUrl, token, sourceId, batch);
        } catch (err) {
          errors += 1;
          prefixBroken = true;
          fileNewConflicts.push({
            harness,
            file: f.path,
            sourceEventId: batch[0].sourceEventId,
            line: batchLines[0],
            status: 'error',
            reason: err instanceof Error ? err.message : String(err),
            detectedAt: nowIso,
          });
          break;
        }
        sent += batch.length;
        const resultRows = Array.isArray(r.results) ? r.results : [];
        for (let k = 0; k < batch.length; k += 1) {
          const reqEv = batch[k];
          const item = resultRows[k]?.sourceEventId === reqEv.sourceEventId
            ? resultRows[k]
            : resultRows.find((row) => row?.sourceEventId === reqEv.sourceEventId);
          const status = item?.status;
          if (status === 'inserted' || status === 'deduplicated' || status === 'tombstoned') {
            if (status === 'inserted') inserted += 1;
            else if (status === 'deduplicated') deduplicated += 1;
            else tombstoned += 1;
            if (!prefixBroken) contiguousLine = batchLines[k];
          } else if (status === 'conflict') {
            conflicts += 1;
            prefixBroken = true;
            fileNewConflicts.push({
              harness,
              file: f.path,
              sourceEventId: reqEv.sourceEventId,
              line: batchLines[k],
              status: 'conflict',
              reason: item?.error ?? 'Same source_event_id with different content',
              detectedAt: nowIso,
            });
          } else if (status === 'missing_artifact') {
            missingArtifact += 1;
            prefixBroken = true;
            fileNewConflicts.push({
              harness,
              file: f.path,
              sourceEventId: reqEv.sourceEventId,
              line: batchLines[k],
              status: 'missing_artifact',
              reason: item?.error ?? 'Referenced artifact missing',
              detectedAt: nowIso,
            });
          } else {
            errors += 1;
            prefixBroken = true;
            fileNewConflicts.push({
              harness,
              file: f.path,
              sourceEventId: reqEv.sourceEventId,
              line: batchLines[k],
              status: 'missing_receipt',
              reason: item?.error ?? 'Missing or invalid server acknowledgement',
              detectedAt: nowIso,
            });
          }
        }
      }
    }

    replacePendingConflictsForFile(state, f.path, fileNewConflicts);
    const hasTrailingIncomplete = parsed.lastParsedLine < parsed.totalLines;
    const syncedLines = prefixBroken
      ? contiguousLine
      : (truncated
        ? (eventLines.length > 0 ? eventLines[eventLines.length - 1] : startLine)
        : parsed.lastParsedLine);
    const hasPendingConflicts = fileNewConflicts.length > 0;
    const partial = prefixBroken || truncated || hasTrailingIncomplete || hasPendingConflicts;
    stateFiles[f.path] = {
      mtimeMs: f.mtimeMs, size: f.size, ino: f.ino, firstLineHash: fHash,
      syncedLines, partial, hasPendingConflicts,
    };
    if (stateFile) writeJsonAtomic(stateFile, state);
    if (maxEvents !== undefined && discovered >= maxEvents) break;
  }

  return {
    harness, filesTotal: files.length, filesScanned, skippedManagedSessions, discovered, sent,
    inserted, deduplicated, conflicts, tombstoned, missingArtifact, errors,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const harness = flagValue(args, '--harness') ?? 'all';
  if (!['agy', 'codex', 'all'].includes(harness)) {
    throw new Error('--harness must be one of: agy, codex, all');
  }
  const apply = args.includes('--apply');
  const explicitDryRun = args.includes('--dry-run');
  if (apply && explicitDryRun) {
    throw new Error('Cannot combine --apply and --dry-run');
  }
  const dryRun = !apply;
  const baseUrl = flagValue(args, '--base-url') ?? 'http://127.0.0.1:3195';
  const defaultSyncEnv = path.join(os.homedir(), '.config', 'kith-memory', 'sync-clients.env');
  const defaultFallbackEnv = path.join(os.homedir(), '.config', 'kith-memory', 'clients.env');
  const envFile = flagValue(args, '--env-file') ?? (fs.existsSync(defaultSyncEnv) ? defaultSyncEnv : defaultFallbackEnv);
  const stateFile = flagValue(args, '--state-file') ?? path.join(os.homedir(), '.config', 'kith-memory', 'harness-sync-state.json');
  const projectFilter = flagValue(args, '--project');
  const sinceDaysRaw = flagValue(args, '--since-days');
  const sinceDays = sinceDaysRaw !== undefined ? Number(sinceDaysRaw) : undefined;
  const sinceMs = Number.isFinite(sinceDays) && sinceDays > 0 ? Date.now() - sinceDays * 86_400_000 : undefined;
  const limitRaw = flagValue(args, '--limit');
  let maxEvents;
  if (limitRaw !== undefined) {
    const parsedLimit = Number(limitRaw);
    if (!Number.isInteger(parsedLimit) || parsedLimit <= 0) {
      throw new Error('--limit must be a positive integer');
    }
    maxEvents = parsedLimit;
  }

  const state = fs.existsSync(stateFile)
    ? JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    : { version: 2, files: {}, pendingConflicts: [] };
  state.version = 2;
  if (!state.files || typeof state.files !== 'object') state.files = {};
  if (!Array.isArray(state.pendingConflicts)) state.pendingConflicts = [];

  const summary = { ok: true, dryRun, baseUrl, pendingConflicts: [], results: [] };
  if (harness === 'agy' || harness === 'all') {
    const agyFiles = collectAgyFiles(flagValue(args, '--agy-root') ?? path.join(os.homedir(), '.gemini', 'antigravity', 'brain'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_AGY_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'agy', files: agyFiles, state, stateFile,
      dryRun, baseUrl, token, sourceId: 'agy_local', maxEvents, projectFilter,
    }));
  }
  if (harness === 'codex' || harness === 'all') {
    const codexFiles = collectCodexFiles(flagValue(args, '--codex-root') ?? path.join(os.homedir(), '.codex', 'sessions'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_CODEX_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'codex', files: codexFiles, state, stateFile,
      dryRun, baseUrl, token, sourceId: 'codex_local', maxEvents, projectFilter,
    }));
  }
  if (!dryRun) writeJsonAtomic(stateFile, state);

  const activePending = state.pendingConflicts.filter((c) => harness === 'all' || c.harness === harness);
  const totalConflicts = summary.results.reduce((s, r) => s + r.conflicts, 0);
  const totalMissingArt = summary.results.reduce((s, r) => s + r.missingArtifact, 0);
  const totalErrors = summary.results.reduce((s, r) => s + r.errors, 0);
  summary.pendingConflicts = activePending;
  summary.ok = dryRun ? true : (totalConflicts === 0 && totalMissingArt === 0 && totalErrors === 0 && activePending.length === 0);

  console.log(JSON.stringify(summary, null, 2));
  if (!summary.ok) process.exitCode = 2;
}

const isCli = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isCli) {
  void main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  });
}
