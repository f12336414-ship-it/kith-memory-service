#!/usr/bin/env node
// Zero-dependency incremental transcript sync for AGY and Codex -> kith-memory-service.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_BATCH = 50;
const BOILERPLATE_BLOCK_RE = /<(?:environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions|user_instructions)>[\s\S]*?<\/(?:environment_context|INSTRUCTIONS|permissions instructions|collaboration_mode|skills_instructions|user_instructions)>/gi;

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
  const stripped = raw.replace(BOILERPLATE_BLOCK_RE, '').trim();
  return stripped;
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
    const type = obj.type;
    if (type !== 'USER_INPUT' && type !== 'PLANNER_RESPONSE') {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    const text = type === 'USER_INPUT'
      ? cleanUserText(typeof obj.content === 'string' ? obj.content : (typeof obj.text === 'string' ? obj.text : ''))
      : (typeof obj.content === 'string' ? obj.content.trim() : '');
    if (!text) {
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }

    const role = type === 'USER_INPUT' ? 'user' : 'assistant';
    const stepIndex = Number.isInteger(obj.step_index) ? obj.step_index : i;
    const dupKey = `${stepIndex}:${role}`;
    const occ = seenStepRoles.get(dupKey) ?? 0;
    seenStepRoles.set(dupKey, occ + 1);
    if (i < startLine) continue;

    const occurredAt = typeof obj.created_at === 'string' && obj.created_at.trim()
      ? obj.created_at.trim()
      : fileMtimeIso;
    const suffix = occ === 0 ? '' : `:dup:${occ}`;

    events.push({
      sourceEventId: `agy:${convId}:step:${stepIndex}:${role}${suffix}`,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      context: { conversationId: convId, originScope: 'agy_local', workId: 'main' },
    });
    eventLines.push(i + 1);
    lastParsedLine = i + 1;
  }
  return { events, eventLines, totalLines, lastParsedLine };
}

export function parseCodexSessionFile(filePath, startLine = 0) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const events = [];
  const eventLines = [];
  const totalLines = lines.length > 0 && lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;
  let lastParsedLine = Math.min(startLine, totalLines);
  let sessionId = path.basename(filePath, '.jsonl');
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
    if (obj.type === 'session_meta' && obj.payload && typeof obj.payload === 'object') {
      const sid = obj.payload.session_id || obj.payload.id;
      if (typeof sid === 'string' && sid.trim()) sessionId = sid.trim();
      if (i >= startLine) lastParsedLine = i + 1;
      continue;
    }
    if (i < startLine) continue;
    if (obj.type !== 'response_item' || !obj.payload || typeof obj.payload !== 'object' || obj.payload.type !== 'message') {
      lastParsedLine = i + 1;
      continue;
    }
    const role = obj.payload.role;
    if (role !== 'user' && role !== 'assistant') {
      lastParsedLine = i + 1;
      continue;
    }

    const extracted = extractTextFromContent(obj.payload.content);
    const text = role === 'user' ? cleanUserText(extracted) : extracted;
    if (!text) {
      lastParsedLine = i + 1;
      continue;
    }

    const occurredAt = typeof obj.timestamp === 'string' && obj.timestamp.trim()
      ? obj.timestamp.trim()
      : fileMtimeIso;

    events.push({
      sourceEventId: `codex:${sessionId}:line:${i + 1}:${role}`,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      context: { conversationId: sessionId, originScope: 'codex_local', workId: 'main' },
    });
    eventLines.push(i + 1);
    lastParsedLine = i + 1;
  }
  return { events, eventLines, totalLines, lastParsedLine };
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
    body: JSON.stringify({ sourceId, events }),
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`sync/events HTTP ${res.status}: ${body.slice(0, 200)}`);
  }
  return res.json();
}

async function syncTarget({ harness, files, state, stateFile, dryRun, baseUrl, token, sourceId, maxEvents }) {
  const stateFiles = state.files;
  let discovered = 0;
  let sent = 0;
  let inserted = 0;
  let deduplicated = 0;
  let conflicts = 0;
  let tombstoned = 0;
  let missingArtifact = 0;
  let filesScanned = 0;

  for (const f of files) {
    if (maxEvents !== undefined && discovered >= maxEvents) break;
    const prev = stateFiles[f.path];
    const fHash = firstLineHash(f.path);
    if (
      prev && !prev.partial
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
    if (events.length > 0) {
      if (!token) throw new Error(`Missing token for ${harness}`);
      for (let i = 0; i < events.length; i += MAX_BATCH) {
        const batch = events.slice(i, i + MAX_BATCH);
        const r = await postBatch(baseUrl, token, sourceId, batch);
        sent += batch.length;
        for (const item of r.results ?? []) {
          if (item.status === 'inserted') inserted += 1;
          else if (item.status === 'deduplicated') deduplicated += 1;
          else if (item.status === 'conflict') conflicts += 1;
          else if (item.status === 'tombstoned') tombstoned += 1;
          else if (item.status === 'missing_artifact') missingArtifact += 1;
        }
      }
    }
    const hasTrailingIncomplete = parsed.lastParsedLine < parsed.totalLines;
    const syncedLines = truncated
      ? (eventLines.length > 0 ? eventLines[eventLines.length - 1] : startLine)
      : parsed.lastParsedLine;
    const partial = truncated || hasTrailingIncomplete;
    stateFiles[f.path] = { mtimeMs: f.mtimeMs, size: f.size, ino: f.ino, firstLineHash: fHash, syncedLines, partial };
    if (stateFile) writeJsonAtomic(stateFile, state);
    if (maxEvents !== undefined && discovered >= maxEvents) break;
  }
  return {
    harness, filesTotal: files.length, filesScanned, discovered, sent,
    inserted, deduplicated, conflicts, tombstoned, missingArtifact,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const harness = flagValue(args, '--harness') ?? 'all';
  if (!['agy', 'codex', 'all'].includes(harness)) {
    throw new Error('--harness must be one of: agy, codex, all');
  }
  const dryRun = args.includes('--dry-run');
  const baseUrl = flagValue(args, '--base-url') ?? 'http://127.0.0.1:3195';
  const defaultSyncEnv = path.join(os.homedir(), '.config', 'kith-memory', 'sync-clients.env');
  const defaultFallbackEnv = path.join(os.homedir(), '.config', 'kith-memory', 'clients.env');
  const envFile = flagValue(args, '--env-file') ?? (fs.existsSync(defaultSyncEnv) ? defaultSyncEnv : defaultFallbackEnv);
  const stateFile = flagValue(args, '--state-file') ?? path.join(os.homedir(), '.config', 'kith-memory', 'harness-sync-state.json');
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

  const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : { version: 1, files: {} };
  if (!state.files || typeof state.files !== 'object') state.files = {};

  const summary = { ok: true, dryRun, baseUrl, results: [] };
  if (harness === 'agy' || harness === 'all') {
    const agyFiles = collectAgyFiles(flagValue(args, '--agy-root') ?? path.join(os.homedir(), '.gemini', 'antigravity', 'brain'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_AGY_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'agy', files: agyFiles, state, stateFile,
      dryRun, baseUrl, token, sourceId: 'agy_local', maxEvents,
    }));
  }
  if (harness === 'codex' || harness === 'all') {
    const codexFiles = collectCodexFiles(flagValue(args, '--codex-root') ?? path.join(os.homedir(), '.codex', 'sessions'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_CODEX_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'codex', files: codexFiles, state, stateFile,
      dryRun, baseUrl, token, sourceId: 'codex_local', maxEvents,
    }));
  }
  if (!dryRun) writeJsonAtomic(stateFile, state);
  console.log(JSON.stringify(summary, null, 2));
}

const isCli = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isCli) {
  void main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  });
}
