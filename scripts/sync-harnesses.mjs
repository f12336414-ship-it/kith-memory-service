#!/usr/bin/env node
// Zero-dependency incremental transcript sync for AGY and Codex -> kith-memory-service.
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

export function parseAgyTranscriptFile(filePath, convId, startLine = 0) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const events = [];
  const totalLines = lines.length > 0 && lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;

  for (let i = startLine; i < totalLines; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    let obj;
    try { obj = JSON.parse(line); }
    catch { continue; }
    if (!obj || typeof obj !== 'object') continue;
    const type = obj.type;
    if (type !== 'USER_INPUT' && type !== 'PLANNER_RESPONSE') continue;

    const text = type === 'USER_INPUT'
      ? cleanUserText(typeof obj.content === 'string' ? obj.content : (typeof obj.text === 'string' ? obj.text : ''))
      : (typeof obj.content === 'string' ? obj.content.trim() : '');
    if (!text) continue;

    const role = type === 'USER_INPUT' ? 'user' : 'assistant';
    const stepIndex = Number.isInteger(obj.step_index) ? obj.step_index : i;
    const occurredAt = typeof obj.created_at === 'string' && obj.created_at.trim()
      ? obj.created_at.trim()
      : new Date(fs.statSync(filePath).mtimeMs).toISOString();

    events.push({
      sourceEventId: `agy:${convId}:step:${stepIndex}:${role}`,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      context: { conversationId: convId, originScope: 'agy_local', workId: 'main' },
    });
  }
  return { events, totalLines };
}

export function parseCodexSessionFile(filePath, startLine = 0) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const events = [];
  const totalLines = lines.length > 0 && lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;
  let sessionId = path.basename(filePath, '.jsonl');

  for (let i = 0; i < totalLines; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    let obj;
    try { obj = JSON.parse(line); }
    catch { continue; }
    if (!obj || typeof obj !== 'object') continue;
    if (obj.type === 'session_meta' && obj.payload && typeof obj.payload === 'object') {
      const sid = obj.payload.session_id || obj.payload.id;
      if (typeof sid === 'string' && sid.trim()) sessionId = sid.trim();
      continue;
    }
    if (i < startLine) continue;
    if (obj.type !== 'response_item' || !obj.payload || typeof obj.payload !== 'object') continue;
    if (obj.payload.type !== 'message') continue;
    const role = obj.payload.role;
    if (role !== 'user' && role !== 'assistant') continue;

    const extracted = extractTextFromContent(obj.payload.content);
    const text = role === 'user' ? cleanUserText(extracted) : extracted;
    if (!text) continue;

    const occurredAt = typeof obj.timestamp === 'string' && obj.timestamp.trim()
      ? obj.timestamp.trim()
      : new Date(fs.statSync(filePath).mtimeMs).toISOString();

    events.push({
      sourceEventId: `codex:${sessionId}:line:${i + 1}:${role}`,
      kind: role === 'user' ? 'chat.user' : 'chat.assistant',
      actor: role,
      body: text,
      occurredAt,
      sensitivity: 'private',
      context: { conversationId: sessionId, originScope: 'codex_local', workId: 'main' },
    });
  }
  return { events, totalLines };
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
    out.push({ path: p, convId: entry.name, mtimeMs: st.mtimeMs, size: st.size });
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
        out.push({ path: p, mtimeMs: st.mtimeMs, size: st.size });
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

async function syncTarget({ harness, files, stateFiles, dryRun, baseUrl, token, sourceId, maxEvents }) {
  let discovered = 0;
  let sent = 0;
  let inserted = 0;
  let deduplicated = 0;
  let filesScanned = 0;

  for (const f of files) {
    const prev = stateFiles[f.path];
    if (prev && prev.mtimeMs === f.mtimeMs && prev.size === f.size) continue;
    const startLine = prev && prev.size <= f.size ? (prev.syncedLines ?? 0) : 0;
    const parsed = harness === 'agy'
      ? parseAgyTranscriptFile(f.path, f.convId, startLine)
      : parseCodexSessionFile(f.path, startLine);
    filesScanned += 1;
    let events = parsed.events;
    if (maxEvents !== undefined) {
      const remaining = Math.max(0, maxEvents - discovered);
      events = events.slice(0, remaining);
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
        }
      }
    }
    stateFiles[f.path] = { mtimeMs: f.mtimeMs, size: f.size, syncedLines: parsed.totalLines };
    if (maxEvents !== undefined && discovered >= maxEvents) break;
  }
  return { harness, filesTotal: files.length, filesScanned, discovered, sent, inserted, deduplicated };
}

async function main() {
  const args = process.argv.slice(2);
  const harness = flagValue(args, '--harness') ?? 'all';
  if (!['agy', 'codex', 'all'].includes(harness)) {
    throw new Error('--harness must be one of: agy, codex, all');
  }
  const dryRun = args.includes('--dry-run');
  const baseUrl = flagValue(args, '--base-url') ?? 'http://127.0.0.1:3195';
  const envFile = flagValue(args, '--env-file') ?? path.join(os.homedir(), '.config', 'kith-memory', 'clients.env');
  const stateFile = flagValue(args, '--state-file') ?? path.join(os.homedir(), '.config', 'kith-memory', 'harness-sync-state.json');
  const sinceDaysRaw = flagValue(args, '--since-days');
  const sinceDays = sinceDaysRaw !== undefined ? Number(sinceDaysRaw) : undefined;
  const sinceMs = Number.isFinite(sinceDays) && sinceDays > 0 ? Date.now() - sinceDays * 86_400_000 : undefined;
  const limitRaw = flagValue(args, '--limit');
  const maxEvents = limitRaw !== undefined && Number.isFinite(Number(limitRaw)) ? Math.max(1, Math.trunc(Number(limitRaw))) : undefined;

  const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : { version: 1, files: {} };
  if (!state.files || typeof state.files !== 'object') state.files = {};

  const summary = { ok: true, dryRun, baseUrl, results: [] };
  if (harness === 'agy' || harness === 'all') {
    const agyFiles = collectAgyFiles(path.join(os.homedir(), '.gemini', 'antigravity', 'brain'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_AGY_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'agy', files: agyFiles, stateFiles: state.files,
      dryRun, baseUrl, token, sourceId: 'agy_local', maxEvents,
    }));
  }
  if (harness === 'codex' || harness === 'all') {
    const codexFiles = collectCodexFiles(path.join(os.homedir(), '.codex', 'sessions'), sinceMs);
    const token = dryRun ? undefined : loadEnvValue(envFile, 'MEMORY_CLIENT_CODEX_TOKEN');
    summary.results.push(await syncTarget({
      harness: 'codex', files: codexFiles, stateFiles: state.files,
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
