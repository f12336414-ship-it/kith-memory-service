import { timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import type { AuthStore } from './auth-store.js';
import { listApplicableActiveConstraints } from './constraints.js';
import { handleDelegationRoute } from './delegation-routes.js';
import { DelegationStore } from './delegation-store.js';
import { GRANT_TOKEN_PREFIX } from './delegation-types.js';
import type { MemoryJobWorker } from './job-worker.js';
import { handleMcpRequest } from './mcp-handler.js';
import { buildMcpTools } from './mcp-tools.js';
import { assertSyncEventsCaptureAuthority } from './provenance-policy.js';
import type { MemoryQueryEngine } from './query.js';
import { type CognitionHealthStatus, handleAuxiliaryRoute, readJsonBody, sendJson } from './server-routes.js';
import { parseIngestMode, parseIntParam, validateSyncEvent } from './server-sync.js';
import { type SidecarEngineAdapter, SidecarTelemetryTracker } from './sidecar.js';
import type { MemoryCoreStore } from './store.js';
import { handleSyncCheckEventsRoute } from './sync-check-routes.js';
import {
  type ArtifactInput,
  type AuthContext,
  type ForgetResult,
  MemoryError,
} from './types.js';

const LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;
const LOOPBACK_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?$/i;

function matchesLoopback(re: RegExp, value: string): boolean {
  const m = re.exec(value);
  return Boolean(m && (m[1] === undefined || Number(m[1]) <= 65535));
}

function tokenMatch(header: string | undefined, expected: string): boolean {
  if (!header) return false;
  const a = Buffer.from(header, 'utf8');
  const b = Buffer.from(`Bearer ${expected}`, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

export interface MemoryServerOptions {
  store: MemoryCoreStore;
  query: MemoryQueryEngine;
  tokens?: ReadonlyMap<string, AuthContext>;
  authStore?: AuthStore;
  delegationStore?: DelegationStore;
  sidecar?: SidecarEngineAdapter;
  sidecarTelemetry?: SidecarTelemetryTracker;
  worker?: MemoryJobWorker;
  cognitionStatus?: CognitionHealthStatus;
  onForget?: (ownerId: string, result: ForgetResult) => void | Promise<void>;
  onConsolidate?: (ownerId: string) => unknown | Promise<unknown>;
  onListDigests?: (ownerId: string, category?: string) => unknown | Promise<unknown>;
}

export function createMemoryHttpServer(opts: MemoryServerOptions): http.Server {
  const { store, query, tokens, authStore, sidecar, worker, cognitionStatus, onForget, onConsolidate, onListDigests } = opts;
  const delegation = opts.delegationStore ?? new DelegationStore(store);
  const sidecarTelemetry = opts.sidecarTelemetry ?? new SidecarTelemetryTracker(Boolean(sidecar));
  const mcpTools = buildMcpTools({ store, query, sidecar, sidecarTelemetry, onForget });
  const auxDeps = { store, sidecar, sidecarTelemetry, worker, cognitionStatus, onConsolidate, onListDigests };

  const resolveAuth = (req: http.IncomingMessage): { ok: true; auth: AuthContext } | { ok: false; error: string; code?: string } => {
    const header = req.headers.authorization;
    if (header && header.startsWith('Bearer ')) {
      const raw = header.slice('Bearer '.length).trim();
      if (raw.startsWith(GRANT_TOKEN_PREFIX)) {
        const res = delegation.resolveGrant(raw);
        if (res.ok) return { ok: true, auth: res.auth };
        // Legacy kms_ static tokens could rarely collide with kms_g_; only fall through on GRANT_UNKNOWN.
        if (res.code !== 'GRANT_UNKNOWN') {
          return { ok: false, error: res.error, code: res.code };
        }
        if (authStore) {
          const resolved = authStore.resolveBearer(header);
          if (resolved) return { ok: true, auth: resolved };
        }
        if (tokens) {
          for (const [token, ctx] of tokens.entries()) {
            if (tokenMatch(header, token)) return { ok: true, auth: ctx };
          }
        }
        return { ok: false, error: res.error, code: res.code };
      }
    }
    if (authStore) {
      const resolved = authStore.resolveBearer(header);
      if (resolved) return { ok: true, auth: resolved };
    }
    if (tokens) {
      for (const [token, ctx] of tokens.entries()) {
        if (tokenMatch(header, token)) return { ok: true, auth: ctx };
      }
    }
    return { ok: false, error: 'Unauthorized' };
  };

  return http.createServer(async (req, res) => {
    try {
      const host = req.headers.host ?? '';
      if (!matchesLoopback(LOOPBACK_HOST_RE, host)) { sendJson(res, 403, { error: 'Forbidden host' }); return; }
      const origin = req.headers.origin;
      if (origin) {
        if (!matchesLoopback(LOOPBACK_ORIGIN_RE, origin)) { sendJson(res, 403, { error: 'Forbidden origin' }); return; }
        const originPort = new URL(origin).port || (origin.startsWith('https:') ? '443' : '80');
        const hostPort = new URL(`http://${host}`).port || '80';
        if (originPort !== hostPort) { sendJson(res, 403, { error: 'Forbidden origin port' }); return; }
      }
      const authRes = resolveAuth(req);
      if (!authRes.ok) {
        sendJson(res, 401, authRes.code ? { error: authRes.error, code: authRes.code } : { error: authRes.error });
        return;
      }
      const auth = authRes.auth;

      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const method = req.method ?? 'GET';
      const p = url.pathname;

      if (await handleDelegationRoute(method, url, req, res, auth, delegation)) return;
      if (await handleSyncCheckEventsRoute(method, url, req, res, auth, store)) return;
      if (await handleAuxiliaryRoute(method, url, req, res, auth, auxDeps)) return;

      if (method === 'PUT' && p.startsWith('/v1/blobs/')) {
        if (auth.role !== 'sync-writer' && auth.role !== 'admin') throw new MemoryError('FORBIDDEN', 'sync-writer required', 403);
        const saved = await store.blobs.putStream(p.slice('/v1/blobs/'.length), req);
        sendJson(res, 200, { ok: true, ...saved });
        return;
      }

      if (method === 'GET' && p.startsWith('/v1/blobs/')) {
        const digest = p.slice('/v1/blobs/'.length).toLowerCase();
        const art = store.db.prepare('SELECT artifact_id FROM artifacts WHERE owner_id = ? AND digest = ? AND deleted_at IS NULL').get(auth.ownerId, digest) as { artifact_id: string } | undefined;
        if (!art) throw new MemoryError('NOT_FOUND', 'Blob not found', 404);
        query.source({ targetKind: 'artifact', targetId: art.artifact_id }, auth);
        const stat = store.blobs.stat(digest);
        if (!stat) throw new MemoryError('NOT_FOUND', 'Blob bytes missing', 404);
        res.setHeader('Accept-Ranges', 'bytes');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        const rangeHeader = req.headers.range;
        if (typeof rangeHeader === 'string' && rangeHeader.startsWith('bytes=')) {
          const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
          if (!m || (!m[1] && !m[2])) {
            res.writeHead(416, { 'Content-Range': `bytes */${stat.bytes}` });
            res.end(); return;
          }
          const start = m[1] ? Number(m[1]) : Math.max(0, stat.bytes - Number(m[2]));
          const end = m[1] ? (m[2] ? Math.min(stat.bytes - 1, Number(m[2])) : stat.bytes - 1) : stat.bytes - 1;
          if (!Number.isInteger(start) || !Number.isInteger(end) || start > end || start >= stat.bytes) {
            res.writeHead(416, { 'Content-Range': `bytes */${stat.bytes}` });
            res.end(); return;
          }
          res.writeHead(206, { 'Content-Range': `bytes ${start}-${end}/${stat.bytes}`, 'Content-Length': end - start + 1, 'Content-Type': 'application/octet-stream' });
          store.blobs.createReadStream(digest, { start, end }).pipe(res);
          return;
        }
        res.writeHead(200, { 'Content-Length': stat.bytes, 'Content-Type': 'application/octet-stream' });
        store.blobs.createReadStream(digest).pipe(res);
        return;
      }

      if (method === 'POST' && p === '/v1/sync/events') {
        if (auth.grant) {
          throw new MemoryError('SYNC_WRITER_REQUIRED', 'MemoryGrant tokens cannot write to /v1/sync/events', 403);
        }
        if (auth.role !== 'sync-writer' && auth.role !== 'harness-client' && auth.role !== 'admin') {
          throw new MemoryError('SYNC_WRITER_REQUIRED', 'sync-writer or admin required for /v1/sync/events', 403);
        }
        const body = await readJsonBody(req);
        const dsInfo = store.getDatasetInfo();
        const hdrGenRaw = req.headers['x-memory-expected-generation'];
        const hdrGen = typeof hdrGenRaw === 'string' && hdrGenRaw.trim() ? hdrGenRaw.trim() : undefined;
        const bodyGenRaw = body.expected_generation_id ?? body.expectedGenerationId;
        if (bodyGenRaw !== undefined && bodyGenRaw !== null && typeof bodyGenRaw !== 'string') {
          throw new MemoryError('INVALID_PARAM', 'Parameter "expected_generation_id" must be a string', 400);
        }
        const bodyGen = typeof bodyGenRaw === 'string' && bodyGenRaw.trim() ? bodyGenRaw.trim() : undefined;
        if ((hdrGen && hdrGen !== dsInfo.generationId) || (bodyGen && bodyGen !== dsInfo.generationId)) {
          sendJson(res, 409, { error: 'EPOCH_MISMATCH', code: 'EPOCH_MISMATCH', ...dsInfo, committedSeq: store.currentSeq(auth.ownerId) });
          return;
        }
        const rawIngestMode = parseIngestMode(body.ingest_mode ?? body.ingestMode, 'ingest_mode');
        if (auth.role === 'harness-client' && rawIngestMode !== 'backfill') {
          throw new MemoryError('SYNC_WRITER_REQUIRED', 'harness-client may only use /v1/sync/events with ingest_mode="backfill"', 403);
        }
        const ingestMode = rawIngestMode ?? 'live';
        const requestedSourceId = typeof body.sourceId === 'string' && body.sourceId.length > 0 ? body.sourceId : undefined;
        const sourceId = auth.role === 'admin'
          ? (requestedSourceId ?? auth.sourceId ?? 'default')
          : (auth.sourceId ?? (auth.role === 'harness-client' ? 'mcp_client' : (requestedSourceId ?? 'default')));
        if (body.artifacts !== undefined && !Array.isArray(body.artifacts)) throw new MemoryError('INVALID_PARAM', 'Parameter "artifacts" must be an array', 400);
        if (body.events !== undefined && !Array.isArray(body.events)) throw new MemoryError('INVALID_PARAM', 'Parameter "events" must be an array', 400);
        const rawEvents = (body.events ?? []) as unknown[];
        if (auth.role === 'harness-client' && rawEvents.length > 200) {
          throw new MemoryError('INVALID_PARAM', 'harness-client batch size must not exceed 200 events', 400);
        }
        const artifacts = ((body.artifacts ?? []) as unknown[]).map((a, idx) => {
          if (!a || typeof a !== 'object' || Array.isArray(a)) throw new MemoryError('INVALID_ARTIFACT', `artifacts[${idx}] must be an object`, 400);
          return a as ArtifactInput;
        });
        const events = rawEvents.map((ev, idx) => validateSyncEvent(ev, idx, auth));
        if (auth.role === 'harness-client' && events.some((ev) => ev.ingestMode === 'live')) {
          throw new MemoryError('SYNC_WRITER_REQUIRED', 'harness-client cannot submit live events to /v1/sync/events', 403);
        }
        assertSyncEventsCaptureAuthority(store.db, auth, sourceId, events);
        const registeredArtifacts = artifacts.map((a) => store.registerArtifact(auth.ownerId, a));
        const trustedSyncWriter = auth.role === 'sync-writer' || auth.role === 'admin';
        const results = store.appendEvents(auth.ownerId, sourceId, events, {
          ingestMode,
          materializeConstraints: trustedSyncWriter && ingestMode !== 'backfill',
          trustedSyncWriter,
        });
        sendJson(res, 200, { ok: true, ...store.getDatasetInfo(), committedSeq: store.currentSeq(auth.ownerId), artifacts: registeredArtifacts, results });
        return;
      }

      if (method === 'GET' && p === '/v1/sync/changes') {
        if (auth.role !== 'sync-writer' && auth.role !== 'admin') throw new MemoryError('FORBIDDEN', 'sync-writer required', 403);
        const afterSeq = parseIntParam(url.searchParams.get('after_seq'), 0, 'after_seq', 0);
        const limit = parseIntParam(url.searchParams.get('limit'), 100, 'limit', 1);
        const dsInfo = store.getDatasetInfo();
        const reqDs = url.searchParams.get('dataset_id')?.trim();
        const reqEpochRaw = url.searchParams.get('epoch');
        const reqEpoch = reqEpochRaw !== null ? parseIntParam(reqEpochRaw, 1, 'epoch', 1) : undefined;
        const reqGen = url.searchParams.get('generation_id')?.trim();
        if (
          (reqDs && reqDs !== dsInfo.datasetId)
          || (reqEpoch !== undefined && reqEpoch !== dsInfo.epoch)
          || (reqGen && reqGen !== dsInfo.generationId)
        ) {
          sendJson(res, 409, { error: 'EPOCH_MISMATCH', code: 'EPOCH_MISMATCH', ...dsInfo, committedSeq: store.currentSeq(auth.ownerId) });
          return;
        }
        sendJson(res, 200, { ...dsInfo, committedSeq: store.currentSeq(auth.ownerId), changes: store.listChanges(auth.ownerId, afterSeq, limit) });
        return;
      }

      if (method === 'GET' && p === '/v1/constraints/active') {
        const workHint = url.searchParams.get('work_hint')?.trim() || undefined;
        const limitRaw = url.searchParams.get('limit');
        const limit = limitRaw !== null ? parseIntParam(limitRaw, 0, 'limit', 1) : undefined;
        const committedSeq = store.currentSeq(auth.ownerId);
        const constraints = listApplicableActiveConstraints(
          store, auth.ownerId, auth, workHint, limit !== undefined ? { limit } : undefined
        );
        sendJson(res, 200, { ...store.getDatasetInfo(), committedSeq, authority: 'recall_metadata_only', constraints });
        return;
      }

      if (method === 'POST' && p === '/mcp') {
        await handleMcpRequest(req, res, auth, mcpTools);
        return;
      }

      sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      if (err instanceof MemoryError) sendJson(res, err.statusCode, { error: err.message, code: err.code });
      else sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });
}
