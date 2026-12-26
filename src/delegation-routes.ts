import type http from 'node:http';
import type { DelegationStore } from './delegation-store.js';
import type { AttachContextRequest, ForkContextRequest, OpenContextRequest } from './delegation-types.js';
import { readJsonBody, reqBodyString, sendJson } from './server-routes.js';
import { type AuthContext, MemoryError } from './types.js';

function optStr(body: Record<string, unknown>, key: string): string | undefined {
  const val = body[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'string') throw new MemoryError('INVALID_PARAM', `Parameter "${key}" must be a string`, 400);
  return val;
}

function optBool(body: Record<string, unknown>, key: string): boolean | undefined {
  const val = body[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'boolean') throw new MemoryError('INVALID_PARAM', `Parameter "${key}" must be a boolean`, 400);
  return val;
}

function optNum(body: Record<string, unknown>, key: string): number | undefined {
  const val = body[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new MemoryError('INVALID_PARAM', `Parameter "${key}" must be a finite number`, 400);
  }
  return val;
}

function optStrArray(body: Record<string, unknown>, key: string): string[] | undefined {
  const val = body[key];
  if (val === undefined || val === null) return undefined;
  if (!Array.isArray(val) || !val.every((x) => typeof x === 'string')) {
    throw new MemoryError('INVALID_PARAM', `Parameter "${key}" must be an array of strings`, 400);
  }
  return val as string[];
}

function optObj(body: Record<string, unknown>, key: string): Record<string, unknown> | undefined {
  const val = body[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'object' || Array.isArray(val)) {
    throw new MemoryError('INVALID_PARAM', `Parameter "${key}" must be a JSON object`, 400);
  }
  return val as Record<string, unknown>;
}

const LINEAGE_PATH_RE = /^\/v1\/contexts\/([^/]+)\/lineage$/;

export async function handleDelegationRoute(
  method: string,
  url: URL,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  auth: AuthContext,
  delegation: DelegationStore
): Promise<boolean> {
  const p = url.pathname;

  if (method === 'POST' && p === '/v1/contexts/open') {
    if (auth.grant) {
      throw new MemoryError('CHILD_CANNOT_OPEN_ROOT', 'MemoryGrant tokens cannot open root contexts', 403);
    }
    const body = await readJsonBody(req);
    const input: OpenContextRequest = {
      ownerId: optStr(body, 'ownerId'),
      principalId: reqBodyString(body, 'principalId'),
      agentLabel: optStr(body, 'agentLabel'),
      compartment: optStr(body, 'compartment'),
      claimCapture: optBool(body, 'claimCapture'),
      captureStreamKey: optStr(body, 'captureStreamKey'),
      scopes: optStrArray(body, 'scopes'),
      sensitivities: optStrArray(body, 'sensitivities'),
      tools: optStrArray(body, 'tools'),
      canWrite: optBool(body, 'canWrite'),
      canDelegate: optBool(body, 'canDelegate'),
      maxDepth: optNum(body, 'maxDepth'),
      ttlSec: optNum(body, 'ttlSec'),
      metadata: optObj(body, 'metadata'),
    };
    const out = delegation.openContext(auth, input);
    sendJson(res, 201, out);
    return true;
  }

  if (method === 'POST' && p === '/v1/contexts/attach') {
    const body = await readJsonBody(req);
    const input: AttachContextRequest = {
      parentGrantId: optStr(body, 'parentGrantId'),
      contextId: optStr(body, 'contextId'),
      parentInvocationId: optStr(body, 'parentInvocationId'),
      principalId: reqBodyString(body, 'principalId'),
      agentLabel: optStr(body, 'agentLabel'),
      scopes: optStrArray(body, 'scopes'),
      sensitivities: optStrArray(body, 'sensitivities'),
      tools: optStrArray(body, 'tools'),
      canWrite: optBool(body, 'canWrite'),
      canDelegate: optBool(body, 'canDelegate'),
      maxDepth: optNum(body, 'maxDepth'),
      ttlSec: optNum(body, 'ttlSec'),
    };
    const out = delegation.attachContext(auth, input);
    sendJson(res, 201, out);
    return true;
  }

  if (method === 'POST' && p === '/v1/contexts/fork') {
    const body = await readJsonBody(req);
    const input: ForkContextRequest = {
      parentGrantId: optStr(body, 'parentGrantId'),
      parentContextId: optStr(body, 'parentContextId'),
      parentInvocationId: optStr(body, 'parentInvocationId'),
      principalId: reqBodyString(body, 'principalId'),
      agentLabel: optStr(body, 'agentLabel'),
      compartment: optStr(body, 'compartment'),
      scopes: optStrArray(body, 'scopes'),
      sensitivities: optStrArray(body, 'sensitivities'),
      tools: optStrArray(body, 'tools'),
      canWrite: optBool(body, 'canWrite'),
      canDelegate: optBool(body, 'canDelegate'),
      maxDepth: optNum(body, 'maxDepth'),
      ttlSec: optNum(body, 'ttlSec'),
      metadata: optObj(body, 'metadata'),
    };
    const out = delegation.forkContext(auth, input);
    sendJson(res, 201, out);
    return true;
  }

  if (method === 'POST' && p === '/v1/grants/revoke') {
    const body = await readJsonBody(req);
    const grantId = reqBodyString(body, 'grantId').trim();
    const out = delegation.revokeGrant(grantId, auth);
    sendJson(res, 200, out);
    return true;
  }

  if (method === 'GET') {
    const m = LINEAGE_PATH_RE.exec(p);
    if (m) {
      let contextId: string;
      try {
        contextId = decodeURIComponent(m[1]);
      } catch {
        throw new MemoryError('INVALID_PARAM', 'Invalid contextId in path', 400);
      }
      const out = delegation.getContextLineage(contextId, auth);
      sendJson(res, 200, out);
      return true;
    }
  }

  return false;
}
