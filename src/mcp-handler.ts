import type http from 'node:http';
import { isToolAllowedForAuth, McpParamError, type McpToolDef } from './mcp-tools.js';
import { assertRevisionAuthority } from './provenance-policy.js';
import { readJsonBody, sendJson } from './server-routes.js';
import type { AuthContext } from './types.js';

export async function handleMcpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  auth: AuthContext,
  mcpTools: readonly McpToolDef[]
): Promise<void> {
  const rpc = await readJsonBody(req);
  const id = rpc.id ?? null;
  const rpcMethod = String(rpc.method ?? '');

  if (rpcMethod === 'initialize') {
    sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-11-25',
        serverInfo: { name: 'kith-memory-service', version: '1.0.0' },
        capabilities: { tools: {} },
      },
    });
    return;
  }

  if (rpcMethod === 'tools/list') {
    const allowed = mcpTools
      .filter((t) => isToolAllowedForAuth(t, auth))
      .map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }));
    sendJson(res, 200, { jsonrpc: '2.0', id, result: { tools: allowed } });
    return;
  }

  if (rpcMethod === 'tools/call') {
    const params = (rpc.params && typeof rpc.params === 'object' ? rpc.params : {}) as Record<string, unknown>;
    const toolName = typeof params.name === 'string' ? params.name : '';
    if (
      params.arguments !== undefined
      && (params.arguments === null || typeof params.arguments !== 'object' || Array.isArray(params.arguments))
    ) {
      sendJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32602, message: 'Tool arguments must be an object' } });
      return;
    }
    if (toolName === 'memory_correct') {
      assertRevisionAuthority(auth);
    }
    const tool = mcpTools.find((t) => t.name === toolName);
    if (!tool || !isToolAllowedForAuth(tool, auth)) {
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Tool not available for role ${auth.role}: ${toolName}` },
      });
      return;
    }
    try {
      const out = await tool.run((params.arguments ?? {}) as Record<string, unknown>, auth);
      sendJson(res, 200, { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out) }] } });
    } catch (toolErr) {
      if (toolErr instanceof McpParamError) {
        sendJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32602, message: toolErr.message } });
      } else {
        throw toolErr;
      }
    }
    return;
  }

  sendJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${rpcMethod}` } });
}
