import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { AuthStore, STATIC_TOKEN_PREFIX } from '../dist/auth-store.js';
import { sha256Hex } from '../dist/tokenizer.js';
import { startMemoryDaemon } from '../dist/daemon.js';

test('AuthStore issues disjoint kms_s_ static tokens and server allows legacy kms_g_ static tokens without weakening revoked grants', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-prefix-collision-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const authStore = new AuthStore(dir);
  const issued = authStore.issueToken({ ownerId: 'owner_test', role: 'supervisor-reader' }, 'new-static');
  assert.equal(issued.token.startsWith('kms_'), true);
  assert.equal(issued.token.startsWith(STATIC_TOKEN_PREFIX), true);
  assert.equal(issued.token.startsWith('kms_g_'), false);

  // Inject a legacy static token whose random suffix collided with kms_g_ directly into tokens.json.
  const collidingStaticToken = 'kms_g_legacyStaticCollisionToken123456';
  const rawTokens = JSON.parse(fs.readFileSync(authStore.filePath, 'utf8'));
  rawTokens.tokens.push({
    id: 'tok_legacy_collision',
    tokenHash: sha256Hex(collidingStaticToken),
    tokenPrefix: collidingStaticToken.slice(0, 10),
    auth: { ownerId: 'owner_test', role: 'supervisor-reader' },
    label: 'legacy-collision',
    createdAt: new Date().toISOString(),
  });
  fs.writeFileSync(authStore.filePath, JSON.stringify(rawTokens, null, 2) + '\n', { mode: 0o600 });

  const daemon = await startMemoryDaemon({ dataDir: dir, port: 0, tokensFile: authStore.filePath });
  t.after(() => daemon.stop());
  const baseUrl = `http://127.0.0.1:${daemon.port}`;

  // 1. Newly issued kms_s_ token authenticates cleanly.
  const newStaticRes = await fetch(`${baseUrl}/v1/health`, {
    headers: { Authorization: `Bearer ${issued.token}` },
  });
  assert.equal(newStaticRes.status, 200);

  // 2. Legacy static token whose random suffix collided with kms_g_ still authenticates via GRANT_UNKNOWN fallback.
  const legacyRes = await fetch(`${baseUrl}/v1/health`, {
    headers: { Authorization: `Bearer ${collidingStaticToken}` },
  });
  assert.equal(legacyRes.status, 200);

  // 3. Unknown kms_g_ token still returns 401 GRANT_UNKNOWN.
  const unknownRes = await fetch(`${baseUrl}/v1/health`, {
    headers: { Authorization: 'Bearer kms_g_doesNotExistAnywhere123456789' },
  });
  assert.equal(unknownRes.status, 401);
  assert.equal((await unknownRes.json()).code, 'GRANT_UNKNOWN');

  // 4. Genuinely revoked kms_g_ delegated grant MUST NOT fall back (401 GRANT_REVOKED).
  const syncTok = authStore.issueToken({ ownerId: 'owner_test', role: 'sync-writer', sourceId: 'kith' }, 'sync');
  const openRes = await fetch(`${baseUrl}/v1/contexts/open`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${syncTok.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ principalId: 'kith:main', scopes: ['*'], sensitivities: ['public', 'private'], canWrite: false }),
  });
  assert.equal(openRes.status, 201);
  const opened = await openRes.json();
  const revokeRes = await fetch(`${baseUrl}/v1/grants/revoke`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${syncTok.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ grantId: opened.grant.grantId }),
  });
  assert.equal(revokeRes.status, 200);

  const revokedRes = await fetch(`${baseUrl}/v1/health`, {
    headers: { Authorization: `Bearer ${opened.grant.token}` },
  });
  assert.equal(revokedRes.status, 401);
  assert.equal((await revokedRes.json()).code, 'GRANT_REVOKED');
});
