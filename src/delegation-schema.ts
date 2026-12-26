import type { DatabaseSync } from 'node:sqlite';

export const DELEGATION_TABLES_SQL = `
CREATE TABLE IF NOT EXISTS memory_contexts (
  context_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  root_session_id TEXT NOT NULL,
  parent_context_id TEXT,
  mode TEXT NOT NULL,
  compartment TEXT,
  capture_owner_id TEXT,
  created_by_principal TEXT NOT NULL,
  created_at TEXT NOT NULL,
  closed_at TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS memory_invocations (
  invocation_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  root_session_id TEXT NOT NULL,
  context_id TEXT NOT NULL,
  parent_invocation_id TEXT,
  mode TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  agent_label TEXT,
  created_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE TABLE IF NOT EXISTS capture_owners (
  capture_owner_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  stream_key TEXT NOT NULL UNIQUE,
  principal_id TEXT NOT NULL,
  root_session_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_grants (
  grant_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  owner_id TEXT NOT NULL,
  dataset_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  generation_id TEXT NOT NULL,
  root_session_id TEXT NOT NULL,
  context_id TEXT NOT NULL,
  invocation_id TEXT NOT NULL,
  parent_grant_id TEXT,
  mode TEXT NOT NULL,
  audience TEXT NOT NULL DEFAULT 'kith-memory-service',
  role TEXT NOT NULL,
  allowed_scopes_json TEXT NOT NULL,
  allowed_sensitivities_json TEXT NOT NULL,
  allowed_tools_json TEXT NOT NULL,
  can_write INTEGER NOT NULL DEFAULT 0,
  can_delegate INTEGER NOT NULL DEFAULT 0,
  max_depth INTEGER NOT NULL DEFAULT 4,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_contexts_owner_root ON memory_contexts(owner_id, root_session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_contexts_parent ON memory_contexts(owner_id, parent_context_id);
CREATE INDEX IF NOT EXISTS idx_memory_invocations_ctx ON memory_invocations(owner_id, context_id, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_invocations_root ON memory_invocations(owner_id, root_session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_invocations_parent ON memory_invocations(owner_id, parent_invocation_id);
CREATE INDEX IF NOT EXISTS idx_capture_owners_owner ON capture_owners(owner_id, root_session_id);
CREATE INDEX IF NOT EXISTS idx_memory_grants_ctx ON memory_grants(owner_id, context_id, invocation_id);
CREATE INDEX IF NOT EXISTS idx_memory_grants_parent ON memory_grants(parent_grant_id);
`;

function ensureColumn(db: DatabaseSync, table: string, cols: readonly string[], name: string, defSql: string): void {
  if (!cols.includes(name)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${defSql};`);
  }
}

export function migrateDelegationV3(db: DatabaseSync): void {
  db.exec(DELEGATION_TABLES_SQL);

  const ecCols = (db.prepare('PRAGMA table_info(event_context)').all() as Array<{ name: string }>).map((c) => c.name);
  if (ecCols.length > 0) {
    ensureColumn(db, 'event_context', ecCols, 'root_session_id', 'TEXT');
    ensureColumn(db, 'event_context', ecCols, 'context_id', 'TEXT');
    ensureColumn(db, 'event_context', ecCols, 'invocation_id', 'TEXT');
    ensureColumn(db, 'event_context', ecCols, 'capture_role', 'TEXT');
    db.exec('CREATE INDEX IF NOT EXISTS idx_event_context_lineage ON event_context(owner_id, root_session_id, context_id, invocation_id);');
  }

  const versionRow = db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined;
  if (Number(versionRow?.user_version ?? 0) < 3) {
    db.exec('PRAGMA user_version = 3;');
  }
}
