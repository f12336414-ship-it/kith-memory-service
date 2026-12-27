import type { DatabaseSync } from 'node:sqlite';
import { migrateDelegationV3 } from './delegation-schema.js';
import {
  type ClaimAccessSource,
  deriveClaimAccess,
  maxSensitivity,
  normalizeCompartment,
  normalizeSensitivity,
  reconcileClaimAccess,
} from './sensitivity.js';
import { tokenizeForFts } from './tokenizer.js';

export const COGNITION_TABLES_SQL = `
CREATE TABLE IF NOT EXISTS cognition_proposals (
  proposal_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  source_event_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject_key TEXT NOT NULL,
  subject TEXT NOT NULL,
  value TEXT NOT NULL,
  applies_to TEXT NOT NULL,
  basis TEXT NOT NULL,
  generator_version TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT,
  conflict_memory_id TEXT,
  metadata_json TEXT,
  recorded_at TEXT NOT NULL,
  FOREIGN KEY (owner_id) REFERENCES owners(owner_id)
);

CREATE TABLE IF NOT EXISTS memory_digests (
  digest_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  category TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  memory_ids_json TEXT NOT NULL,
  source_event_ids_json TEXT NOT NULL,
  sensitivity TEXT NOT NULL DEFAULT 'private',
  compartment TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (owner_id, category, scope_key),
  FOREIGN KEY (owner_id) REFERENCES owners(owner_id)
);

CREATE TABLE IF NOT EXISTS identities (
  identity_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  canonical_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  merged_into_id TEXT,
  aliases_json TEXT NOT NULL DEFAULT '[]',
  external_refs_json TEXT NOT NULL DEFAULT '[]',
  extensions_json TEXT,
  critical_extensions_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (owner_id) REFERENCES owners(owner_id)
);

CREATE INDEX IF NOT EXISTS idx_cognition_proposals_owner ON cognition_proposals(owner_id, status, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_memory_digests_owner ON memory_digests(owner_id, category, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_identities_owner_kind ON identities(owner_id, kind, status);
CREATE INDEX IF NOT EXISTS idx_identities_owner_name ON identities(owner_id, canonical_name);
`;

function ensureColumn(db: DatabaseSync, table: string, cols: readonly string[], name: string, defSql: string): void {
  if (!cols.includes(name)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${defSql};`);
  }
}

function tableColumns(db: DatabaseSync, table: string): string[] {
  return (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((c) => c.name);
}

function safeParseIdList(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string' && x.length > 0) : [];
  } catch {
    return [];
  }
}

function collectSourcesForMigration(
  db: DatabaseSync,
  ownerId: string,
  sourceEventIds: readonly string[],
  artifactIds: readonly string[],
  hasEventContext: boolean,
  hasRelations: boolean
): ClaimAccessSource[] {
  const sources: ClaimAccessSource[] = [];
  const evStmt = hasEventContext
    ? db.prepare('SELECT e.sensitivity, c.work_id FROM events e LEFT JOIN event_context c ON c.event_id = e.event_id WHERE e.owner_id = ? AND e.event_id = ?')
    : db.prepare('SELECT sensitivity, NULL AS work_id FROM events WHERE owner_id = ? AND event_id = ?');
  for (const eid of sourceEventIds) {
    const row = evStmt.get(ownerId, eid) as { sensitivity?: unknown; work_id?: string | null } | undefined;
    if (!row) continue;
    sources.push({ sensitivity: normalizeSensitivity(row.sensitivity), compartment: normalizeCompartment(row.work_id) });
  }
  const artStmt = db.prepare('SELECT sensitivity FROM artifacts WHERE owner_id = ? AND artifact_id = ?');
  const linkedStmt = hasRelations && hasEventContext
    ? db.prepare(`SELECT e.sensitivity, c.work_id FROM relations r JOIN events e ON r.from_kind = 'event' AND e.event_id = r.from_id LEFT JOIN event_context c ON c.event_id = e.event_id WHERE r.owner_id = ? AND r.to_kind = 'artifact' AND r.to_id = ?`)
    : null;
  let unlinkedArtFloor: ClaimAccessSource['sensitivity'] | null = null;
  for (const aid of artifactIds) {
    const art = artStmt.get(ownerId, aid) as { sensitivity?: unknown } | undefined;
    if (!art) continue;
    const artSens = normalizeSensitivity(art.sensitivity);
    const linked = linkedStmt
      ? (linkedStmt.all(ownerId, aid) as Array<{ sensitivity?: unknown; work_id?: string | null }>)
      : [];
    if (linked.length > 0) {
      for (const l of linked) {
        sources.push({
          sensitivity: maxSensitivity(artSens, normalizeSensitivity(l.sensitivity)),
          compartment: normalizeCompartment(l.work_id),
        });
      }
    } else {
      unlinkedArtFloor = unlinkedArtFloor ? maxSensitivity(unlinkedArtFloor, artSens) : artSens;
    }
  }
  if (unlinkedArtFloor) {
    if (sources.length === 0) {
      sources.push({ sensitivity: unlinkedArtFloor, compartment: null });
    } else {
      sources[0] = { ...sources[0], sensitivity: maxSensitivity(sources[0].sensitivity, unlinkedArtFloor) };
    }
  }
  return sources;
}

function migrateSensitivityV2(db: DatabaseSync): void {
  const versionRow = db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined;
  const userVersion = Number(versionRow?.user_version ?? 0);
  if (userVersion >= 2) return;

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec(`UPDATE events SET sensitivity = 'private' WHERE sensitivity = 'work';`);
    db.exec(`UPDATE memories SET sensitivity = 'private' WHERE sensitivity = 'work';`);
    db.exec(`UPDATE artifacts SET sensitivity = 'private' WHERE sensitivity = 'work';`);
    db.exec(`UPDATE memory_digests SET sensitivity = 'private' WHERE sensitivity = 'work';`);

    const tables = new Set(
      (db.prepare(`SELECT name FROM sqlite_master WHERE type IN ('table', 'view')`).all() as Array<{ name: string }>).map((t) => t.name)
    );
    const hasEventContext = tables.has('event_context');
    const hasRelations = tables.has('relations');
    const hasMemoriesFts = tables.has('memories_fts');

    const memRows = db.prepare(
      `SELECT memory_id, revision, owner_id, subject, value, applies_to, sensitivity, source_event_ids_json, artifact_ids_json
       FROM memories WHERE status IN ('active', 'superseded')`
    ).all() as Array<Record<string, unknown>>;

    const touchedOwners = new Set<string>();
    const updMem = db.prepare(
      'UPDATE memories SET sensitivity = ?, applies_to = ? WHERE owner_id = ? AND memory_id = ? AND revision = ?'
    );
    const delFts = hasMemoriesFts
      ? db.prepare('DELETE FROM memories_fts WHERE owner_id = ? AND memory_id = ? AND revision = ?')
      : null;
    const insFts = hasMemoriesFts
      ? db.prepare('INSERT INTO memories_fts (memory_id, revision, owner_id, applies_to, tokens) VALUES (?, ?, ?, ?, ?)')
      : null;

    for (const m of memRows) {
      const ownerId = String(m.owner_id);
      const memoryId = String(m.memory_id);
      const revision = Number(m.revision);
      const curAppliesTo = String(m.applies_to);
      const curSens = normalizeSensitivity(m.sensitivity);
      const srcEvIds = safeParseIdList(m.source_event_ids_json);
      const artIds = safeParseIdList(m.artifact_ids_json);
      const sources = collectSourcesForMigration(db, ownerId, srcEvIds, artIds, hasEventContext, hasRelations);
      if (sources.length === 0) continue;
      const derived = deriveClaimAccess(sources);
      const reconciled = reconcileClaimAccess(derived, curAppliesTo, curSens);
      if (reconciled.sensitivity !== curSens || reconciled.appliesTo !== curAppliesTo) {
        updMem.run(reconciled.sensitivity, reconciled.appliesTo, ownerId, memoryId, revision);
        if (delFts && insFts) {
          delFts.run(ownerId, memoryId, revision);
          insFts.run(memoryId, revision, ownerId, reconciled.appliesTo, tokenizeForFts(`${String(m.subject)} ${String(m.value)}`));
        }
        touchedOwners.add(ownerId);
      }
    }
    for (const ownerId of touchedOwners) {
      db.prepare('DELETE FROM memory_digests WHERE owner_id = ?').run(ownerId);
    }
    db.exec('PRAGMA user_version = 2;');
    db.exec('COMMIT;');
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw err;
  }
}

export function applySchemaMigrations(db: DatabaseSync): void {
  const evCols = tableColumns(db, 'events');
  ensureColumn(db, 'events', evCols, 'is_directive', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'events', evCols, 'sensitivity', "TEXT NOT NULL DEFAULT 'private'");
  ensureColumn(db, 'events', evCols, 'extensions_json', 'TEXT');
  ensureColumn(db, 'events', evCols, 'critical_extensions_json', 'TEXT');

  const cstCols = tableColumns(db, 'constraints');
  ensureColumn(db, 'constraints', cstCols, 'action_category', "TEXT NOT NULL DEFAULT 'general'");
  ensureColumn(db, 'constraints', cstCols, 'enforcement', "TEXT NOT NULL DEFAULT 'forbid'");
  ensureColumn(db, 'constraints', cstCols, 'excluded_scopes_json', "TEXT NOT NULL DEFAULT '[]'");

  const memCols = tableColumns(db, 'memories');
  ensureColumn(db, 'memories', memCols, 'metadata_json', 'TEXT');
  ensureColumn(db, 'memories', memCols, 'sensitivity', "TEXT NOT NULL DEFAULT 'private'");
  ensureColumn(db, 'memories', memCols, 'extensions_json', 'TEXT');
  ensureColumn(db, 'memories', memCols, 'critical_extensions_json', 'TEXT');
  if (!memCols.includes('recorded_to')) {
    db.exec('ALTER TABLE memories ADD COLUMN recorded_to TEXT;');
    db.exec(`
      UPDATE memories SET recorded_to = (
        SELECT m2.recorded_at FROM memories m2
        WHERE m2.owner_id = memories.owner_id
          AND m2.memory_id = memories.memory_id
          AND m2.revision = memories.revision + 1
          AND m2.valid_from = memories.valid_from
      )
      WHERE status = 'superseded' AND recorded_to IS NULL AND EXISTS (
        SELECT 1 FROM memories m2
        WHERE m2.owner_id = memories.owner_id
          AND m2.memory_id = memories.memory_id
          AND m2.revision = memories.revision + 1
          AND m2.valid_from = memories.valid_from
      );
    `);
  }

  const artCols = tableColumns(db, 'artifacts');
  ensureColumn(db, 'artifacts', artCols, 'sensitivity', "TEXT NOT NULL DEFAULT 'private'");
  ensureColumn(db, 'artifacts', artCols, 'extensions_json', 'TEXT');
  ensureColumn(db, 'artifacts', artCols, 'critical_extensions_json', 'TEXT');

  const esCols = tableColumns(db, 'engine_state');
  if (esCols.length > 0) {
    ensureColumn(db, 'engine_state', esCols, 'generation_id', 'TEXT');
  }

  const ecCols = tableColumns(db, 'engine_consumers');
  if (ecCols.length > 0) {
    ensureColumn(db, 'engine_consumers', ecCols, 'generation_id', "TEXT NOT NULL DEFAULT ''");
  }

  db.exec(COGNITION_TABLES_SQL);
  const digCols = tableColumns(db, 'memory_digests');
  ensureColumn(db, 'memory_digests', digCols, 'sensitivity', "TEXT NOT NULL DEFAULT 'private'");
  ensureColumn(db, 'memory_digests', digCols, 'compartment', 'TEXT');

  db.exec('CREATE INDEX IF NOT EXISTS idx_events_owner_directive ON events(owner_id, is_directive, seq DESC);');
  db.exec("CREATE INDEX IF NOT EXISTS idx_events_owner_occurred_utc ON events(owner_id, strftime('%Y-%m-%dT%H:%M:%fZ', occurred_at), event_id);");
  db.exec('CREATE INDEX IF NOT EXISTS idx_event_context_canonical_turn ON event_context(owner_id, conversation_id, turn_id);');
  db.exec('CREATE INDEX IF NOT EXISTS idx_event_context_canonical_msg ON event_context(owner_id, conversation_id, origin_message_id);');
  migrateSensitivityV2(db);
  migrateDelegationV3(db);
  migrateTombstoneIdentityV4(db);
  migrateTemporalIndexesV5(db);
}

function migrateTombstoneIdentityV4(db: DatabaseSync): void {
  const tombCols = tableColumns(db, 'tombstones');
  if (tombCols.length > 0) {
    ensureColumn(db, 'tombstones', tombCols, 'key_kind', 'TEXT');
    ensureColumn(db, 'tombstones', tombCols, 'origin_msg_hash', 'TEXT');
    ensureColumn(db, 'tombstones', tombCols, 'turn_hash', 'TEXT');
  }
  const versionRow = db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined;
  if (Number(versionRow?.user_version ?? 0) < 4) {
    db.exec('PRAGMA user_version = 4;');
  }
}

function migrateTemporalIndexesV5(db: DatabaseSync): void {
  db.exec('CREATE INDEX IF NOT EXISTS idx_event_context_owner_work ON event_context(owner_id, work_id, event_id);');
  db.exec("CREATE INDEX IF NOT EXISTS idx_memories_owner_mem_valid_utc ON memories(owner_id, memory_id, strftime('%Y-%m-%dT%H:%M:%fZ', valid_from), revision);");
  const versionRow = db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined;
  if (Number(versionRow?.user_version ?? 0) < 5) {
    db.exec('PRAGMA user_version = 5;');
  }
}
