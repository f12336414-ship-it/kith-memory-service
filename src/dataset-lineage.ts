import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export interface DatasetInfo {
  datasetId: string;
  epoch: number;
  generationId: string;
}

const KEY_DATASET_ID = 'dataset_id';
const KEY_EPOCH = 'epoch';
const KEY_GENERATION_ID = 'generation_id';
const KEY_EPOCH_REASON = 'dataset_epoch_reason';
const KEY_EPOCH_UPDATED_AT = 'dataset_epoch_updated_at';

export function newGenerationId(): string {
  return `gen_${randomUUID()}`;
}

function readMeta(db: DatabaseSync, key: string): string | null {
  const row = db.prepare('SELECT value FROM schema_meta WHERE key = ?').get(key) as { value: string } | undefined;
  return row ? String(row.value) : null;
}

function parseEpoch(raw: string | null): number {
  const n = raw !== null ? Number(raw) : NaN;
  return Number.isSafeInteger(n) && n >= 1 ? n : 1;
}

export function initDatasetMeta(db: DatabaseSync): DatasetInfo {
  const insert = db.prepare('INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?, ?)');
  insert.run(KEY_DATASET_ID, randomUUID());
  insert.run(KEY_EPOCH, '1');
  insert.run(KEY_GENERATION_ID, newGenerationId());
  const datasetId = readMeta(db, KEY_DATASET_ID)!;
  const epoch = parseEpoch(readMeta(db, KEY_EPOCH));
  let generationId = readMeta(db, KEY_GENERATION_ID);
  if (!generationId || !generationId.trim()) {
    generationId = newGenerationId();
    db.prepare('INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)').run(KEY_GENERATION_ID, generationId);
  }
  return { datasetId, epoch, generationId };
}

export function getDatasetInfo(db: DatabaseSync): DatasetInfo {
  const rawId = readMeta(db, KEY_DATASET_ID);
  const rawEpoch = readMeta(db, KEY_EPOCH);
  const rawGen = readMeta(db, KEY_GENERATION_ID);
  if (!rawId || rawEpoch === null || !rawGen || !rawGen.trim()) {
    return initDatasetMeta(db);
  }
  return { datasetId: rawId, epoch: parseEpoch(rawEpoch), generationId: rawGen };
}

export function bumpDatasetEpoch(db: DatabaseSync, reason: string, overrideDatasetId?: string): DatasetInfo {
  const current = getDatasetInfo(db);
  const nextEpoch = current.epoch + 1;
  const nextDatasetId = overrideDatasetId && overrideDatasetId.trim().length > 0
    ? overrideDatasetId.trim()
    : current.datasetId;
  const nextGenerationId = newGenerationId();
  const upsert = db.prepare('INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)');
  upsert.run(KEY_DATASET_ID, nextDatasetId);
  upsert.run(KEY_EPOCH, String(nextEpoch));
  upsert.run(KEY_GENERATION_ID, nextGenerationId);
  upsert.run(KEY_EPOCH_REASON, reason);
  upsert.run(KEY_EPOCH_UPDATED_AT, new Date().toISOString());
  return { datasetId: nextDatasetId, epoch: nextEpoch, generationId: nextGenerationId };
}
