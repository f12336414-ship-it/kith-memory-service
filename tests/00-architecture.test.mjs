import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkArchitecture } from '../scripts/check-architecture.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function withTempRepo(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-arch-bounds-'));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, content, 'utf8');
    }
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('current repository src/ passes architecture check', () => {
  const res = checkArchitecture(REPO_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res.violations));
  assert.ok(res.filesChecked >= 25, `expected >=25 src files, got ${res.filesChecked}`);
});

test('valid src/ fixture with node:* and relative imports passes', () => {
  const res = withTempRepo(
    {
      'src/types.ts': 'export interface Item { id: string; }\n',
      'src/store.ts':
        "import fs from 'node:fs';\nimport type { Item } from './types.js';\nexport function save(item: Item) { return Boolean(fs) && Boolean(item.id); }\n",
      'src/helper.mjs': 'export const ok = true;\n',
    },
    checkArchitecture
  );
  assert.equal(res.ok, true, JSON.stringify(res.violations));
  assert.equal(res.filesChecked, 3);
});

test('flags src/ files exceeding 300 lines and >2 statements per line', () => {
  const over300 = Array.from({ length: 301 }, (_, i) => `export const v${i} = ${i};`).join('\n') + '\n';
  const res = withTempRepo(
    {
      'src/oversized.ts': over300,
      'src/crammed.ts': 'export function f() { const a = 1; const b = 2; return a + b; }\n',
    },
    checkArchitecture
  );
  assert.equal(res.ok, false);
  const rules = res.violations.map((v) => `${v.file}:${v.rule}`);
  assert.ok(rules.includes('src/oversized.ts:max-file-lines'));
  assert.ok(rules.includes('src/crammed.ts:max-statements-per-line'));
});

test('flags external npm packages and escaping relative imports in src/', () => {
  const res = withTempRepo(
    {
      'src/pkg-static.ts': "import { z } from 'zod';\nexport const s = z;\n",
      'src/pkg-dynamic.mjs': "export async function load() { return import('lodash'); }\n",
      'src/escape.js': "import { x } from '../outside.js';\nexport { x };\n",
    },
    checkArchitecture
  );
  assert.equal(res.ok, false);
  const byFile = Object.fromEntries(res.violations.map((v) => [v.file, v.rule]));
  assert.equal(byFile['src/pkg-static.ts'], 'no-external-packages');
  assert.equal(byFile['src/pkg-dynamic.mjs'], 'no-external-packages');
  assert.equal(byFile['src/escape.js'], 'dependency-direction');
});

test('flags dependency cycles in src/ including erased type imports', () => {
  const res = withTempRepo(
    {
      'src/a.ts': "import { b } from './b.js';\nexport interface A { id: string; }\nexport const run = () => b;\n",
      'src/b.ts': "import type { A } from './a.js';\nexport const b = (x: A) => x.id;\n",
    },
    checkArchitecture
  );
  assert.equal(res.ok, false);
  const cycle = res.violations.find((v) => v.rule === 'dependency-cycle');
  assert.ok(cycle);
  assert.match(cycle.message, /src\/a.*src\/b.*src\/a/);
});
