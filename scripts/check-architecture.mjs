import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const CODE_EXTENSIONS = new Set(['.ts', '.js', '.mjs']);
const MAX_FILE_LINES = 300;
const MAX_SIBLING_STATEMENTS_PER_LINE = 2;

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function countLines(content) {
  if (content.length === 0) return 0;
  return content.replace(/\r?\n$/, '').split(/\r?\n/).length;
}

function collectSourceFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(fullPath));
    } else if (entry.isFile() && CODE_EXTENSIONS.has(path.extname(entry.name))) {
      results.push(fullPath);
    }
  }
  return results;
}

function checkSiblingStatements(sf, node, fileLabel, violations) {
  if (!(ts.isBlock(node) || ts.isSourceFile(node) || ts.isCaseClause(node) || ts.isDefaultClause(node))) return;
  const byLine = new Map();
  for (const st of node.statements) {
    if (ts.isEmptyStatement(st)) continue;
    const line = sf.getLineAndCharacterOfPosition(st.getStart(sf)).line + 1;
    byLine.set(line, (byLine.get(line) || 0) + 1);
  }
  for (const [line, count] of byLine) {
    if (count > MAX_SIBLING_STATEMENTS_PER_LINE) {
      violations.push({
        file: fileLabel,
        rule: 'max-statements-per-line',
        message: `line ${line} packs ${count} sibling statements (max ${MAX_SIBLING_STATEMENTS_PER_LINE})`,
      });
    }
  }
}

function importedModule(node) {
  if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return node.moduleSpecifier;
  if (ts.isExternalModuleReference(node)) return node.expression;
  if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) return node.argument.literal;
  if (!ts.isCallExpression(node)) return undefined;
  const callee = node.expression;
  if (callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === 'require')) {
    return node.arguments[0];
  }
}

function checkCycles(graph, violations) {
  const visited = new Set();
  const stack = [];
  function visit(id) {
    const start = stack.indexOf(id);
    if (start >= 0) {
      const cycle = [...stack.slice(start), id].join(' -> ');
      violations.push({ file: graph.get(id).file, rule: 'dependency-cycle', message: cycle });
      return;
    }
    if (visited.has(id) || !graph.has(id)) return;
    visited.add(id);
    stack.push(id);
    for (const dep of graph.get(id).imports) visit(dep);
    stack.pop();
  }
  for (const id of graph.keys()) visit(id);
}

export function checkArchitecture(rootDir = process.cwd()) {
  const srcDir = path.join(rootDir, 'src');
  const violations = [];
  if (!fs.existsSync(srcDir)) {
    return { ok: true, filesChecked: 0, violations };
  }

  const files = collectSourceFiles(srcDir);
  const graph = new Map();

  for (const file of files) {
    const rel = toPosix(path.relative(srcDir, file));
    const fileLabel = `src/${rel}`;
    const content = fs.readFileSync(file, 'utf8');
    const lines = countLines(content);

    if (lines > MAX_FILE_LINES) {
      violations.push({
        file: fileLabel,
        rule: 'max-file-lines',
        message: `${lines} lines exceeds limit of ${MAX_FILE_LINES}`,
      });
    }

    const imports = new Set();
    graph.set(`src/${rel.replace(/\.(ts|js|mjs)$/, '')}`, { file: fileLabel, imports });
    const sf = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true);
    const visit = (node) => {
      const spec = importedModule(node);
      if (spec && ts.isStringLiteralLike(spec)) {
        const targetSpec = spec.text;
        if (targetSpec.startsWith('node:')) {
          // Built-in Node.js modules are allowed.
        } else if (targetSpec.startsWith('.')) {
          const resolved = path.resolve(path.dirname(file), targetSpec);
          const targetRel = toPosix(path.relative(srcDir, resolved));
          if (targetRel.startsWith('..') || path.isAbsolute(targetRel)) {
            violations.push({
              file: fileLabel,
              rule: 'dependency-direction',
              message: `escapes src/ boundary (${targetSpec})`,
            });
          } else {
            imports.add(`src/${targetRel.replace(/\.(ts|js|mjs)$/, '')}`);
          }
        } else {
          violations.push({
            file: fileLabel,
            rule: 'no-external-packages',
            message: `src/ must have zero external npm dependencies (found '${targetSpec}')`,
          });
        }
      }
      checkSiblingStatements(sf, node, fileLabel, violations);
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  checkCycles(graph, violations);

  return {
    ok: violations.length === 0,
    filesChecked: files.length,
    violations,
  };
}

const resolveReal = (p) => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
const isCli = Boolean(process.argv[1]) && resolveReal(process.argv[1]) === resolveReal(fileURLToPath(import.meta.url));
if (isCli) {
  const result = checkArchitecture(process.cwd());
  if (!result.ok) {
    console.error(`Architecture check failed with ${result.violations.length} violation(s):`);
    for (const v of result.violations) {
      console.error(`- [${v.rule}] ${v.file}: ${v.message}`);
    }
    process.exit(1);
  }
  console.log(`Architecture check passed (${result.filesChecked} src file(s)).`);
}
