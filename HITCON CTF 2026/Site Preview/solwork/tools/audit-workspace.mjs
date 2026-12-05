import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptPath = fileURLToPath(import.meta.url);
const defaultRoot = path.resolve(path.dirname(scriptPath), '..');
const skipped = new Set([
  '.git', '.agents', '.aws', '.codex', '.ctf-secrets', '.local',
  'node_modules', '.next', '.venv', 'venv', '__pycache__', 'output',
]);
const sourceExtensions = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.sh']);

// Read-only heuristic audit: never execute project code or follow symlinks.
export function auditWorkspace(directory = defaultRoot) {
  const root = fs.realpathSync(directory);
  const issues = [];
  const stats = { sourceFiles: 0, localImports: 0, documentLinks: 0, remoteFileUrls: 0, systemPaths: 0 };
  const inside = target => {
    const relative = path.relative(root, target);
    return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
  };
  const issue = (file, line, kind) => issues.push({ file: path.relative(root, file), line, kind });
  const lineAt = (text, offset) => text.slice(0, offset).split('\n').length;

  function checkReference(file, line, target, extensions, allowDirectory = false) {
    if (!inside(target)) {
      issue(file, line, 'reference-outside-workspace');
      return;
    }
    for (const extension of extensions) {
      const candidate = target + extension;
      try {
        const resolved = fs.realpathSync(candidate);
        if (!inside(resolved)) {
          issue(file, line, 'reference-through-external-symlink');
          return;
        }
        const stat = fs.statSync(resolved);
        if (stat.isFile() || (allowDirectory && stat.isDirectory())) return;
      } catch (error) {
        if (!['ENOENT', 'ENOTDIR'].includes(error.code)) throw error;
      }
    }
    issue(file, line, 'missing-local-reference');
  }

  function inspect(file) {
    const extension = path.extname(file);
    if (extension !== '.md' && !sourceExtensions.has(extension)) return;
    const text = fs.readFileSync(file, 'utf8');
    if (extension === '.md') {
      for (const match of text.matchAll(/\[[^\]\n]*\]\(([^)\n]+)\)/g)) {
        const raw = match[1].trim().replace(/^<|>$/g, '');
        if (/^(?:[a-z][a-z\d+.-]*:|#|\/\/)/i.test(raw)) continue;
        const ref = raw.split('#')[0];
        if (!ref) continue;
        stats.documentLinks++;
        checkReference(file, lineAt(text, match.index), path.resolve(path.dirname(file), ref), [''], true);
      }
      return;
    }

    stats.sourceFiles++;
    for (const match of text.matchAll(/(["'`])([^"'`\r\n]*)\1/g)) {
      const value = match[2];
      if (value.startsWith('file://') && value.length > 7) {
        stats.remoteFileUrls++;
      } else if (/^\/(?:usr|bin|sbin|opt)\//.test(value)) {
        stats.systemPaths++;
      } else if (/^(?:\/(?:tmp|home|Users|var|mnt|media|private)\/|[A-Za-z]:[\\/]|~\/)/.test(value)) {
        issue(file, lineAt(text, match.index), 'absolute-host-path');
      }
    }

    if (!['.js', '.mjs', '.cjs', '.ts', '.tsx'].includes(extension)) return;
    const imports = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s*|\brequire\s*\(\s*)['"]([^'"]+)['"]/g;
    for (const match of text.matchAll(imports)) {
      const ref = match[1];
      if (!ref.startsWith('.') && !ref.startsWith('@/')) continue;
      stats.localImports++;
      const target = ref.startsWith('@/')
        ? path.resolve(root, 'backup-extracted', 'src', ref.slice(2))
        : path.resolve(path.dirname(file), ref);
      checkReference(file, lineAt(text, match.index), target,
        ['', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.json', '.css', '/index.ts', '/index.tsx', '/index.js']);
    }
  }

  function walk(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const file = path.join(directory, entry.name);
      if (skipped.has(entry.name)) continue;
      if (entry.isSymbolicLink()) {
        try {
          if (!inside(fs.realpathSync(file))) issue(file, 1, 'external-symlink');
        } catch (error) {
          if (error.code === 'ENOENT') issue(file, 1, 'broken-symlink');
          else throw error;
        }
      } else if (entry.isDirectory()) {
        walk(file);
      } else if (entry.isFile()) {
        inspect(file);
      }
    }
  }

  walk(root);
  return { stats, issues };
}

if (process.argv[1] && path.resolve(process.argv[1]) === scriptPath) {
  const report = auditWorkspace();
  console.log(`Checked ${report.stats.sourceFiles} source files, ${report.stats.localImports} local imports, and ${report.stats.documentLinks} document links.`);
  console.log(`Classified separately: ${report.stats.remoteFileUrls} file URLs and ${report.stats.systemPaths} system executable paths.`);
  for (const issue of report.issues) console.log(`${issue.file}:${issue.line}: ${issue.kind}`);
  console.log(report.issues.length ? `${report.issues.length} unresolved portability findings.` : 'No findings within the documented static checks.');
  process.exitCode = report.issues.length ? 1 : 0;
}
