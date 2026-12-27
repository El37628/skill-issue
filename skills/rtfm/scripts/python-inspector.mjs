import fs from 'node:fs';
import path from 'node:path';

export const PYTHON_EXTENSIONS = new Set(['.py']);

const PYTHON_STDLIB = new Set([
  '__future__', 'abc', 'argparse', 'asyncio', 'base64', 'collections', 'concurrent',
  'contextlib', 'copy', 'csv', 'dataclasses', 'datetime', 'decimal', 'enum',
  'functools', 'glob', 'gzip', 'hashlib', 'hmac', 'html', 'http', 'importlib',
  'inspect', 'io', 'itertools', 'json', 'logging', 'math', 'multiprocessing',
  'operator', 'os', 'pathlib', 'pickle', 'platform', 'pprint', 'queue', 'random',
  're', 'secrets', 'shlex', 'shutil', 'signal', 'socket', 'sqlite3', 'ssl', 'stat',
  'string', 'subprocess', 'sys', 'tempfile', 'textwrap', 'threading', 'time',
  'timeit', 'tomllib', 'traceback', 'types', 'typing', 'unittest', 'urllib',
  'uuid', 'warnings', 'weakref', 'xml', 'zipfile', 'zlib',
]);

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function normalizePyName(name) {
  return String(name ?? '').trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function parsePyRequirementSpec(spec) {
  const cleaned = String(spec ?? '').split(';')[0].trim().replace(/^['"]|['"]$/g, '');
  if (!cleaned || cleaned.startsWith('#') || cleaned.startsWith('-')) return null;
  const m = cleaned.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/);
  if (!m) return null;
  return {
    name: m[1],
    normalized: normalizePyName(m[1]),
    constraint: m[2].trim() || '*',
  };
}

export function parseRequirementsTxt(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const reqs = [];
  for (const line of lines) {
    const noComment = line.split('#')[0].trim();
    if (!noComment || noComment.startsWith('-')) continue;
    const parsed = parsePyRequirementSpec(noComment);
    if (parsed) reqs.push(parsed);
  }
  return reqs;
}

export function parsePyprojectToml(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const reqs = [];
  let section = '';
  let inDepsArray = false;

  for (const rawLine of lines) {
    const noComment = rawLine.replace(/#.*$/, '').trim();
    if (!noComment) continue;

    if (inDepsArray) {
      if (noComment.includes(']')) {
        const before = noComment.slice(0, noComment.indexOf(']'));
        for (const item of before.match(/['"][^'"]+['"]/g) ?? []) {
          const parsed = parsePyRequirementSpec(item);
          if (parsed) reqs.push(parsed);
        }
        inDepsArray = false;
        continue;
      }
      for (const item of noComment.match(/['"][^'"]+['"]/g) ?? []) {
        const parsed = parsePyRequirementSpec(item);
        if (parsed) reqs.push(parsed);
      }
      continue;
    }

    const secMatch = noComment.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }

    if (section === 'project' && noComment.startsWith('dependencies')) {
      const eqIdx = noComment.indexOf('=');
      if (eqIdx === -1) continue;
      const rhs = noComment.slice(eqIdx + 1).trim();
      if (rhs.startsWith('[')) {
        for (const item of rhs.match(/['"][^'"]+['"]/g) ?? []) {
          const parsed = parsePyRequirementSpec(item);
          if (parsed) reqs.push(parsed);
        }
        if (!rhs.includes(']')) inDepsArray = true;
      }
      continue;
    }

    if (section === 'tool.poetry.dependencies') {
      const kv = noComment.match(/^([A-Za-z0-9._-]+)\s*=\s*(.+)$/);
      if (!kv) continue;
      if (kv[1].toLowerCase() === 'python') continue;
      const val = kv[2].trim().replace(/^['"]|['"]$/g, '');
      reqs.push({ name: kv[1], normalized: normalizePyName(kv[1]), constraint: val });
    }
  }

  return reqs;
}

export function discoverPythonVenv(root) {
  for (const name of ['.venv', 'venv', 'env']) {
    const venvDir = path.join(root, name);
    if (!fs.existsSync(venvDir)) continue;
    const winSite = path.join(venvDir, 'Lib', 'site-packages');
    if (fs.existsSync(winSite) && fs.statSync(winSite).isDirectory()) {
      return { venvDir, sitePackages: winSite };
    }
    const libDir = path.join(venvDir, 'lib');
    if (fs.existsSync(libDir) && fs.statSync(libDir).isDirectory()) {
      try {
        for (const sub of fs.readdirSync(libDir, { withFileTypes: true })) {
          if (sub.isDirectory() && sub.name.startsWith('python')) {
            const posixSite = path.join(libDir, sub.name, 'site-packages');
            if (fs.existsSync(posixSite) && fs.statSync(posixSite).isDirectory()) {
              return { venvDir, sitePackages: posixSite };
            }
          }
        }
      } catch {
        // Ignore unreadable lib dir.
      }
    }
  }
  return null;
}

function extractPythonExports(initPath) {
  if (!fs.existsSync(initPath)) return { exports: [], hasExplicitAll: false };
  let text;
  try {
    text = fs.readFileSync(initPath, 'utf8');
  } catch {
    return { exports: [], hasExplicitAll: false };
  }
  const allMatch = text.match(/__all__\s*=\s*\[([\s\S]*?)\]/);
  if (allMatch) {
    const items = [];
    for (const m of allMatch[1].matchAll(/['"]([A-Za-z_][\w]*)['"]/g)) {
      items.push(m[1]);
    }
    if (items.length > 0) return { exports: items, hasExplicitAll: true };
  }
  const syms = new Set();
  for (const m of text.matchAll(/^(?:class|def|async\s+def)\s+([A-Za-z][\w]*)/gm)) {
    syms.add(m[1]);
  }
  return { exports: [...syms].sort(asciiCompare), hasExplicitAll: false };
}

export function inspectPythonVenv(sitePackagesDir) {
  const packages = new Map();
  if (!sitePackagesDir || !fs.existsSync(sitePackagesDir)) {
    return packages;
  }
  let entries;
  try {
    entries = fs.readdirSync(sitePackagesDir, { withFileTypes: true });
  } catch {
    return packages;
  }

  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.endsWith('.dist-info')) continue;
    const metaPath = path.join(sitePackagesDir, entry.name, 'METADATA');
    if (!fs.existsSync(metaPath)) continue;
    let text;
    try {
      text = fs.readFileSync(metaPath, 'utf8');
    } catch {
      continue;
    }
    let name = null;
    let version = null;
    for (const line of text.split(/\r?\n/)) {
      if (line === '') break;
      if (!name && line.startsWith('Name:')) name = line.slice('Name:'.length).trim();
      else if (!version && line.startsWith('Version:')) version = line.slice('Version:'.length).trim();
      if (name && version) break;
    }
    if (!name || !version) continue;
    const norm = normalizePyName(name);
    const pkgModuleDir = path.join(sitePackagesDir, norm.replaceAll('-', '_'));
    const { exports: exportsList, hasExplicitAll } = extractPythonExports(path.join(pkgModuleDir, '__init__.py'));
    packages.set(norm, { name, version, exports: exportsList, hasExplicitAll });
  }

  return packages;
}

export function parsePythonImports(content) {
  const imports = [];
  const lines = String(content ?? '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].split('#')[0].trim();
    if (!line) continue;
    const lineNo = i + 1;

    const fromMatch = line.match(/^from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)$/);
    if (fromMatch) {
      const mod = fromMatch[1];
      if (mod.startsWith('.')) continue;
      const topPkg = mod.split('.')[0];
      if (PYTHON_STDLIB.has(topPkg)) continue;
      const rawNames = fromMatch[2].replace(/[()]/g, '').split(',');
      const names = [];
      for (const rawItem of rawNames) {
        const part = rawItem.trim();
        if (!part || part === '*') continue;
        const sym = part.split(/\s+as\s+/)[0].trim();
        if (/^[A-Za-z_][\w]*$/.test(sym)) names.push(sym);
      }
      imports.push({ module: mod, topPkg, normalized: normalizePyName(topPkg), names, line: lineNo, isTopLevelFrom: !mod.includes('.') });
      continue;
    }

    const impMatch = line.match(/^import\s+(.+)$/);
    if (impMatch) {
      for (const rawItem of impMatch[1].split(',')) {
        const part = rawItem.trim().split(/\s+as\s+/)[0].trim();
        if (!/^[A-Za-z_][\w.]*$/.test(part)) continue;
        const topPkg = part.split('.')[0];
        if (PYTHON_STDLIB.has(topPkg)) continue;
        imports.push({ module: part, topPkg, normalized: normalizePyName(topPkg), names: [], line: lineNo, isTopLevelFrom: false });
      }
    }
  }

  return imports;
}

export function isLocalPythonModule(topPkg, filePath, root) {
  for (const d of [path.dirname(filePath), root]) {
    if (fs.existsSync(path.join(d, `${topPkg}.py`))) return true;
    if (fs.existsSync(path.join(d, topPkg, '__init__.py'))) return true;
  }
  return false;
}
