import fs from 'node:fs';
import path from 'node:path';

export const RUST_EXTENSIONS = new Set(['.rs']);

const RUST_BUILTINS = new Set([
  'std', 'core', 'alloc', 'crate', 'self', 'super', 'proc_macro', 'test',
]);

function normalizeCrateName(name) {
  return String(name ?? '').trim().toLowerCase().replaceAll('_', '-');
}

function stripTomlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function parseInlineTomlTable(raw) {
  const inner = raw.trim().slice(1, -1);
  const out = {};
  const versionMatch = inner.match(/\bversion\s*=\s*['"]([^'"]+)['"]/);
  if (versionMatch) out.version = versionMatch[1];
  const pkgMatch = inner.match(/\bpackage\s*=\s*['"]([^'"]+)['"]/);
  if (pkgMatch) out.package = pkgMatch[1];
  if (/\bworkspace\s*=\s*true\b/.test(inner)) out.workspace = true;
  if (/\bpath\s*=\s*['"]/.test(inner)) out.pathDep = true;
  if (/\bgit\s*=\s*['"]/.test(inner)) out.gitDep = true;
  return out;
}

export function parseCargoToml(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, packageName: null, version: null, edition: null, dependencies: [] };
  }
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  let packageName = null;
  let version = null;
  let edition = null;
  let section = '';
  const depMap = new Map();

  for (const rawLine of lines) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }

    if (section === 'package') {
      const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*['"]([^'"]+)['"]/);
      if (!kv) continue;
      if (kv[1] === 'name') packageName = kv[2];
      else if (kv[1] === 'version') version = kv[2];
      else if (kv[1] === 'edition') edition = kv[2];
      continue;
    }

    const isDev = section === 'dev-dependencies' || /^target\..*\.dev-dependencies$/.test(section);
    const isBuild = section === 'build-dependencies' || /^target\..*\.build-dependencies$/.test(section);
    const isDepSection = (
      section === 'dependencies' ||
      section === 'workspace.dependencies' ||
      isDev ||
      isBuild ||
      /^target\..*\.dependencies$/.test(section)
    );
    if (!isDepSection) continue;

    const dottedMatch = line.match(/^([A-Za-z0-9_-]+)\.(version|package)\s*=\s*['"]([^'"]+)['"]/);
    if (dottedMatch) {
      const alias = dottedMatch[1];
      const existing = depMap.get(alias) ?? { alias, pkgName: alias, version: '*', dev: isDev, build: isBuild, workspace: false };
      if (dottedMatch[2] === 'version') existing.version = dottedMatch[3];
      else if (dottedMatch[2] === 'package') existing.pkgName = dottedMatch[3];
      depMap.set(alias, existing);
      continue;
    }

    const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const alias = kv[1];
    const rhs = kv[2].trim();

    if (rhs.startsWith('"') || rhs.startsWith('\'')) {
      const ver = rhs.slice(1, -1);
      depMap.set(alias, { alias, pkgName: alias, version: ver, dev: isDev, build: isBuild, workspace: false });
    } else if (rhs.startsWith('{') && rhs.endsWith('}')) {
      const tbl = parseInlineTomlTable(rhs);
      depMap.set(alias, {
        alias,
        pkgName: tbl.package ?? alias,
        version: tbl.version ?? (tbl.workspace ? 'workspace' : (tbl.pathDep ? 'path' : (tbl.gitDep ? 'git' : '*'))),
        dev: isDev,
        build: isBuild,
        workspace: Boolean(tbl.workspace),
      });
    }
  }

  return {
    exists: true,
    packageName,
    version,
    edition,
    dependencies: [...depMap.values()],
  };
}

export function parseCargoLock(filePath) {
  const locked = new Map();
  if (!fs.existsSync(filePath)) return locked;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  let inPkg = false;
  let curName = null;
  let curVersion = null;

  const flush = () => {
    if (curName && curVersion) {
      const norm = normalizeCrateName(curName);
      const list = locked.get(norm) ?? [];
      if (!list.includes(curVersion)) list.push(curVersion);
      locked.set(norm, list);
    }
    curName = null;
    curVersion = null;
  };

  for (const rawLine of lines) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;
    if (line === '[[package]]') {
      flush();
      inPkg = true;
      continue;
    }
    if (line.startsWith('[')) {
      flush();
      inPkg = false;
      continue;
    }
    if (!inPkg) continue;
    const kv = line.match(/^(name|version)\s*=\s*['"]([^'"]+)['"]/);
    if (!kv) continue;
    if (kv[1] === 'name') curName = kv[2];
    else if (kv[1] === 'version') curVersion = kv[2];
  }
  flush();

  return locked;
}

function parseCargoReqConstraint(req) {
  const s = String(req ?? '').trim();
  if (!s || s === '*' || s === 'workspace' || s === 'path' || s === 'git' || /[,<>|]/.test(s)) return null;
  const m = s.match(/^[~^=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return { major: Number(m[1]), minor: m[2] !== undefined ? Number(m[2]) : null };
}

function versionMatchesCargoReq(ver, req) {
  const m = String(ver ?? '').match(/^(\d+)(?:\.(\d+))?/);
  if (!m) return true;
  const vMajor = Number(m[1]);
  const vMinor = m[2] !== undefined ? Number(m[2]) : 0;
  if (vMajor !== req.major) return false;
  if (req.major === 0 && req.minor !== null && vMinor !== req.minor) return false;
  return true;
}

export function inspectRustWorkspace(root) {
  const tomlPath = path.join(root, 'Cargo.toml');
  const parsed = parseCargoToml(tomlPath);
  if (!parsed.exists) return null;

  const lockPath = path.join(root, 'Cargo.lock');
  const hasLock = fs.existsSync(lockPath);
  const locked = hasLock ? parseCargoLock(lockPath) : new Map();
  const findings = [];
  const crates = [];

  for (const dep of parsed.dependencies) {
    const norm = normalizeCrateName(dep.pkgName);
    const versions = locked.get(norm) ?? [];
    const installed = versions.length > 0 ? versions.join(', ') : null;
    crates.push({
      name: dep.alias,
      pkgName: dep.pkgName,
      normalized: norm,
      declared: dep.version,
      installed,
      versions,
      dev: dep.dev,
    });

    if (hasLock && !dep.dev && !dep.build && versions.length > 0) {
      const req = parseCargoReqConstraint(dep.version);
      if (req && !versions.some((v) => versionMatchesCargoReq(v, req))) {
        findings.push({
          rule: 'VERSION_MISMATCH',
          severity: 'MEDIUM',
          file: 'Cargo.toml',
          line: 1,
          message: `Declared "${dep.pkgName}" = "${dep.version}", but Cargo.lock has ${versions.join(', ')}.`,
        });
      }
    }
  }

  return {
    packageName: parsed.packageName,
    normalizedPackageName: parsed.packageName ? normalizeCrateName(parsed.packageName) : null,
    version: parsed.version,
    edition: parsed.edition,
    hasLock,
    crates,
    findings,
  };
}

function stripRustCommentsPreserveLines(source) {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i++;
      }
      i += 2;
      continue;
    }
    if (ch === '"') inString = true;
    out += ch;
    i++;
  }
  return out;
}

export function parseRustImports(content) {
  const cleaned = stripRustCommentsPreserveLines(String(content ?? ''));
  const lines = cleaned.split(/\r?\n/);
  const imports = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    const lineNo = i + 1;

    const useMatch = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?use\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)(?:::|\s*;|\s+as\s+)/);
    if (useMatch) {
      const crateName = useMatch[1];
      if (!RUST_BUILTINS.has(crateName)) {
        imports.push({ crate: crateName, normalized: normalizeCrateName(crateName), line: lineNo });
      }
      continue;
    }

    const extMatch = trimmed.match(/^extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (extMatch) {
      const crateName = extMatch[1];
      if (!RUST_BUILTINS.has(crateName)) {
        imports.push({ crate: crateName, normalized: normalizeCrateName(crateName), line: lineNo });
      }
    }
  }

  return imports;
}
