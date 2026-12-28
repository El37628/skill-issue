import fs from 'node:fs';

function normalizePyName(name) {
  return String(name ?? '').trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function setVersionIfAbsent(map, name, version) {
  const k = String(name ?? '').trim();
  const v = String(version ?? '').trim();
  if (!k || !v || map.has(k)) return;
  map.set(k, v);
}

export function parsePackageLock(filePath) {
  const versions = new Map();
  if (!filePath || !fs.existsSync(filePath)) return versions;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return versions;
    if (parsed.packages && typeof parsed.packages === 'object') {
      for (const [key, entry] of Object.entries(parsed.packages)) {
        if (!key || !entry || typeof entry.version !== 'string') continue;
        const idx = key.lastIndexOf('node_modules/');
        if (idx === -1) continue;
        const pkgName = key.slice(idx + 'node_modules/'.length);
        if (pkgName) setVersionIfAbsent(versions, pkgName, entry.version);
      }
    }
    if (parsed.dependencies && typeof parsed.dependencies === 'object') {
      for (const [name, entry] of Object.entries(parsed.dependencies)) {
        if (entry && typeof entry.version === 'string') {
          setVersionIfAbsent(versions, name, entry.version);
        }
      }
    }
  } catch {
    return versions;
  }
  return versions;
}

function splitNameAtVersion(rawKey) {
  const cleaned = String(rawKey ?? '').trim().replace(/^['"]|['"]$/g, '').replace(/\([^)]*\).*$/, '').replace(/^\//, '');
  if (!cleaned) return null;
  const atIdx = cleaned.startsWith('@') ? cleaned.indexOf('@', 1) : cleaned.indexOf('@');
  if (atIdx <= 0) return null;
  const name = cleaned.slice(0, atIdx);
  const ver = cleaned.slice(atIdx + 1).replace(/^['"]|['"]$/g, '');
  if (!name || !/^\d/.test(ver)) return null;
  return { name, version: ver };
}

export function parsePnpmLock(filePath) {
  const versions = new Map();
  if (!filePath || !fs.existsSync(filePath)) return versions;
  try {
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
    let section = null;
    let currentDep = null;
    for (const raw of lines) {
      if (!raw.trim() || raw.trim().startsWith('#')) continue;
      const topMatch = raw.match(/^([A-Za-z][A-Za-z0-9_-]*):\s*$/);
      if (topMatch) {
        section = topMatch[1];
        currentDep = null;
        continue;
      }
      if (section === 'packages') {
        const pkgMatch = raw.match(/^\s{2}(['"]?\/?@?[^:'"\s][^:]*?['"]?):\s*$/);
        if (pkgMatch) {
          const split = splitNameAtVersion(pkgMatch[1]);
          if (split) setVersionIfAbsent(versions, split.name, split.version);
        }
      } else if (section === 'importers') {
        const depMatch = raw.match(/^\s{6}(['"]?@?[^:'"\s]+['"]?):\s*$/);
        if (depMatch) {
          currentDep = depMatch[1].replace(/^['"]|['"]$/g, '');
          continue;
        }
        if (currentDep) {
          const verMatch = raw.match(/^\s{8}version:\s*['"]?([0-9][^\s'"(]*)/);
          if (verMatch) {
            setVersionIfAbsent(versions, currentDep, verMatch[1]);
            currentDep = null;
          }
        }
      }
    }
  } catch {
    return versions;
  }
  return versions;
}

export function parseYarnLock(filePath) {
  const versions = new Map();
  if (!filePath || !fs.existsSync(filePath)) return versions;
  try {
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
    let currentNames = [];
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (!/^\s/.test(raw) && trimmed.endsWith(':')) {
        currentNames = [];
        const header = trimmed.slice(0, -1);
        for (const part of header.split(',')) {
          const spec = part.trim().replace(/^['"]|['"]$/g, '');
          if (!spec) continue;
          const atIdx = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
          if (atIdx > 0) currentNames.push(spec.slice(0, atIdx));
        }
        continue;
      }
      if (currentNames.length > 0) {
        const verMatch = trimmed.match(/^version:?\s+['"]?([^'"\s]+)['"]?$/);
        if (verMatch && /^\d/.test(verMatch[1])) {
          for (const n of currentNames) setVersionIfAbsent(versions, n, verMatch[1]);
          currentNames = [];
        }
      }
    }
  } catch {
    return versions;
  }
  return versions;
}

export function parseUvLock(filePath) {
  const versions = new Map();
  if (!filePath || !fs.existsSync(filePath)) return versions;
  try {
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
    let inPkg = false;
    let curName = null;
    let curVer = null;
    const flush = () => {
      if (curName && curVer) {
        setVersionIfAbsent(versions, normalizePyName(curName), curVer);
      }
      curName = null;
      curVer = null;
    };
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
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
      const nm = line.match(/^name\s*=\s*['"]([^'"]+)['"]/);
      if (nm) curName = nm[1];
      const vm = line.match(/^version\s*=\s*['"]([^'"]+)['"]/);
      if (vm) curVer = vm[1];
    }
    flush();
  } catch {
    return versions;
  }
  return versions;
}
