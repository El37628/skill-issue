import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { extractAmbientModules, inspectNodePackage, isDtsFile, parsePackageJson, stripCommentsPreserveLines } from './node-inspector.mjs';
import { discoverPythonVenv, inspectPythonVenv, normalizePyName } from './python-inspector.mjs';
import { parseCargoLock, parseCargoToml } from './rust-inspector.mjs';

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function expandWorkspacePattern(root, pattern) {
  const cleaned = String(pattern ?? '').trim().replace(/^['"]|['"]$/g, '').replaceAll('\\', '/').replace(/\/+$/, '');
  if (!cleaned || cleaned.startsWith('!')) return [];
  if (!cleaned.includes('*')) {
    const abs = path.resolve(root, cleaned);
    return fs.existsSync(abs) && fs.statSync(abs).isDirectory() ? [abs] : [];
  }
  const starIdx = cleaned.indexOf('*');
  const baseRel = cleaned.slice(0, starIdx).replace(/\/+$/, '');
  const baseDir = path.resolve(root, baseRel || '.');
  if (!fs.existsSync(baseDir) || !fs.statSync(baseDir).isDirectory()) return [];

  const results = [];
  try {
    for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'target') continue;
      results.push(path.join(baseDir, entry.name));
    }
  } catch {
    return [];
  }
  return results;
}

function parsePnpmWorkspaceYaml(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const patterns = [];
  let inPackages = false;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '');
    if (/^\s*packages\s*:\s*$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages) {
      const m = line.match(/^\s*-\s+(.+)$/);
      if (m) {
        patterns.push(m[1].trim().replace(/^['"]|['"]$/g, ''));
      } else if (line.trim() && !/^\s/.test(line)) {
        inPackages = false;
      }
    }
  }
  return patterns;
}

function parseCargoWorkspaceMembers(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const members = [];
  let inWorkspace = false;
  let inMembers = false;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) {
      inWorkspace = sec[1].trim() === 'workspace';
      inMembers = false;
      continue;
    }
    if (!inWorkspace) continue;
    if (inMembers) {
      for (const m of line.matchAll(/['"]([^'"]+)['"]/g)) members.push(m[1]);
      if (line.includes(']')) inMembers = false;
      continue;
    }
    if (/^members\s*=/.test(line)) {
      const rhs = line.slice(line.indexOf('=') + 1).trim();
      for (const m of rhs.matchAll(/['"]([^'"]+)['"]/g)) members.push(m[1]);
      if (rhs.includes('[') && !rhs.includes(']')) inMembers = true;
    }
  }
  return members;
}

export function discoverWorkspaces(root) {
  const seen = new Set();
  const workspaces = [];

  const addMember = (dir, ecosystem) => {
    const abs = path.resolve(dir);
    const key = `${ecosystem}:${process.platform === 'win32' ? abs.toLowerCase() : abs}`;
    if (seen.has(key)) return;
    if (ecosystem === 'node') {
      const pj = parsePackageJson(path.join(abs, 'package.json'));
      if (!pj.ok) return;
      seen.add(key);
      workspaces.push({
        path: abs,
        relPath: path.relative(root, abs).split(path.sep).join('/') || '.',
        ecosystem: 'node',
        name: pj.name ?? path.basename(abs),
      });
    } else if (ecosystem === 'rust') {
      const ct = parseCargoToml(path.join(abs, 'Cargo.toml'));
      if (!ct.exists) return;
      seen.add(key);
      workspaces.push({
        path: abs,
        relPath: path.relative(root, abs).split(path.sep).join('/') || '.',
        ecosystem: 'rust',
        name: ct.packageName ?? path.basename(abs),
      });
    }
  };

  const rootPkg = parsePackageJson(path.join(root, 'package.json'));
  if (rootPkg.ok && rootPkg.raw.workspaces) {
    const patterns = Array.isArray(rootPkg.raw.workspaces)
      ? rootPkg.raw.workspaces
      : (Array.isArray(rootPkg.raw.workspaces.packages) ? rootPkg.raw.workspaces.packages : []);
    for (const pat of patterns) {
      for (const dir of expandWorkspacePattern(root, pat)) addMember(dir, 'node');
    }
  }

  for (const pat of parsePnpmWorkspaceYaml(path.join(root, 'pnpm-workspace.yaml'))) {
    for (const dir of expandWorkspacePattern(root, pat)) addMember(dir, 'node');
  }

  for (const pat of parseCargoWorkspaceMembers(path.join(root, 'Cargo.toml'))) {
    for (const dir of expandWorkspacePattern(root, pat)) addMember(dir, 'rust');
  }

  workspaces.sort((a, b) => asciiCompare(a.ecosystem, b.ecosystem) || asciiCompare(a.relPath, b.relPath));
  return workspaces;
}

function extractBraceBlock(text, startIdx) {
  const openIdx = text.indexOf('{', startIdx);
  if (openIdx === -1) return null;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) return text.slice(startIdx, i + 1);
    }
  }
  return text.slice(startIdx, Math.min(text.length, startIdx + 400));
}

function extractDtsSymbolDeclaration(text, symName) {
  const esc = escapeRegExp(symName);
  const sigs = [];

  // Function/const/let/var/type declarations
  const lineRe = new RegExp(`^\\s*(?:export\\s+)?(?:declare\\s+)?(?:async\\s+)?(?:function\\*?|const|let|var|type)\\s+${esc}\\b[^;\\n]*(?:;|\\n)?`, 'gm');
  let m;
  while ((m = lineRe.exec(text)) !== null) {
    sigs.push(m[0].trim());
  }

  // interface / class / enum / namespace block declarations
  const blockRe = new RegExp(`^\\s*(?:export\\s+)?(?:declare\\s+)?(?:abstract\\s+)?(?:interface|class|enum|namespace)\\s+${esc}\\b`, 'gm');
  while ((m = blockRe.exec(text)) !== null) {
    const block = extractBraceBlock(text, m.index);
    if (block) {
      sigs.push(block.trim().split(/\r?\n/).slice(0, 16).join('\n'));
    }
  }

  return sigs;
}

function collectDtsFiles(entryFile, visited = new Set(), out = []) {
  if (!entryFile || !fs.existsSync(entryFile)) return out;
  let real;
  try { real = fs.realpathSync(entryFile); } catch { real = path.resolve(entryFile); }
  if (visited.has(real)) return out;
  visited.add(real);
  let raw;
  try { raw = fs.readFileSync(real, 'utf8'); } catch { return out; }
  const text = stripCommentsPreserveLines(raw);
  out.push({ file: real, text });

  const dir = path.dirname(real);
  const fromDts = isDtsFile(real);
  const reExp = /^\s*export\s+(?:type\s+)?(?:\*|\{[^}]*\})\s+from\s+['"](\.[^'"]+)['"]/gm;
  let m;
  while ((m = reExp.exec(text)) !== null) {
    const rawBase = path.resolve(dir, m[1]);
    const candidates = [];
    if (fromDts && /\.[mc]?js$/i.test(rawBase)) {
      candidates.push(rawBase.replace(/\.([mc])?js$/i, '.d.$1ts'));
    }
    candidates.push(rawBase, `${rawBase}.d.ts`, `${rawBase}.d.mts`, path.join(rawBase, 'index.d.ts'));
    for (const cand of candidates) {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        collectDtsFiles(cand, visited, out);
        break;
      }
    }
  }
  return out;
}

function lookupNodeSignature(root, pkgName, symbolName) {
  const pkgInfo = inspectNodePackage(root, pkgName);
  if (!pkgInfo.installed) return null;

  if (!symbolName) {
    const list = [...pkgInfo.symbols].sort(asciiCompare).slice(0, 25);
    return {
      found: true,
      ecosystem: 'node',
      package: pkgInfo.name,
      version: pkgInfo.version,
      symbol: null,
      signatures: list.map((sym) => {
        const kind = pkgInfo.symbolKinds?.get(sym) ?? 'unknown';
        return `${kind} ${sym}`;
      }),
      relatedTypes: [],
      source: pkgInfo.entryFile ?? pkgInfo.pkgDir,
    };
  }

  if (!pkgInfo.entryFile) {
    return {
      found: false,
      ecosystem: 'node',
      package: pkgInfo.name,
      version: pkgInfo.version,
      symbol: symbolName,
      signatures: [],
      relatedTypes: [],
      source: pkgInfo.pkgDir,
    };
  }

  const dtsFiles = collectDtsFiles(pkgInfo.entryFile);
  const searchTexts = [];
  for (const df of dtsFiles) {
    searchTexts.push({ file: df.file, text: df.text });
    const ambient = extractAmbientModules(df.text);
    const modBody = ambient.get(pkgName);
    if (modBody) {
      searchTexts.push({ file: df.file, text: modBody });
    }
  }

  let signatures = [];
  let sourceFile = pkgInfo.entryFile;
  for (const df of searchTexts) {
    const found = extractDtsSymbolDeclaration(df.text, symbolName);
    if (found.length > 0) {
      signatures = found;
      sourceFile = df.file;
      break;
    }
  }

  // Pull up to 3 directly referenced local interface/type declarations
  const relatedTypes = [];
  if (signatures.length > 0) {
    const sigText = signatures.join('\n');
    const seenRel = new Set([symbolName]);
    for (const idMatch of sigText.matchAll(/\b([A-Z][A-Za-z0-9_]*)\b/g)) {
      const id = idMatch[1];
      if (seenRel.has(id) || relatedTypes.length >= 3) continue;
      seenRel.add(id);
      for (const df of searchTexts) {
        const rel = extractDtsSymbolDeclaration(df.text, id);
        if (rel.length > 0) {
          relatedTypes.push(rel[0]);
          break;
        }
      }
    }
  }

  return {
    found: signatures.length > 0,
    ecosystem: 'node',
    package: pkgInfo.name,
    version: pkgInfo.version,
    symbol: symbolName,
    signatures,
    relatedTypes,
    source: sourceFile,
  };
}

function lookupPythonSignature(root, pkgName, symbolName) {
  const venv = discoverPythonVenv(root);
  if (!venv) return null;
  const pkgs = inspectPythonVenv(venv.sitePackages);
  const norm = normalizePyName(pkgName);
  const info = pkgs.get(norm);
  if (!info) return null;

  const initPath = path.join(venv.sitePackages, norm.replaceAll('-', '_'), '__init__.py');
  if (!symbolName) {
    return {
      found: true,
      ecosystem: 'python',
      package: info.name,
      version: info.version,
      symbol: null,
      signatures: info.exports.slice(0, 25),
      relatedTypes: [],
      source: initPath,
    };
  }
  if (!fs.existsSync(initPath)) {
    return {
      found: false,
      ecosystem: 'python',
      package: info.name,
      version: info.version,
      symbol: symbolName,
      signatures: [],
      relatedTypes: [],
      source: initPath,
    };
  }

  const lines = fs.readFileSync(initPath, 'utf8').split(/\r?\n/);
  const esc = escapeRegExp(symbolName);
  const defRe = new RegExp(`^((?:async\\s+)?(?:def|class)\\s+${esc}\\b[^\\n]*)`);
  const signatures = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(defRe);
    if (!m) continue;
    const block = [m[1].trim()];
    const nextLine = (lines[i + 1] ?? '').trim();
    const docMatch = nextLine.match(/^(?:"""|''')([^"']*)/);
    if (docMatch && docMatch[1].trim()) {
      block.push(`    """${docMatch[1].trim()}"""`);
    }
    signatures.push(block.join('\n'));
    break;
  }

  return {
    found: signatures.length > 0,
    ecosystem: 'python',
    package: info.name,
    version: info.version,
    symbol: symbolName,
    signatures,
    relatedTypes: [],
    source: initPath,
  };
}

function findCargoCrateSource(crateName, version, registryDir) {
  if (!registryDir || !fs.existsSync(registryDir)) return null;
  const targetFolder = `${crateName}-${version}`;
  const direct = path.join(registryDir, targetFolder, 'src', 'lib.rs');
  if (fs.existsSync(direct)) return direct;
  try {
    for (const sub of fs.readdirSync(registryDir, { withFileTypes: true })) {
      if (!sub.isDirectory()) continue;
      const nested = path.join(registryDir, sub.name, targetFolder, 'src', 'lib.rs');
      if (fs.existsSync(nested)) return nested;
    }
  } catch {
    return null;
  }
  return null;
}

function lookupRustSignature(root, crateName, symbolName, options = {}) {
  const lockPath = path.join(root, 'Cargo.lock');
  if (!fs.existsSync(lockPath)) return null;
  const locked = parseCargoLock(lockPath);
  const norm = String(crateName).toLowerCase().replaceAll('_', '-');
  const versions = locked.get(norm);
  if (!versions || versions.length === 0) return null;

  const version = versions[0];
  const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
  const registryDir = options.cargoRegistryDir ?? path.join(cargoHome, 'registry', 'src');
  const libRs = findCargoCrateSource(norm, version, registryDir) ?? findCargoCrateSource(crateName, version, registryDir);
  if (!libRs) {
    return {
      found: false,
      ecosystem: 'rust',
      package: crateName,
      version,
      symbol: symbolName ?? null,
      signatures: [],
      relatedTypes: [],
      source: registryDir,
    };
  }

  const text = fs.readFileSync(libRs, 'utf8');
  if (!symbolName) {
    const pubs = [];
    for (const m of text.matchAll(/^\s*pub\s+(?:async\s+)?(?:fn|struct|enum|trait)\s+([A-Za-z_][\w]*)/gm)) {
      pubs.push(m[1]);
      if (pubs.length >= 25) break;
    }
    return {
      found: pubs.length > 0,
      ecosystem: 'rust',
      package: crateName,
      version,
      symbol: null,
      signatures: pubs,
      relatedTypes: [],
      source: libRs,
    };
  }

  const esc = escapeRegExp(symbolName);
  const sigRe = new RegExp(`^\\s*pub(?:\\([^)]*\\))?\\s+(?:async\\s+)?(?:unsafe\\s+)?(?:fn|struct|enum|trait)\\s+${esc}\\b[^;{]*`, 'gm');
  const signatures = [];
  let m;
  while ((m = sigRe.exec(text)) !== null) {
    signatures.push(m[0].trim());
  }

  return {
    found: signatures.length > 0,
    ecosystem: 'rust',
    package: crateName,
    version,
    symbol: symbolName,
    signatures,
    relatedTypes: [],
    source: libRs,
  };
}

function lookupGoSignature(root, pkgName, symbolName, options = {}) {
  if (options.noGoDoc || !fs.existsSync(path.join(root, 'go.mod'))) return null;
  try {
    const args = symbolName ? ['doc', pkgName, symbolName] : ['doc', '-short', pkgName];
    const out = execFileSync('go', args, {
      cwd: root,
      timeout: 5000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (!out) return null;
    return {
      found: true,
      ecosystem: 'go',
      package: pkgName,
      version: null,
      symbol: symbolName ?? null,
      signatures: out.split(/\r?\n/).slice(0, 20),
      relatedTypes: [],
      source: 'go doc',
    };
  } catch {
    return null;
  }
}

export function lookupSignature(root, pkgName, symbolName = null, options = {}) {
  const nodeRes = lookupNodeSignature(root, pkgName, symbolName);
  if (nodeRes) return nodeRes;
  const pyRes = lookupPythonSignature(root, pkgName, symbolName);
  if (pyRes) return pyRes;
  const rustRes = lookupRustSignature(root, pkgName, symbolName, options);
  if (rustRes) return rustRes;
  const goRes = lookupGoSignature(root, pkgName, symbolName, options);
  if (goRes) return goRes;
  return {
    found: false,
    ecosystem: 'unknown',
    package: pkgName,
    version: null,
    symbol: symbolName,
    signatures: [],
    relatedTypes: [],
    source: null,
  };
}
