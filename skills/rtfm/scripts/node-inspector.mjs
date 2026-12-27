import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';

export const JS_TS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const NODE_BUILTINS = new Set(
  builtinModules.flatMap((m) => (m.startsWith('node:') ? [m, m.slice(5)] : [m, `node:${m}`]))
);

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

export function parsePackageJson(filePath) {
  if (!fs.existsSync(filePath)) {
    return { ok: false, exists: false, dependencies: {}, devDependencies: {}, peerDependencies: {}, error: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        ok: false,
        exists: true,
        dependencies: {},
        devDependencies: {},
        peerDependencies: {},
        error: `Malformed package.json at ${filePath}: root must be an object.`,
      };
    }
    return {
      ok: true,
      exists: true,
      name: typeof parsed.name === 'string' ? parsed.name : null,
      version: typeof parsed.version === 'string' ? parsed.version : null,
      dependencies: parsed.dependencies && typeof parsed.dependencies === 'object' ? parsed.dependencies : {},
      devDependencies: parsed.devDependencies && typeof parsed.devDependencies === 'object' ? parsed.devDependencies : {},
      peerDependencies: parsed.peerDependencies && typeof parsed.peerDependencies === 'object' ? parsed.peerDependencies : {},
      raw: parsed,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      exists: true,
      dependencies: {},
      devDependencies: {},
      peerDependencies: {},
      error: `Failed to parse ${filePath}: ${err.message}`,
    };
  }
}

export function extractDeclaredMajor(rangeStr) {
  const s = String(rangeStr ?? '').trim();
  if (!s || s === '*' || s === 'latest' || /\|\||<|>|\s/.test(s)) return null;
  if (/^(?:workspace:|file:|link:|git\+|https?:|github:|npm:)/i.test(s)) return null;
  const m = s.match(/^[~^=v]?(\d+)(?:\.(?:\d+|x|\*)(?:\.(?:\d+|x|\*)(?:[-+].*)?)?)?$/i);
  return m ? Number(m[1]) : null;
}

function stripJsonc(text) {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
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
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

export function loadPathAliases(root) {
  const aliases = [];
  for (const cfgName of ['tsconfig.json', 'jsconfig.json']) {
    const cfgPath = path.join(root, cfgName);
    if (!fs.existsSync(cfgPath)) continue;
    try {
      const parsed = JSON.parse(stripJsonc(fs.readFileSync(cfgPath, 'utf8')));
      const pathsObj = parsed && parsed.compilerOptions && parsed.compilerOptions.paths;
      if (pathsObj && typeof pathsObj === 'object') {
        for (const key of Object.keys(pathsObj)) {
          aliases.push(key);
        }
      }
    } catch {
      // Ignore malformed tsconfig/jsconfig safely.
    }
  }
  const pkgPath = path.join(root, 'package.json');
  if (fs.existsSync(pkgPath)) {
    const pkg = parsePackageJson(pkgPath);
    if (pkg.ok && pkg.raw.imports && typeof pkg.raw.imports === 'object') {
      for (const key of Object.keys(pkg.raw.imports)) {
        aliases.push(key);
      }
    }
  }
  return aliases;
}

function isAliasSpecifier(specifier, aliases = []) {
  if (specifier.startsWith('#') || specifier.startsWith('~/') || specifier.startsWith('@/')) {
    return true;
  }
  for (const pattern of aliases) {
    if (pattern.includes('*')) {
      const [prefix, suffix] = pattern.split('*');
      if (specifier.startsWith(prefix) && specifier.endsWith(suffix)) return true;
    } else if (specifier === pattern) {
      return true;
    }
  }
  return false;
}

export function findNodeModulesRoot(startDir) {
  let cur = path.resolve(startDir);
  while (true) {
    const nm = path.join(cur, 'node_modules');
    if (fs.existsSync(nm) && fs.statSync(nm).isDirectory()) {
      return nm;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

export function findPackageDir(startDir, pkgName) {
  let cur = path.resolve(startDir);
  const segs = pkgName.split('/');
  while (true) {
    const candidate = path.join(cur, 'node_modules', ...segs);
    if (fs.existsSync(path.join(candidate, 'package.json'))) {
      return candidate;
    }
    const pnpmCandidate = path.join(cur, 'node_modules', '.pnpm', 'node_modules', ...segs);
    if (fs.existsSync(path.join(pnpmCandidate, 'package.json'))) {
      return pnpmCandidate;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

function toTypesPkgName(pkgName) {
  if (pkgName.startsWith('@')) {
    return `@types/${pkgName.slice(1).replace('/', '__')}`;
  }
  return `@types/${pkgName}`;
}

export function isDtsFile(filePath) {
  return Boolean(filePath && /\.d\.[mc]?ts$/i.test(filePath));
}

function resolveExportTarget(target, preferTypes = true) {
  if (typeof target === 'string') return target;
  if (Array.isArray(target)) {
    for (const item of target) {
      const resolved = resolveExportTarget(item, preferTypes);
      if (resolved) return resolved;
    }
    return null;
  }
  if (target && typeof target === 'object') {
    if (preferTypes) {
      if (typeof target.types === 'string') return target.types;
      for (const key of ['import', 'default', 'require', 'module', 'browser']) {
        if (key in target && target[key] && typeof target[key] === 'object' && typeof target[key].types === 'string') {
          return target[key].types;
        }
      }
    }
    for (const key of ['import', 'module', 'default', 'require']) {
      if (key in target) {
        const resolved = resolveExportTarget(target[key], preferTypes);
        if (resolved) return resolved;
      }
    }
  }
  return null;
}

export function extractExportSubpaths(exportsField) {
  if (!exportsField) return null;
  if (typeof exportsField === 'string' || Array.isArray(exportsField)) {
    return new Map([['.', exportsField]]);
  }
  if (typeof exportsField !== 'object') return null;
  const keys = Object.keys(exportsField);
  if (keys.length === 0) return new Map();
  if (!keys.some((k) => k.startsWith('.'))) {
    return new Map([['.', exportsField]]);
  }
  const map = new Map();
  for (const key of keys) {
    map.set(key, exportsField[key]);
  }
  return map;
}

export function matchSubpathExport(exportsMap, subpath) {
  if (!exportsMap) return { matched: true, key: null, target: null };
  if (exportsMap.has(subpath)) {
    return { matched: true, key: subpath, target: exportsMap.get(subpath) };
  }
  for (const [pattern, target] of exportsMap.entries()) {
    if (!pattern.includes('*')) continue;
    const [prefix, suffix] = pattern.split('*');
    if (subpath.startsWith(prefix) && subpath.endsWith(suffix) && subpath.length >= prefix.length + suffix.length) {
      const wildcard = subpath.slice(prefix.length, subpath.length - suffix.length);
      return { matched: true, key: pattern, target, wildcard };
    }
  }
  return { matched: false, key: null, target: null };
}

function resolveRelativeDtsTarget(dir, spec, fromDts = true) {
  const abs = path.resolve(dir, spec);
  if (fromDts && /\.[mc]?js$/i.test(abs)) {
    const dtsMapped = abs.replace(/\.([mc])?js$/i, '.d.$1ts');
    const foundMapped = resolveCandidateFile(dtsMapped, ['.d.ts', '.d.mts', '.d.cts']);
    if (foundMapped) return foundMapped;
  }
  return resolveCandidateFile(abs);
}

function resolveTypesVersionsTarget(pkgDir, pkgJson, subpath) {
  const tv = pkgJson?.typesVersions;
  if (!tv || typeof tv !== 'object' || Array.isArray(tv)) return null;
  const keys = Object.keys(tv);
  if (keys.length === 0) return null;
  const table = tv['*'] && typeof tv['*'] === 'object' ? tv['*'] : tv[keys[0]];
  if (!table || typeof table !== 'object') return null;

  const normalized = subpath === '.' ? 'index' : subpath.replace(/^\.\//, '');
  const candidates = [];
  if (normalized in table) candidates.push({ targets: table[normalized], wildcard: undefined });
  if (subpath === '.' && '.' in table) candidates.push({ targets: table['.'], wildcard: undefined });
  for (const [pattern, targets] of Object.entries(table)) {
    if (!pattern.includes('*')) continue;
    const [prefix, suffix] = pattern.split('*');
    if (subpath !== '.' && normalized.startsWith(prefix) && normalized.endsWith(suffix)) {
      candidates.push({
        targets,
        wildcard: normalized.slice(prefix.length, normalized.length - suffix.length),
      });
    } else if (subpath === '.' && pattern === '*') {
      candidates.push({ targets, wildcard: 'index' });
    }
  }
  for (const entry of candidates) {
    if (!Array.isArray(entry.targets)) continue;
    for (const rawTarget of entry.targets) {
      if (typeof rawTarget !== 'string') continue;
      const substituted = entry.wildcard !== undefined ? rawTarget.replace('*', entry.wildcard) : rawTarget;
      const found = resolveCandidateFile(path.resolve(pkgDir, substituted), ['.d.ts', '.d.mts', '.d.cts']);
      if (found) return found;
    }
  }
  return null;
}

export function extractAmbientModules(text) {
  const modules = new Map();
  const re = /(?:^|\n)\s*declare\s+module\s+['"]([^'"]+)['"]\s*\{/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const modName = m[1];
    const openIdx = text.indexOf('{', m.index);
    if (openIdx === -1) continue;
    let depth = 0;
    let closeIdx = -1;
    for (let i = openIdx; i < text.length; i++) {
      if (text[i] === '{') depth++;
      else if (text[i] === '}') {
        depth--;
        if (depth === 0) {
          closeIdx = i;
          break;
        }
      }
    }
    if (closeIdx !== -1) {
      const body = text.slice(openIdx + 1, closeIdx);
      const prev = modules.get(modName) ?? '';
      modules.set(modName, prev ? `${prev}\n${body}` : body);
    }
  }
  return modules;
}

function extractSymbolsFromText(text, targetSymbols, targetKinds) {
  const declRe = /^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm;
  let m;
  while ((m = declRe.exec(text)) !== null) {
    const kw = m[1];
    const sym = m[2];
    targetSymbols.add(sym);
    const kind = kw === 'interface' || kw === 'type' ? 'type' : 'value';
    if (!targetKinds.has(sym) || kind === 'value') {
      targetKinds.set(sym, kind);
    }
  }
  if (/^\s*export\s+default\b/m.test(text)) {
    targetSymbols.add('default');
    targetKinds.set('default', 'value');
  }
  const braceRe = /^\s*export\s+(type\s+)?\{([^}]*)\}(?:\s*from\s+['"]([^'"]+)['"])?/gm;
  while ((m = braceRe.exec(text)) !== null) {
    const isTypeExport = Boolean(m[1]);
    for (const s of parseNamedSpecifiers(m[2])) {
      targetSymbols.add(s.exported);
      if (!targetKinds.has(s.exported)) {
        targetKinds.set(s.exported, isTypeExport ? 'type' : 'value');
      }
    }
  }
}

function resolveCandidateFile(basePath, extensions = ['.d.ts', '.d.mts', '.d.cts', '.ts', '.js', '.mjs', '.cjs']) {
  if (fs.existsSync(basePath) && fs.statSync(basePath).isFile()) {
    return basePath;
  }
  for (const ext of extensions) {
    const withExt = `${basePath}${ext}`;
    if (fs.existsSync(withExt) && fs.statSync(withExt).isFile()) return withExt;
  }
  for (const ext of extensions) {
    const idxFile = path.join(basePath, `index${ext}`);
    if (fs.existsSync(idxFile) && fs.statSync(idxFile).isFile()) return idxFile;
  }
  return null;
}

export function stripCommentsPreserveLines(source) {
  let out = '';
  let i = 0;
  let quote = null;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (quote) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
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
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
    }
    out += ch;
    i++;
  }
  return out;
}

function parseNamedSpecifiers(specBlock) {
  const result = [];
  for (const rawPart of specBlock.split(',')) {
    const part = rawPart.trim();
    if (!part) continue;
    const cleaned = part.replace(/^type\s+/, '').trim();
    const asMatch = cleaned.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
    if (asMatch) {
      result.push({ local: asMatch[1], exported: asMatch[2] });
    } else if (/^[A-Za-z_$][\w$]*$/.test(cleaned)) {
      result.push({ local: cleaned, exported: cleaned });
    }
  }
  return result;
}

function splitModuleSpecifier(spec) {
  if (spec.startsWith('@')) {
    const parts = spec.split('/');
    if (parts.length < 2) return { pkgName: spec, subpath: '.' };
    const pkgName = `${parts[0]}/${parts[1]}`;
    const rest = parts.slice(2).join('/');
    return { pkgName, subpath: rest ? `./${rest}` : '.' };
  }
  const slashIdx = spec.indexOf('/');
  if (slashIdx === -1) return { pkgName: spec, subpath: '.' };
  return { pkgName: spec.slice(0, slashIdx), subpath: `./${spec.slice(slashIdx + 1)}` };
}

function extractNamespaceBody(text, namespaceName) {
  const nsRe = new RegExp(`(?:^|\\n)\\s*(?:export\\s+)?(?:declare\\s+)?namespace\\s+${escapeRegExp(namespaceName)}\\s*\\{`);
  const m = nsRe.exec(text);
  if (!m) return null;
  const openIdx = text.indexOf('{', m.index);
  if (openIdx === -1) return null;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) return text.slice(openIdx + 1, i);
    }
  }
  return null;
}

function extractCjsExports(text) {
  const symbols = new Set();
  let complete = true;
  let foundAny = false;

  for (const m of text.matchAll(/(?:^|[\n;])\s*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=/g)) {
    symbols.add(m[1]);
    foundAny = true;
  }

  const objRe = /(?:^|[\n;])\s*module\.exports\s*=\s*\{([\s\S]*?)\}/g;
  let om;
  while ((om = objRe.exec(text)) !== null) {
    foundAny = true;
    const body = om[1];
    if (body.includes('...')) complete = false;
    for (const part of body.split(',')) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const keyMatch = cleaned.match(/^([A-Za-z_$][\w$]*)(?:\s*:|\s*$)/);
      if (keyMatch) symbols.add(keyMatch[1]);
      else complete = false;
    }
  }

  if (/Object\.assign\s*\(\s*(?:module\.)?exports\b/.test(text)) {
    complete = false;
  }
  if (/(?:^|[\n;])\s*module\.exports\s*=\s*(?!\{)/m.test(text)) {
    complete = false;
  }
  if (!foundAny) {
    complete = false;
  }
  return { symbols, complete };
}

export function resolveDtsEntryForSubpath(pkgDir, pkgJson, subpath, exportsMap) {
  if (exportsMap) {
    const match = matchSubpathExport(exportsMap, subpath);
    if (!match.matched) return { matched: false, file: null };
    const rawTarget = resolveExportTarget(match.target, true);
    if (typeof rawTarget === 'string') {
      const substituted = match.wildcard !== undefined ? rawTarget.replace('*', match.wildcard) : rawTarget;
      const absTarget = path.resolve(pkgDir, substituted);
      const foundDirect = resolveCandidateFile(absTarget, ['.d.ts', '.d.mts', '.d.cts']);
      if (foundDirect && isDtsFile(foundDirect)) {
        return { matched: true, file: foundDirect };
      }
      if (/\.[mc]?js$/.test(absTarget)) {
        const dtsSibling = absTarget.replace(/\.([mc])?js$/, '.d.$1ts');
        const foundSibling = resolveCandidateFile(dtsSibling, ['.d.ts', '.d.mts', '.d.cts']);
        if (foundSibling) return { matched: true, file: foundSibling };
      }
      const fallbackJs = resolveCandidateFile(absTarget, ['.mjs', '.js', '.cjs']);
      if (fallbackJs) return { matched: true, file: fallbackJs };
    }
  }

  if (subpath === '.') {
    for (const tf of [pkgJson.types, pkgJson.typings]) {
      if (typeof tf === 'string') {
        const found = resolveCandidateFile(path.resolve(pkgDir, tf), ['.d.ts', '.d.mts', '.d.cts']);
        if (found) return { matched: true, file: found };
      }
    }
    const tvRoot = resolveTypesVersionsTarget(pkgDir, pkgJson, '.');
    if (tvRoot) return { matched: true, file: tvRoot };
    const idxDts = resolveCandidateFile(path.join(pkgDir, 'index.d.ts'), ['.d.ts', '.d.mts', '.d.cts']);
    if (idxDts) return { matched: true, file: idxDts };
    for (const jf of [pkgJson.module, pkgJson.main]) {
      if (typeof jf === 'string') {
        const found = resolveCandidateFile(path.resolve(pkgDir, jf), ['.mjs', '.js', '.cjs']);
        if (found) return { matched: true, file: found };
      }
    }
    const idxJs = resolveCandidateFile(path.join(pkgDir, 'index.js'), ['.mjs', '.js', '.cjs']);
    if (idxJs) return { matched: true, file: idxJs };
    return { matched: true, file: null };
  }

  const tvSub = resolveTypesVersionsTarget(pkgDir, pkgJson, subpath);
  if (tvSub) return { matched: true, file: tvSub };
  const subRel = subpath.startsWith('./') ? subpath.slice(2) : subpath;
  const candidate = resolveCandidateFile(path.resolve(pkgDir, subRel), ['.d.ts', '.d.mts', '.d.cts', '.mjs', '.js', '.cjs']);
  return { matched: true, file: candidate };
}

export function hasVerbatimModuleSyntax(root) {
  const tsPath = path.join(root, 'tsconfig.json');
  if (!fs.existsSync(tsPath)) return false;
  try {
    const parsed = JSON.parse(stripJsonc(fs.readFileSync(tsPath, 'utf8')));
    return Boolean(parsed && parsed.compilerOptions && parsed.compilerOptions.verbatimModuleSyntax === true);
  } catch {
    return false;
  }
}

function hasRequireCondition(exportsField) {
  if (!exportsField) return false;
  if (typeof exportsField === 'string') return /\.cjs$/.test(exportsField);
  if (Array.isArray(exportsField)) return exportsField.some(hasRequireCondition);
  if (typeof exportsField === 'object') {
    if ('require' in exportsField) return true;
    return Object.values(exportsField).some(hasRequireCondition);
  }
  return false;
}

export function extractExportsDetailed(entryFile, options = {}) {
  const visited = options.visited ?? new Set();
  const fileCache = options.fileCache ?? new Map();
  const root = options.root ?? null;
  const pkgName = options.pkgName ?? null;
  const subpath = options.subpath ?? '.';
  const symbols = new Set();
  const symbolKinds = new Map();
  const ambientModules = new Map();
  let complete = true;

  if (!entryFile || !fs.existsSync(entryFile)) {
    return { symbols, symbolKinds, ambientModules, complete: false };
  }
  let realFile;
  try {
    realFile = fs.realpathSync(entryFile);
  } catch {
    realFile = path.resolve(entryFile);
  }
  if (fileCache.has(realFile)) {
    return fileCache.get(realFile);
  }
  if (visited.has(realFile)) {
    return { symbols, symbolKinds, ambientModules, complete: true };
  }
  visited.add(realFile);

  let raw;
  try {
    raw = fs.readFileSync(realFile, 'utf8');
  } catch {
    return { symbols, symbolKinds, ambientModules, complete: false };
  }

  const text = stripCommentsPreserveLines(raw);
  const dir = path.dirname(realFile);
  const fromDts = isDtsFile(realFile);
  const isJsFile = /\.[mc]?js$|\.jsx$/i.test(realFile) && !fromDts;

  const declRe = /^\s*export\s+(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm;
  let m;
  while ((m = declRe.exec(text)) !== null) {
    const kw = m[1];
    const sym = m[2];
    symbols.add(sym);
    const kind = kw === 'interface' || kw === 'type' ? 'type' : 'value';
    if (!symbolKinds.has(sym) || kind === 'value') {
      symbolKinds.set(sym, kind);
    }
  }
  if (/^\s*export\s+default\b/m.test(text)) {
    symbols.add('default');
    symbolKinds.set('default', 'value');
  }

  // Ambient `declare module '<name>' { ... }` blocks
  const foundAmbient = extractAmbientModules(text);
  const expectedAmbient = pkgName
    ? (subpath && subpath !== '.' ? `${pkgName}/${subpath.replace(/^\.\//, '')}` : pkgName)
    : null;
  for (const [modName, body] of foundAmbient.entries()) {
    const modSymbols = new Set();
    const modKinds = new Map();
    extractSymbolsFromText(body, modSymbols, modKinds);
    if (modSymbols.size > 0) {
      ambientModules.set(modName, { symbols: modSymbols, symbolKinds: modKinds, complete: true });
      if (expectedAmbient && modName === expectedAmbient) {
        for (const sym of modSymbols) {
          symbols.add(sym);
          if (modKinds.has(sym) && (!symbolKinds.has(sym) || modKinds.get(sym) === 'value')) {
            symbolKinds.set(sym, modKinds.get(sym));
          }
        }
      }
    }
  }

  const starAsRe = /^\s*export\s+(type\s+)?\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/gm;
  while ((m = starAsRe.exec(text)) !== null) {
    symbols.add(m[2]);
    symbolKinds.set(m[2], m[1] ? 'type' : 'value');
  }

  const starRe = /^\s*export\s+(?:type\s+)?\*\s+from\s+['"]([^'"]+)['"]/gm;
  while ((m = starRe.exec(text)) !== null) {
    const spec = m[1];
    if (spec.startsWith('.')) {
      const target = resolveRelativeDtsTarget(dir, spec, fromDts);
      if (target) {
        const sub = extractExportsDetailed(target, { visited, fileCache, root });
        for (const sym of sub.symbols) {
          if (sym !== 'default') {
            symbols.add(sym);
            if (sub.symbolKinds && sub.symbolKinds.has(sym)) {
              symbolKinds.set(sym, sub.symbolKinds.get(sym));
            }
          }
        }
        if (sub.ambientModules) {
          for (const [k, v] of sub.ambientModules.entries()) {
            if (!ambientModules.has(k)) ambientModules.set(k, v);
          }
        }
        if (!sub.complete) complete = false;
      } else {
        complete = false;
      }
    } else if (root) {
      const { pkgName: extPkgName, subpath: extSub } = splitModuleSpecifier(spec);
      const extDir = findPackageDir(root, extPkgName);
      if (extDir) {
        const extPkg = parsePackageJson(path.join(extDir, 'package.json'));
        const extExportsMap = extPkg.ok ? extractExportSubpaths(extPkg.raw.exports) : null;
        const extEntry = extPkg.ok ? resolveDtsEntryForSubpath(extDir, extPkg.raw, extSub, extExportsMap) : { file: null };
        if (extEntry.file) {
          const sub = extractExportsDetailed(extEntry.file, { visited, fileCache, root, pkgName: extPkgName, subpath: extSub });
          for (const sym of sub.symbols) {
            if (sym !== 'default') {
              symbols.add(sym);
              if (sub.symbolKinds && sub.symbolKinds.has(sym)) {
                symbolKinds.set(sym, sub.symbolKinds.get(sym));
              }
            }
          }
          if (!sub.complete) complete = false;
        } else {
          complete = false;
        }
      } else {
        complete = false;
      }
    } else {
      complete = false;
    }
  }

  const braceRe = /^\s*export\s+(type\s+)?\{([^}]*)\}(?:\s*from\s+['"]([^'"]+)['"])?/gm;
  while ((m = braceRe.exec(text)) !== null) {
    const isTypeExport = Boolean(m[1]);
    const fromSpec = m[3];
    let sourceKinds = null;
    if (fromDts && fromSpec && fromSpec.startsWith('.')) {
      const target = resolveRelativeDtsTarget(dir, fromSpec, true);
      if (target) {
        const sub = extractExportsDetailed(target, { visited, fileCache, root });
        sourceKinds = sub.symbolKinds ?? null;
      }
    }
    for (const s of parseNamedSpecifiers(m[2])) {
      symbols.add(s.exported);
      const inferredKind = isTypeExport ? 'type' : (sourceKinds?.get(s.local) ?? 'value');
      if (!symbolKinds.has(s.exported) || inferredKind === 'type') {
        symbolKinds.set(s.exported, inferredKind);
      }
    }
  }

  const eqMatch = text.match(/^\s*export\s*=\s*([A-Za-z_$][\w$]*)/m);
  if (eqMatch) {
    symbols.add('default');
    symbolKinds.set('default', 'value');
    const nsBody = extractNamespaceBody(text, eqMatch[1]);
    if (nsBody !== null) {
      const nsDeclRe = /^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm;
      let nm;
      while ((nm = nsDeclRe.exec(nsBody)) !== null) {
        symbols.add(nm[2]);
        symbolKinds.set(nm[2], nm[1] === 'interface' || nm[1] === 'type' ? 'type' : 'value');
      }
    } else {
      complete = false;
    }
  }

  if (isJsFile && ((symbols.size === 0 && complete) || /\bmodule\.exports\b/.test(text) || /\bexports\./.test(text))) {
    const cjs = extractCjsExports(text);
    for (const sym of cjs.symbols) {
      symbols.add(sym);
      symbolKinds.set(sym, 'value');
    }
    if (!cjs.complete) complete = false;
  }

  const result = { symbols, symbolKinds, ambientModules, complete };
  fileCache.set(realFile, result);
  return result;
}

export function extractDtsExports(entryFile, visited = new Set()) {
  return extractExportsDetailed(entryFile, { visited }).symbols;
}

export function inspectNodePackage(root, pkgName) {
  const pkgDir = findPackageDir(root, pkgName);
  if (!pkgDir) {
    return {
      installed: false,
      name: pkgName,
      version: null,
      exportsMap: null,
      exportsList: [],
      symbols: new Set(),
      complete: false,
      subpathSymbols: new Map(),
      subpathMeta: new Map(),
    };
  }
  const parsed = parsePackageJson(path.join(pkgDir, 'package.json'));
  if (!parsed.ok) {
    return {
      installed: true,
      name: pkgName,
      version: null,
      exportsMap: null,
      exportsList: [],
      symbols: new Set(),
      complete: false,
      subpathSymbols: new Map(),
      subpathMeta: new Map(),
      error: parsed.error,
    };
  }

  const exportsMap = extractExportSubpaths(parsed.raw.exports);
  const exportsList = exportsMap ? [...exportsMap.keys()].sort(asciiCompare) : [];
  let rootEntry = resolveDtsEntryForSubpath(pkgDir, parsed.raw, '.', exportsMap);

  let typesPkgDir = null;
  let typesPkgJson = null;
  if (!isDtsFile(rootEntry.file) && !pkgName.startsWith('@types/')) {
    typesPkgDir = findPackageDir(root, toTypesPkgName(pkgName));
    if (typesPkgDir) {
      const tp = parsePackageJson(path.join(typesPkgDir, 'package.json'));
      if (tp.ok) {
        typesPkgJson = tp.raw;
        const typesEntry = resolveDtsEntryForSubpath(typesPkgDir, typesPkgJson, '.', extractExportSubpaths(typesPkgJson.exports));
        if (typesEntry.file) rootEntry = typesEntry;
      }
    }
  }

  const rootExtracted = rootEntry.file
    ? extractExportsDetailed(rootEntry.file, { root, pkgName, subpath: '.' })
    : { symbols: new Set(), symbolKinds: new Map(), ambientModules: new Map(), complete: false };

  const isEsmOnly = Boolean(
    parsed.raw.type === 'module' &&
    !hasRequireCondition(parsed.raw.exports) &&
    !(typeof parsed.raw.main === 'string' && parsed.raw.main.endsWith('.cjs'))
  );

  const subpathSymbols = new Map([['.', rootExtracted.symbols]]);
  const subpathMeta = new Map([['.', rootExtracted]]);
  const ambientSubpaths = new Set();

  if (rootExtracted.ambientModules) {
    const prefix = `${pkgName}/`;
    for (const [modName, modMeta] of rootExtracted.ambientModules.entries()) {
      if (modName === pkgName) {
        for (const sym of modMeta.symbols) {
          rootExtracted.symbols.add(sym);
          if (modMeta.symbolKinds?.has(sym)) {
            rootExtracted.symbolKinds.set(sym, modMeta.symbolKinds.get(sym));
          }
        }
      } else if (modName.startsWith(prefix)) {
        const subKey = `./${modName.slice(prefix.length)}`;
        ambientSubpaths.add(subKey);
        if (!subpathMeta.has(subKey)) {
          subpathSymbols.set(subKey, modMeta.symbols);
          subpathMeta.set(subKey, modMeta);
        }
      }
    }
  }

  if (exportsMap) {
    for (const key of exportsMap.keys()) {
      if (key === '.' || key.includes('*')) continue;
      let entry = resolveDtsEntryForSubpath(pkgDir, parsed.raw, key, exportsMap);
      if (!isDtsFile(entry.file) && typesPkgDir && typesPkgJson) {
        const te = resolveDtsEntryForSubpath(typesPkgDir, typesPkgJson, key, extractExportSubpaths(typesPkgJson.exports));
        if (te.file) entry = te;
      }
      const extracted = entry.file
        ? extractExportsDetailed(entry.file, { root, pkgName, subpath: key })
        : { symbols: new Set(), symbolKinds: new Map(), ambientModules: new Map(), complete: false };
      subpathSymbols.set(key, extracted.symbols);
      subpathMeta.set(key, extracted);
    }
  }

  return {
    installed: true,
    name: pkgName,
    version: parsed.version,
    pkgDir,
    pkgJson: parsed.raw,
    typesPkgDir,
    typesPkgJson,
    exportsMap,
    exportsList,
    symbols: rootExtracted.symbols,
    symbolKinds: rootExtracted.symbolKinds ?? new Map(),
    ambientSubpaths,
    isEsmOnly,
    complete: rootExtracted.complete,
    subpathSymbols,
    subpathMeta,
    entryFile: rootEntry.file,
  };
}

export function parseSourceImports(content, options = {}) {
  const aliases = options.aliases ?? [];
  const cleaned = stripCommentsPreserveLines(String(content ?? ''));
  const imports = [];

  const importRe = /(?:^|[\n;])\s*import\s+(type\s+)?([\s\S]*?)\s+from\s+['"]([^'"]+)['"]/g;
  let m;
  while ((m = importRe.exec(cleaned)) !== null) {
    const isTypeOnly = Boolean(m[1]);
    const clause = m[2].trim();
    const specifier = m[3].trim();
    if (
      specifier.startsWith('.') ||
      specifier.startsWith('/') ||
      specifier.startsWith('node:') ||
      NODE_BUILTINS.has(specifier) ||
      isAliasSpecifier(specifier, aliases)
    ) {
      continue;
    }
    const importOffset = m[0].search(/\bimport\b/);
    const line = lineNumberAt(cleaned, m.index + (importOffset >= 0 ? importOffset : 0));
    const names = [];
    let defaultImport = null;
    let isNamespace = false;

    if (clause.startsWith('*')) {
      isNamespace = true;
    } else {
      const braceMatch = clause.match(/\{([\s\S]*?)\}/);
      if (braceMatch) {
        for (const spec of parseNamedSpecifiers(braceMatch[1])) {
          names.push(spec.local);
        }
      }
      const beforeBrace = braceMatch ? clause.slice(0, braceMatch.index).replace(/,\s*$/, '').trim() : clause;
      if (beforeBrace && /^[A-Za-z_$][\w$]*$/.test(beforeBrace)) {
        defaultImport = beforeBrace;
      }
    }

    const { pkgName, subpath } = splitModuleSpecifier(specifier);
    imports.push({ specifier, pkgName, subpath, names, defaultImport, isNamespace, isTypeOnly, line, kind: 'esm' });
  }

  const sideEffectRe = /(?:^|[\n;])\s*import\s+['"]([^'"]+)['"]/g;
  while ((m = sideEffectRe.exec(cleaned)) !== null) {
    const specifier = m[1].trim();
    if (
      specifier.startsWith('.') ||
      specifier.startsWith('/') ||
      specifier.startsWith('node:') ||
      NODE_BUILTINS.has(specifier) ||
      isAliasSpecifier(specifier, aliases)
    ) {
      continue;
    }
    const importOffset = m[0].search(/\bimport\b/);
    const line = lineNumberAt(cleaned, m.index + (importOffset >= 0 ? importOffset : 0));
    const { pkgName, subpath } = splitModuleSpecifier(specifier);
    imports.push({ specifier, pkgName, subpath, names: [], defaultImport: null, isNamespace: false, line, kind: 'side-effect' });
  }

  const requireRe = /(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)?\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = requireRe.exec(cleaned)) !== null) {
    const binding = (m[1] ?? '').trim();
    const specifier = m[2].trim();
    if (
      specifier.startsWith('.') ||
      specifier.startsWith('/') ||
      specifier.startsWith('node:') ||
      NODE_BUILTINS.has(specifier) ||
      isAliasSpecifier(specifier, aliases)
    ) {
      continue;
    }
    const line = lineNumberAt(cleaned, m.index);
    const names = [];
    if (binding.startsWith('{') && binding.endsWith('}')) {
      for (const rawPart of binding.slice(1, -1).split(',')) {
        const part = rawPart.trim();
        if (!part) continue;
        const colonIdx = part.indexOf(':');
        const sym = colonIdx === -1 ? part : part.slice(0, colonIdx).trim();
        if (/^[A-Za-z_$][\w$]*$/.test(sym)) names.push(sym);
      }
    }
    const { pkgName, subpath } = splitModuleSpecifier(specifier);
    imports.push({ specifier, pkgName, subpath, names, defaultImport: null, isNamespace: false, line, kind: 'cjs' });
  }

  return imports;
}
