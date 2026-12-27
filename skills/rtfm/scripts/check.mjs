#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const RULES_VERSION = '1.1.0';

const CACHE_SCHEMA_VERSION = 1;
const MANIFEST_NAMES = ['package.json', 'package-lock.json', 'go.mod', 'requirements.txt', 'pyproject.toml'];
const JS_TS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const PYTHON_EXTENSIONS = new Set(['.py']);
const NODE_BUILTINS = new Set(
  builtinModules.flatMap((m) => (m.startsWith('node:') ? [m, m.slice(5)] : [m, `node:${m}`]))
);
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

const DEPRECATED_PATTERNS = [
  {
    pkg: 'react-dom',
    minMajor: 18,
    regex: /\bReactDOM\.render\s*\(/,
    message: 'ReactDOM.render was deprecated in React 18; use createRoot from react-dom/client.',
  },
  {
    pkg: 'next',
    minMajor: 16,
    regex: /\bnext\s+lint\b/,
    message: 'next lint was removed in Next.js 16; run ESLint or Biome directly.',
  },
  {
    pkg: 'pydantic',
    minMajor: 2,
    regex: /\b\.dict\s*\(\s*\)/,
    message: 'Model .dict() is deprecated in Pydantic v2; use .model_dump().',
  },
];

const HELP_TEXT = [
  'Usage: node check.mjs [options]',
  '',
  'Inspect actually installed dependencies and local type/module signatures to detect',
  'API and documentation drift without guessing from memory.',
  '',
  'Options:',
  '  --root <dir>         Workspace root directory (default: current directory)',
  '  --file <path>        Target source file to check imports against installed packages (repeatable)',
  '  --check-skills       Scan installed SKILL.md files for outdated versions or broken imports',
  '  --skills-dir <dir>   Skills directory for --check-skills (default: <root>/.agents/skills)',
  '  --no-go-doc          Skip invoking read-only go list / go doc commands',
  '  --cache <path>       Cache JSON file path (default: <root>/.agents/.skill-issue-cache.json)',
  '  --force              Bypass manifest hash cache and inspect everything',
  '  --json               Emit compact JSON output',
  '  --help               Show this help message',
].join('\n');

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function toPosix(p) {
  return p.split(path.sep).join('/').replaceAll('\\', '/');
}

function readValueArg(argv, i, flag) {
  const next = argv[i + 1];
  if (next === undefined) {
    throw new Error(`Missing value for ${flag}`);
  }
  return next;
}

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    root: process.cwd(),
    files: [],
    checkSkills: false,
    skillsDir: undefined,
    noGoDoc: false,
    cache: undefined,
    force: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--check-skills') {
      opts.checkSkills = true;
    } else if (arg === '--no-go-doc') {
      opts.noGoDoc = true;
    } else if (arg === '--root') {
      opts.root = path.resolve(readValueArg(argv, i, '--root'));
      i++;
    } else if (arg.startsWith('--root=')) {
      opts.root = path.resolve(arg.slice('--root='.length));
    } else if (arg === '--file') {
      opts.files.push(path.resolve(readValueArg(argv, i, '--file')));
      i++;
    } else if (arg.startsWith('--file=')) {
      opts.files.push(path.resolve(arg.slice('--file='.length)));
    } else if (arg === '--skills-dir') {
      opts.skillsDir = path.resolve(readValueArg(argv, i, '--skills-dir'));
      i++;
    } else if (arg.startsWith('--skills-dir=')) {
      opts.skillsDir = path.resolve(arg.slice('--skills-dir='.length));
    } else if (arg === '--cache') {
      opts.cache = path.resolve(readValueArg(argv, i, '--cache'));
      i++;
    } else if (arg.startsWith('--cache=')) {
      opts.cache = path.resolve(arg.slice('--cache='.length));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return {
    root: opts.root,
    files: opts.files,
    checkSkills: opts.checkSkills,
    skillsDir: opts.skillsDir ?? path.join(opts.root, '.agents', 'skills'),
    noGoDoc: opts.noGoDoc,
    cachePath: opts.cache ?? path.join(opts.root, '.agents', '.skill-issue-cache.json'),
    force: opts.force,
    json: opts.json,
    help: opts.help,
  };
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

export function discoverManifests(root) {
  const manifests = {};
  for (const name of MANIFEST_NAMES) {
    const fullPath = path.join(root, name);
    if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
      try {
        manifests[name] = {
          path: fullPath,
          hash: sha256File(fullPath),
        };
      } catch {
        // Ignore unreadable manifest safely.
      }
    }
  }
  return manifests;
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

function extractExportSubpaths(exportsField) {
  if (!exportsField) return null;
  if (typeof exportsField === 'string' || Array.isArray(exportsField)) {
    return new Map([['.', exportsField]]);
  }
  if (typeof exportsField !== 'object') return null;
  const keys = Object.keys(exportsField);
  if (keys.length === 0) return new Map();
  const hasSubpaths = keys.some((k) => k.startsWith('.'));
  if (!hasSubpaths) {
    return new Map([['.', exportsField]]);
  }
  const map = new Map();
  for (const key of keys) {
    map.set(key, exportsField[key]);
  }
  return map;
}

function matchSubpathExport(exportsMap, subpath) {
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

function resolveCandidateFile(basePath, extensions = ['.d.ts', '.d.mts', '.d.cts', '.ts', '.js', '.mjs', '.cjs']) {
  if (fs.existsSync(basePath) && fs.statSync(basePath).isFile()) {
    return basePath;
  }
  for (const ext of extensions) {
    const withExt = `${basePath}${ext}`;
    if (fs.existsSync(withExt) && fs.statSync(withExt).isFile()) {
      return withExt;
    }
  }
  for (const ext of extensions) {
    const idxFile = path.join(basePath, `index${ext}`);
    if (fs.existsSync(idxFile) && fs.statSync(idxFile).isFile()) {
      return idxFile;
    }
  }
  return null;
}

function stripCommentsPreserveLines(source) {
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

function findNodeModulesRoot(startDir) {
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

function findPackageDir(startDir, pkgName) {
  let cur = path.resolve(startDir);
  const segs = pkgName.split('/');
  while (true) {
    const candidate = path.join(cur, 'node_modules', ...segs);
    if (fs.existsSync(path.join(candidate, 'package.json'))) {
      return candidate;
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
  const dynamicAssign = /(?:^|[\n;])\s*module\.exports\s*=\s*(?!\{)/m.test(text);
  if (dynamicAssign) {
    complete = false;
  }
  if (!foundAny) {
    complete = false;
  }
  return { symbols, complete };
}

export function extractExportsDetailed(entryFile, options = {}) {
  const visited = options.visited ?? new Set();
  const root = options.root ?? null;
  const symbols = new Set();
  let complete = true;

  if (!entryFile || !fs.existsSync(entryFile)) {
    return { symbols, complete: false };
  }
  let realFile;
  try {
    realFile = fs.realpathSync(entryFile);
  } catch {
    realFile = path.resolve(entryFile);
  }
  if (visited.has(realFile)) {
    return { symbols, complete: true };
  }
  visited.add(realFile);

  let raw;
  try {
    raw = fs.readFileSync(realFile, 'utf8');
  } catch {
    return { symbols, complete: false };
  }

  const text = stripCommentsPreserveLines(raw);
  const dir = path.dirname(realFile);
  const isJsFile = /\.[mc]?js$|\.jsx$/i.test(realFile) && !/\.d\.[mc]?ts$/i.test(realFile);

  // Direct declarations
  const declRe = /^\s*export\s+(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(?:function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm;
  let m;
  while ((m = declRe.exec(text)) !== null) {
    symbols.add(m[1]);
  }

  // Default exports
  if (/^\s*export\s+default\b/m.test(text)) {
    symbols.add('default');
  }

  // Namespace re-exports: export * as ns from './foo'
  const starAsRe = /^\s*export\s+(?:type\s+)?\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/gm;
  while ((m = starAsRe.exec(text)) !== null) {
    symbols.add(m[1]);
  }

  // Star re-exports: export * from './foo' or external package
  const starRe = /^\s*export\s+(?:type\s+)?\*\s+from\s+['"]([^'"]+)['"]/gm;
  while ((m = starRe.exec(text)) !== null) {
    const spec = m[1];
    if (spec.startsWith('.')) {
      const target = resolveCandidateFile(path.resolve(dir, spec));
      if (target) {
        const sub = extractExportsDetailed(target, { visited, root });
        for (const sym of sub.symbols) {
          if (sym !== 'default') symbols.add(sym);
        }
        if (!sub.complete) complete = false;
      } else {
        complete = false;
      }
    } else if (root) {
      const { pkgName, subpath } = splitModuleSpecifier(spec);
      const extDir = findPackageDir(root, pkgName);
      if (extDir) {
        const extPkg = parsePackageJson(path.join(extDir, 'package.json'));
        const extExportsMap = extPkg.ok ? extractExportSubpaths(extPkg.raw.exports) : null;
        const extEntry = extPkg.ok ? resolveDtsEntryForSubpath(extDir, extPkg.raw, subpath, extExportsMap) : { file: null };
        if (extEntry.file) {
          const sub = extractExportsDetailed(extEntry.file, { visited, root });
          for (const sym of sub.symbols) {
            if (sym !== 'default') symbols.add(sym);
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

  // Named exports and re-exports: export [type] { a, b as c } [from './foo']
  const braceRe = /^\s*export\s+(?:type\s+)?\{([^}]*)\}(?:\s*from\s+['"]([^'"]+)['"])?/gm;
  while ((m = braceRe.exec(text)) !== null) {
    const specs = parseNamedSpecifiers(m[1]);
    for (const s of specs) {
      symbols.add(s.exported);
    }
  }

  // export = Foo (CommonJS style in .d.ts)
  const eqMatch = text.match(/^\s*export\s*=\s*([A-Za-z_$][\w$]*)/m);
  if (eqMatch) {
    symbols.add('default');
    const nsBody = extractNamespaceBody(text, eqMatch[1]);
    if (nsBody !== null) {
      const nsDeclRe = /^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+)?(?:abstract\s+)?(?:function\*?|const|let|var|class|interface|type|enum|namespace)\s+([A-Za-z_$][\w$]*)/gm;
      let nm;
      while ((nm = nsDeclRe.exec(nsBody)) !== null) {
        symbols.add(nm[1]);
      }
    } else {
      complete = false;
    }
  }

  if (isJsFile && symbols.size === 0 && complete) {
    const cjs = extractCjsExports(text);
    for (const sym of cjs.symbols) symbols.add(sym);
    if (!cjs.complete) complete = false;
  } else if (isJsFile && (/\bmodule\.exports\b/.test(text) || /\bexports\./.test(text))) {
    const cjs = extractCjsExports(text);
    for (const sym of cjs.symbols) symbols.add(sym);
    if (!cjs.complete) complete = false;
  }

  return { symbols, complete };
}

export function extractDtsExports(entryFile, visited = new Set()) {
  return extractExportsDetailed(entryFile, { visited }).symbols;
}

function resolveDtsEntryForSubpath(pkgDir, pkgJson, subpath, exportsMap) {
  if (exportsMap) {
    const match = matchSubpathExport(exportsMap, subpath);
    if (!match.matched) return { matched: false, file: null };
    const rawTarget = resolveExportTarget(match.target, true);
    if (typeof rawTarget === 'string') {
      const substituted = match.wildcard !== undefined ? rawTarget.replace('*', match.wildcard) : rawTarget;
      const absTarget = path.resolve(pkgDir, substituted);
      const foundDirect = resolveCandidateFile(absTarget, ['.d.ts', '.d.mts', '.d.cts']);
      if (foundDirect && foundDirect.endsWith('.d.ts') || (foundDirect && /\.d\.[mc]?ts$/.test(foundDirect))) {
        return { matched: true, file: foundDirect };
      }
      // Try sibling .d.ts matching .js/.mjs/.cjs
      if (/\.[mc]?js$/.test(absTarget)) {
        const dtsSibling = absTarget.replace(/\.([mc])?js$/, '.d.$1ts').replace('.d.ts', '.d.ts');
        const foundSibling = resolveCandidateFile(dtsSibling, ['.d.ts', '.d.mts', '.d.cts']);
        if (foundSibling) return { matched: true, file: foundSibling };
      }
      const fallbackJs = resolveCandidateFile(absTarget, ['.mjs', '.js', '.cjs']);
      if (fallbackJs) return { matched: true, file: fallbackJs };
    }
  }

  if (subpath === '.') {
    const typeFields = [pkgJson.types, pkgJson.typings];
    for (const tf of typeFields) {
      if (typeof tf === 'string') {
        const found = resolveCandidateFile(path.resolve(pkgDir, tf), ['.d.ts', '.d.mts', '.d.cts']);
        if (found) return { matched: true, file: found };
      }
    }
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

  const subRel = subpath.startsWith('./') ? subpath.slice(2) : subpath;
  const candidate = resolveCandidateFile(path.resolve(pkgDir, subRel), ['.d.ts', '.d.mts', '.d.cts', '.mjs', '.js', '.cjs']);
  return { matched: true, file: candidate };
}

function isDtsFile(filePath) {
  return Boolean(filePath && /\.d\.[mc]?ts$/i.test(filePath));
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
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  const parsed = parsePackageJson(pkgJsonPath);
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
        if (typesEntry.file) {
          rootEntry = typesEntry;
        }
      }
    }
  }

  const rootExtracted = rootEntry.file
    ? extractExportsDetailed(rootEntry.file, { root })
    : { symbols: new Set(), complete: false };

  const subpathSymbols = new Map();
  const subpathMeta = new Map();
  subpathSymbols.set('.', rootExtracted.symbols);
  subpathMeta.set('.', rootExtracted);

  if (exportsMap) {
    for (const key of exportsMap.keys()) {
      if (key === '.' || key.includes('*')) continue;
      let entry = resolveDtsEntryForSubpath(pkgDir, parsed.raw, key, exportsMap);
      if (!isDtsFile(entry.file) && typesPkgDir && typesPkgJson) {
        const te = resolveDtsEntryForSubpath(typesPkgDir, typesPkgJson, key, extractExportSubpaths(typesPkgJson.exports));
        if (te.file) entry = te;
      }
      const extracted = entry.file
        ? extractExportsDetailed(entry.file, { root })
        : { symbols: new Set(), complete: false };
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
    complete: rootExtracted.complete,
    subpathSymbols,
    subpathMeta,
    entryFile: rootEntry.file,
  };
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

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

export function parseSourceImports(content, options = {}) {
  const aliases = options.aliases ?? [];
  const cleaned = stripCommentsPreserveLines(String(content ?? ''));
  const imports = [];

  // ES imports (supports multiline named blocks)
  const importRe = /(?:^|[\n;])\s*import\s+(?:type\s+)?([\s\S]*?)\s+from\s+['"]([^'"]+)['"]/g;
  let m;
  while ((m = importRe.exec(cleaned)) !== null) {
    const clause = m[1].trim();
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
    imports.push({ specifier, pkgName, subpath, names, defaultImport, isNamespace, line, kind: 'esm' });
  }

  // Side-effect imports: import 'pkg'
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

  // CommonJS require('pkg')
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

function isLocalPythonModule(topPkg, filePath, root) {
  const dirs = [path.dirname(filePath), root];
  for (const d of dirs) {
    if (fs.existsSync(path.join(d, `${topPkg}.py`))) return true;
    if (fs.existsSync(path.join(d, topPkg, '__init__.py'))) return true;
  }
  return false;
}

export function checkSourceFileDrift(filePath, root, nodePackages, options = {}) {
  const findings = [];
  if (!fs.existsSync(filePath)) {
    findings.push({
      rule: 'FILE_NOT_FOUND',
      severity: 'HIGH',
      file: toPosix(path.relative(root, filePath) || filePath),
      line: 1,
      message: `Target file not found: ${filePath}`,
    });
    return findings;
  }
  const relFile = toPosix(path.relative(root, filePath) || path.basename(filePath));
  let content;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    findings.push({
      rule: 'READ_ERROR',
      severity: 'LOW',
      file: relFile,
      line: 1,
      message: `Failed to read source file: ${err.message}`,
    });
    return findings;
  }

  const ext = path.extname(filePath).toLowerCase();
  if (PYTHON_EXTENSIONS.has(ext)) {
    const pythonPackages = options.pythonPackages ?? new Map();
    const hasVenv = options.hasVenv ?? pythonPackages.size > 0;
    if (hasVenv) {
      const pyImports = parsePythonImports(content);
      for (const imp of pyImports) {
        if (isLocalPythonModule(imp.topPkg, filePath, root)) continue;
        const pkgInfo = pythonPackages.get(imp.normalized);
        if (!pkgInfo) {
          findings.push({
            rule: 'UNINSTALLED_IMPORT',
            severity: 'HIGH',
            file: relFile,
            line: imp.line,
            message: `Python package "${imp.topPkg}" (from "${imp.module}") is not installed in the local virtualenv.`,
          });
          continue;
        }
        if (imp.isTopLevelFrom && pkgInfo.hasExplicitAll && pkgInfo.exports.length > 0 && imp.names.length > 0) {
          const exportSet = new Set(pkgInfo.exports);
          for (const sym of imp.names) {
            if (!exportSet.has(sym)) {
              findings.push({
                rule: 'MISSING_EXPORT',
                severity: 'HIGH',
                file: relFile,
                line: imp.line,
                message: `Symbol "${sym}" is not exported in __all__ by "${imp.topPkg}" (installed ${pkgInfo.name}==${pkgInfo.version}).`,
              });
            }
          }
        }
      }
    }
    const lines = content.split(/\r?\n/);
    for (const depRule of DEPRECATED_PATTERNS) {
      const info = pythonPackages.get(normalizePyName(depRule.pkg));
      if (!info || !info.version) continue;
      const major = parseMajorVersion(info.version);
      if (major === null || major < depRule.minMajor) continue;
      for (let i = 0; i < lines.length; i++) {
        if (depRule.regex.test(lines[i])) {
          findings.push({
            rule: 'DEPRECATED_PATTERN',
            severity: 'MEDIUM',
            file: relFile,
            line: i + 1,
            message: `${depRule.message} (installed ${info.name}==${info.version})`,
          });
        }
      }
    }
    return findings;
  }

  const aliases = options.aliases ?? loadPathAliases(root);
  const imports = parseSourceImports(content, { aliases });
  for (const imp of imports) {
    let pkgInfo = nodePackages.get(imp.pkgName);
    if (!pkgInfo) {
      pkgInfo = inspectNodePackage(root, imp.pkgName);
      if (pkgInfo.installed) nodePackages.set(imp.pkgName, pkgInfo);
    }

    if (!pkgInfo || !pkgInfo.installed) {
      findings.push({
        rule: 'UNINSTALLED_IMPORT',
        severity: 'HIGH',
        file: relFile,
        line: imp.line,
        message: `Package "${imp.pkgName}" (from "${imp.specifier}") is not installed in node_modules.`,
      });
      continue;
    }

    if (pkgInfo.exportsMap) {
      const subMatch = matchSubpathExport(pkgInfo.exportsMap, imp.subpath);
      if (!subMatch.matched) {
        findings.push({
          rule: 'MISSING_SUBPATH_EXPORT',
          severity: 'HIGH',
          file: relFile,
          line: imp.line,
          message: `Subpath "${imp.subpath}" is not exported by ${imp.pkgName}@${pkgInfo.version ?? 'unknown'} (available: ${pkgInfo.exportsList.join(', ') || 'none'}).`,
        });
        continue;
      }
    }

    let meta = pkgInfo.subpathMeta ? pkgInfo.subpathMeta.get(imp.subpath) : null;
    if (!meta && pkgInfo.pkgDir) {
      let entry = resolveDtsEntryForSubpath(pkgInfo.pkgDir, pkgInfo.pkgJson ?? {}, imp.subpath, pkgInfo.exportsMap);
      if (!isDtsFile(entry.file) && pkgInfo.typesPkgDir && pkgInfo.typesPkgJson) {
        const te = resolveDtsEntryForSubpath(pkgInfo.typesPkgDir, pkgInfo.typesPkgJson, imp.subpath, extractExportSubpaths(pkgInfo.typesPkgJson.exports));
        if (te.file) entry = te;
      }
      meta = entry.file ? extractExportsDetailed(entry.file, { root }) : { symbols: new Set(), complete: false };
      if (pkgInfo.subpathMeta) pkgInfo.subpathMeta.set(imp.subpath, meta);
      if (pkgInfo.subpathSymbols) pkgInfo.subpathSymbols.set(imp.subpath, meta.symbols);
    }

    if (meta && meta.complete && meta.symbols.size > 0 && imp.names.length > 0) {
      for (const sym of imp.names) {
        if (!meta.symbols.has(sym)) {
          findings.push({
            rule: 'MISSING_EXPORT',
            severity: 'HIGH',
            file: relFile,
            line: imp.line,
            message: `Symbol "${sym}" is not exported by "${imp.specifier}" (installed ${imp.pkgName}@${pkgInfo.version ?? 'unknown'}).`,
          });
        }
      }
    }
  }

  // Deprecated API usage check for installed Node packages
  const lines = content.split(/\r?\n/);
  for (const depRule of DEPRECATED_PATTERNS) {
    const pkgInfo = nodePackages.get(depRule.pkg);
    if (!pkgInfo || !pkgInfo.installed || !pkgInfo.version) continue;
    const major = parseMajorVersion(pkgInfo.version);
    if (major === null || major < depRule.minMajor) continue;
    for (let i = 0; i < lines.length; i++) {
      if (depRule.regex.test(lines[i])) {
        findings.push({
          rule: 'DEPRECATED_PATTERN',
          severity: 'MEDIUM',
          file: relFile,
          line: i + 1,
          message: `${depRule.message} (installed ${depRule.pkg}@${pkgInfo.version})`,
        });
      }
    }
  }

  return findings;
}

export function parseGoMod(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, module: null, goVersion: null, requires: [], replaces: [] };
  }
  const text = fs.readFileSync(filePath, 'utf8');
  const lines = text.split(/\r?\n/);
  let modName = null;
  let goVersion = null;
  const requires = [];
  const replaces = [];
  let inBlock = null;

  for (const rawLine of lines) {
    const indirect = /\/\/\s*indirect\b/i.test(rawLine);
    const noComment = rawLine.replace(/\/\/.*$/, '').trim();
    if (!noComment) continue;

    if (inBlock) {
      if (noComment === ')') {
        inBlock = null;
        continue;
      }
      if (inBlock === 'require') {
        const parts = noComment.split(/\s+/);
        if (parts.length >= 2) {
          requires.push({ module: parts[0], version: parts[1], indirect });
        }
      } else if (inBlock === 'replace') {
        replaces.push(noComment);
      }
      continue;
    }

    if (noComment.startsWith('module ')) {
      modName = noComment.slice('module '.length).trim();
    } else if (noComment.startsWith('go ')) {
      goVersion = noComment.slice('go '.length).trim();
    } else if (noComment === 'require (' || noComment === 'require(') {
      inBlock = 'require';
    } else if (noComment.startsWith('require ')) {
      const parts = noComment.slice('require '.length).trim().split(/\s+/);
      if (parts.length >= 2) {
        requires.push({ module: parts[0], version: parts[1], indirect });
      }
    } else if (noComment === 'replace (' || noComment === 'replace(') {
      inBlock = 'replace';
    } else if (noComment.startsWith('replace ')) {
      replaces.push(noComment.slice('replace '.length).trim());
    }
  }

  return { exists: true, module: modName, goVersion, requires, replaces };
}

export function inspectGoWorkspace(root, options = {}) {
  const goModPath = path.join(root, 'go.mod');
  const parsed = parseGoMod(goModPath);
  if (!parsed.exists) return null;

  const result = {
    module: parsed.module,
    goVersion: parsed.goVersion,
    requires: parsed.requires,
    replaces: parsed.replaces,
    resolvedModules: [],
    docs: {},
    goDocAvailable: false,
  };

  if (options.noGoDoc) return result;

  try {
    const stdout = execFileSync('go', ['list', '-m', '-json', 'all'], {
      cwd: root,
      timeout: 5000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    result.goDocAvailable = true;
    const chunks = stdout.trim().split(/\}\s*\{/);
    for (let i = 0; i < chunks.length; i++) {
      let jsonStr = chunks[i];
      if (!jsonStr.trim()) continue;
      if (!jsonStr.startsWith('{')) jsonStr = `{${jsonStr}`;
      if (!jsonStr.endsWith('}')) jsonStr = `${jsonStr}}`;
      try {
        const mod = JSON.parse(jsonStr);
        if (mod && mod.Path) {
          result.resolvedModules.push({ path: mod.Path, version: mod.Version ?? 'main' });
        }
      } catch {
        // Skip malformed chunk safely.
      }
    }
  } catch {
    return result;
  }

  const direct = parsed.requires.filter((r) => !r.indirect).slice(0, 5);
  for (const dep of direct) {
    try {
      const docOut = execFileSync('go', ['doc', '-short', dep.module], {
        cwd: root,
        timeout: 5000,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const summaryLines = docOut
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .slice(0, 12);
      if (summaryLines.length > 0) {
        result.docs[dep.module] = summaryLines;
      }
    } catch {
      // Module may not be cached locally; skip quietly.
    }
  }

  return result;
}

function normalizePyName(name) {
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
  const candidates = ['.venv', 'venv', 'env'];
  for (const name of candidates) {
    const venvDir = path.join(root, name);
    if (!fs.existsSync(venvDir)) continue;
    // Windows layout
    const winSite = path.join(venvDir, 'Lib', 'site-packages');
    if (fs.existsSync(winSite) && fs.statSync(winSite).isDirectory()) {
      return { venvDir, sitePackages: winSite };
    }
    // POSIX layout
    const libDir = path.join(venvDir, 'lib');
    if (fs.existsSync(libDir) && fs.statSync(libDir).isDirectory()) {
      try {
        const subdirs = fs.readdirSync(libDir, { withFileTypes: true });
        for (const sub of subdirs) {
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

function parseMajorVersion(versionStr) {
  const m = String(versionStr ?? '').match(/^v?(\d+)/);
  return m ? Number(m[1]) : null;
}

function extractDeclaredMajor(rangeStr) {
  const s = String(rangeStr ?? '').trim();
  if (!s || s === '*' || s === 'latest' || /\|\||<|>|\s/.test(s)) return null;
  if (/^(?:workspace:|file:|link:|git\+|https?:|github:|npm:)/i.test(s)) return null;
  const m = s.match(/^[~^=v]?(\d+)(?:\.(?:\d+|x|\*)(?:\.(?:\d+|x|\*)(?:[-+].*)?)?)?$/i);
  return m ? Number(m[1]) : null;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function checkSkillDrift(skillsDir, installed) {
  const findings = [];
  if (!skillsDir || !fs.existsSync(skillsDir)) {
    return findings;
  }

  let entries;
  try {
    entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return findings;
  }
  entries.sort((a, b) => asciiCompare(a.name, b.name));

  const versionMap = new Map();
  if (installed.nodePackages) {
    for (const [name, info] of installed.nodePackages.entries()) {
      if (info.installed && info.version) {
        versionMap.set(name, { name, version: info.version, major: parseMajorVersion(info.version), ecosystem: 'node' });
      }
    }
  }
  if (installed.pythonPackages) {
    for (const [norm, info] of installed.pythonPackages.entries()) {
      if (info.version) {
        versionMap.set(norm, { name: info.name, version: info.version, major: parseMajorVersion(info.version), ecosystem: 'python' });
      }
    }
  }
  if (installed.go && installed.go.requires) {
    for (const req of installed.go.requires) {
      versionMap.set(req.module, { name: req.module, version: req.version, major: parseMajorVersion(req.version), ecosystem: 'go' });
    }
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const skillMdPath = path.join(skillsDir, entry.name, 'SKILL.md');
    if (!fs.existsSync(skillMdPath)) continue;
    let content;
    try {
      content = fs.readFileSync(skillMdPath, 'utf8');
    } catch {
      continue;
    }

    const relSkillPath = `${entry.name}/SKILL.md`;
    const lines = content.split(/\r?\n/);

    // 1. Version drift: pkg@1.x, pkg v1, pkg==0.100.0 (skipping migration lines mentioning installed major)
    for (const info of versionMap.values()) {
      if (info.major === null) continue;
      const escaped = escapeRegExp(info.name);
      const verRe = new RegExp(`(?:^|[^\\w@/-])${escaped}(?:@|\\s+v|==)(\\d+)(?:\\.(\\d+|x))?(?:\\.(\\d+|x))?`, 'gi');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const matches = [];
        verRe.lastIndex = 0;
        let m;
        while ((m = verRe.exec(line)) !== null) {
          matches.push({ refMajor: Number(m[1]), majorText: m[1], minorText: m[2] });
        }
        if (matches.length === 0) continue;
        // Skip migration/comparison lines that also explicitly mention the currently installed major version.
        if (matches.some((entryMatch) => entryMatch.refMajor === info.major)) continue;
        for (const entryMatch of matches) {
          findings.push({
            rule: 'SKILL_VERSION_DRIFT',
            severity: 'MEDIUM',
            file: relSkillPath,
            line: i + 1,
            message: `Mentions ${info.name} v${entryMatch.majorText}${entryMatch.minorText ? `.${entryMatch.minorText}` : ''}, but workspace has ${info.name}@${info.version} installed.`,
          });
        }
      }
    }

    // 2. Code fence imports vs installed Node packages
    const fenceRe = /```(?:js|mjs|cjs|ts|tsx|jsx|javascript|typescript)\r?\n([\s\S]*?)```/gi;
    let fm;
    while ((fm = fenceRe.exec(content)) !== null) {
      const fenceStartLine = lineNumberAt(content, fm.index) + 1;
      const code = fm[1];
      const imports = parseSourceImports(code);
      for (const imp of imports) {
        const pkgInfo = installed.nodePackages ? installed.nodePackages.get(imp.pkgName) : null;
        if (!pkgInfo || !pkgInfo.installed) continue;
        const absLine = fenceStartLine + imp.line - 1;
        if (pkgInfo.exportsMap) {
          const subMatch = matchSubpathExport(pkgInfo.exportsMap, imp.subpath);
          if (!subMatch.matched) {
            findings.push({
              rule: 'SKILL_API_DRIFT',
              severity: 'HIGH',
              file: relSkillPath,
              line: absLine,
              message: `Code example imports missing subpath "${imp.specifier}" (installed ${pkgInfo.name}@${pkgInfo.version}).`,
            });
            continue;
          }
        }
        const meta = pkgInfo.subpathMeta ? pkgInfo.subpathMeta.get(imp.subpath) : null;
        if (meta && meta.complete && meta.symbols.size > 0) {
          for (const sym of imp.names) {
            if (!meta.symbols.has(sym)) {
              findings.push({
                rule: 'SKILL_API_DRIFT',
                severity: 'HIGH',
                file: relSkillPath,
                line: absLine,
                message: `Code example imports "${sym}" from "${imp.specifier}", which is missing in installed ${imp.pkgName}@${pkgInfo.version}.`,
              });
            }
          }
        }
      }
    }

    // 3. Deprecated CLI/API patterns
    for (const depRule of DEPRECATED_PATTERNS) {
      const info = versionMap.get(depRule.pkg) ?? versionMap.get(normalizePyName(depRule.pkg));
      if (!info || info.major === null || info.major < depRule.minMajor) continue;
      for (let i = 0; i < lines.length; i++) {
        if (depRule.regex.test(lines[i])) {
          findings.push({
            rule: 'DEPRECATED_PATTERN',
            severity: 'MEDIUM',
            file: relSkillPath,
            line: i + 1,
            message: `${depRule.message} (installed ${info.name}@${info.version})`,
          });
        }
      }
    }
  }

  return findings;
}

function getDirtyGitSourceFiles(root) {
  try {
    const out = execFileSync('git', ['diff', '--name-only', 'HEAD'], {
      cwd: root,
      timeout: 3000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => {
        const ext = path.extname(s).toLowerCase();
        return s && (JS_TS_EXTENSIONS.has(ext) || PYTHON_EXTENSIONS.has(ext));
      })
      .map((s) => path.resolve(root, s))
      .filter((p) => fs.existsSync(p));
  } catch {
    return [];
  }
}

function readCache(cachePath) {
  if (!cachePath || !fs.existsSync(cachePath)) {
    return { schemaVersion: CACHE_SCHEMA_VERSION };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { schemaVersion: CACHE_SCHEMA_VERSION, ...parsed };
    }
  } catch {
    // Rebuild cleanly on corrupt cache.
  }
  return { schemaVersion: CACHE_SCHEMA_VERSION };
}

function writeCache(cachePath, cacheObj) {
  if (!cachePath) return;
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, `${JSON.stringify(cacheObj, null, 2)}\n`, 'utf8');
  } catch {
    // Ignore read-only cache failures.
  }
}

function manifestsEqual(prevMap, nextMap) {
  if (!prevMap || typeof prevMap !== 'object') return false;
  const prevKeys = Object.keys(prevMap).sort(asciiCompare);
  const nextKeys = Object.keys(nextMap).sort(asciiCompare);
  if (prevKeys.length !== nextKeys.length) return false;
  for (let i = 0; i < prevKeys.length; i++) {
    if (prevKeys[i] !== nextKeys[i]) return false;
    if (prevMap[prevKeys[i]] !== nextMap[nextKeys[i]]) return false;
  }
  return true;
}

export function runCheck(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : process.cwd();
  const explicitFiles = (rawOptions.files ?? []).map((f) => path.resolve(f));
  const checkSkills = Boolean(rawOptions.checkSkills);
  const skillsDir = rawOptions.skillsDir ? path.resolve(rawOptions.skillsDir) : path.join(root, '.agents', 'skills');
  const noGoDoc = Boolean(rawOptions.noGoDoc);
  const force = Boolean(rawOptions.force);
  const cachePath = rawOptions.cachePath ? path.resolve(rawOptions.cachePath) : path.join(root, '.agents', '.skill-issue-cache.json');

  const manifestEntries = discoverManifests(root);
  const manifestHashes = {};
  for (const [name, entry] of Object.entries(manifestEntries)) {
    manifestHashes[name] = entry.hash;
  }
  const manifestCount = Object.keys(manifestHashes).length;

  const dirtyGitFiles = explicitFiles.length === 0 ? getDirtyGitSourceFiles(root) : [];
  const targetFiles = explicitFiles.length > 0 ? explicitFiles : dirtyGitFiles;

  const canSkip = !force && explicitFiles.length === 0 && !checkSkills && dirtyGitFiles.length === 0;
  const cache = readCache(cachePath);
  const prev = cache.rtfm;
  if (
    canSkip &&
    prev &&
    prev.rulesVersion === RULES_VERSION &&
    prev.status === 'clean' &&
    manifestsEqual(prev.manifests, manifestHashes)
  ) {
    return {
      rulesVersion: RULES_VERSION,
      root,
      manifestCount,
      scannedCount: 0,
      changedCount: 0,
      skipped: true,
      realitySheet: { node: [], go: null, python: [] },
      findings: [],
      diagnostics: [],
      exitCode: 0,
    };
  }

  const findings = [];
  const diagnostics = [];

  // Node / TS inspection
  const aliases = loadPathAliases(root);
  const hasNodeModules = Boolean(findNodeModulesRoot(root));
  const nodePackages = new Map();
  const nodeSummary = [];
  if (manifestEntries['package.json']) {
    const pkg = parsePackageJson(manifestEntries['package.json'].path);
    if (!pkg.ok) {
      findings.push({
        rule: 'MANIFEST_PARSE_ERROR',
        severity: 'HIGH',
        file: 'package.json',
        line: 1,
        message: pkg.error,
      });
    } else {
      const declared = { ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies };
      for (const name of Object.keys(declared).sort(asciiCompare)) {
        const info = inspectNodePackage(root, name);
        nodePackages.set(name, info);
        nodeSummary.push({
          name,
          declared: declared[name],
          installed: info.installed ? info.version : null,
          exports: info.exportsList,
          symbols: [...info.symbols].sort(asciiCompare).slice(0, 12),
        });
        if (hasNodeModules && Object.prototype.hasOwnProperty.call(pkg.dependencies, name)) {
          if (!info.installed) {
            findings.push({
              rule: 'UNINSTALLED_DEPENDENCY',
              severity: 'MEDIUM',
              file: 'package.json',
              line: 1,
              message: `Declared dependency "${name}" (${declared[name]}) is not installed in node_modules.`,
            });
          } else if (info.version) {
            const declaredMajor = extractDeclaredMajor(declared[name]);
            const installedMajor = parseMajorVersion(info.version);
            if (declaredMajor !== null && installedMajor !== null && declaredMajor !== installedMajor) {
              findings.push({
                rule: 'VERSION_MISMATCH',
                severity: 'MEDIUM',
                file: 'package.json',
                line: 1,
                message: `Declared "${name}": "${declared[name]}" (major ${declaredMajor}), but installed version is ${info.version} (major ${installedMajor}).`,
              });
            }
          }
        }
      }
    }
  }

  // Go inspection
  const goInfo = manifestEntries['go.mod'] ? inspectGoWorkspace(root, { noGoDoc }) : null;

  // Python inspection
  const pyDeclared = new Map();
  if (manifestEntries['requirements.txt']) {
    for (const req of parseRequirementsTxt(manifestEntries['requirements.txt'].path)) {
      pyDeclared.set(req.normalized, req);
    }
  }
  if (manifestEntries['pyproject.toml']) {
    for (const req of parsePyprojectToml(manifestEntries['pyproject.toml'].path)) {
      if (!pyDeclared.has(req.normalized)) pyDeclared.set(req.normalized, req);
    }
  }
  const venv = discoverPythonVenv(root);
  const pythonPackages = venv ? inspectPythonVenv(venv.sitePackages) : new Map();
  const pythonSummary = [];
  for (const [norm, req] of [...pyDeclared.entries()].sort((a, b) => asciiCompare(a[0], b[0]))) {
    const inst = pythonPackages.get(norm);
    pythonSummary.push({
      name: req.name,
      declared: req.constraint,
      installed: inst ? inst.version : null,
      exports: inst ? inst.exports.slice(0, 10) : [],
    });
  }

  for (const filePath of targetFiles) {
    findings.push(...checkSourceFileDrift(filePath, root, nodePackages, { pythonPackages, hasVenv: Boolean(venv), aliases }));
  }

  // Skill drift inspection
  if (checkSkills) {
    findings.push(...checkSkillDrift(skillsDir, { nodePackages, pythonPackages, go: goInfo }));
  }

  findings.sort((a, b) => asciiCompare(a.file, b.file) || (a.line ?? 0) - (b.line ?? 0) || asciiCompare(a.rule, b.rule));

  const hasHigh = findings.some((f) => f.severity === 'HIGH' || f.severity === 'CRITICAL');
  const hasMediumOrLow = findings.some((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');
  let exitCode = 0;
  let status = 'clean';
  if (hasHigh) {
    exitCode = 2;
    status = 'error';
  } else if (hasMediumOrLow || diagnostics.length > 0) {
    exitCode = 1;
    status = 'drift';
  }

  const changedCount = prev && manifestsEqual(prev.manifests, manifestHashes) ? 0 : manifestCount;
  cache.schemaVersion = CACHE_SCHEMA_VERSION;
  cache.rtfm = {
    rulesVersion: RULES_VERSION,
    manifests: manifestHashes,
    status,
    checkedAt: new Date().toISOString(),
  };
  writeCache(cachePath, cache);

  return {
    rulesVersion: RULES_VERSION,
    root,
    manifestCount,
    scannedCount: manifestCount,
    changedCount,
    skipped: false,
    realitySheet: {
      node: nodeSummary,
      go: goInfo,
      python: pythonSummary,
    },
    findings,
    diagnostics,
    exitCode,
  };
}

export function formatReport(report, options = {}) {
  if (options.json) {
    return JSON.stringify(report, null, 2);
  }

  if (report.skipped && report.findings.length === 0) {
    return `OK: ${report.manifestCount} manifests verified (0 changed, 0 scanned).`;
  }

  if (
    report.findings.length === 0 &&
    report.realitySheet.node.length === 0 &&
    !report.realitySheet.go &&
    report.realitySheet.python.length === 0
  ) {
    return `OK: ${report.manifestCount} manifests verified (${report.changedCount} changed, ${report.scannedCount} scanned, 0 drift).`;
  }

  const lines = [];
  const headerPrefix = report.findings.length > 0 ? 'DRIFT' : 'OK';
  lines.push(
    `${headerPrefix}: ${report.manifestCount} manifests inspected (${report.findings.length} findings)`
  );

  lines.push('');
  lines.push('## Installed Reality Sheet');

  if (report.realitySheet.node.length > 0) {
    lines.push('### Node / TypeScript');
    for (const pkg of report.realitySheet.node) {
      const ver = pkg.installed ? `${pkg.installed}` : 'not installed';
      const syms = pkg.symbols.length > 0 ? ` — exports: ${pkg.symbols.join(', ')}` : '';
      const subs = pkg.exports.length > 0 ? ` [subpaths: ${pkg.exports.join(', ')}]` : '';
      lines.push(`- \`${pkg.name}\`: declared \`${pkg.declared}\`, installed \`${ver}\`${subs}${syms}`);
    }
  }

  if (report.realitySheet.go) {
    const go = report.realitySheet.go;
    lines.push(`### Go (${go.module ?? 'unknown'}, go ${go.goVersion ?? '?'})`);
    for (const dep of go.requires) {
      const tag = dep.indirect ? ' (indirect)' : '';
      lines.push(`- \`${dep.module}\` \`${dep.version}\`${tag}`);
    }
  }

  if (report.realitySheet.python.length > 0) {
    lines.push('### Python');
    for (const pkg of report.realitySheet.python) {
      const ver = pkg.installed ? pkg.installed : 'not found in venv';
      const syms = pkg.exports.length > 0 ? ` — exports: ${pkg.exports.join(', ')}` : '';
      lines.push(`- \`${pkg.name}\`: declared \`${pkg.declared}\`, installed \`${ver}\`${syms}`);
    }
  }

  if (report.findings.length > 0) {
    lines.push('');
    lines.push('## Drift Findings');
    for (const f of report.findings) {
      lines.push(`- ${f.severity} \`${f.rule}\` (${f.file}:${f.line}): ${f.message}`);
    }
  }

  return lines.join('\n');
}

function isDirectRun(metaUrl) {
  if (!process.argv[1]) return false;
  const selfPath = path.resolve(fileURLToPath(metaUrl));
  const entryPath = path.resolve(process.argv[1]);
  if (process.platform === 'win32') {
    return selfPath.toLowerCase() === entryPath.toLowerCase();
  }
  return selfPath === entryPath;
}

if (isDirectRun(import.meta.url)) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(HELP_TEXT);
      process.exit(0);
    }
    const report = runCheck(opts);
    console.log(formatReport(report, { json: opts.json }));
    process.exit(report.exitCode);
  } catch (err) {
    console.error(`ERROR: ${err.message}`);
    process.exit(2);
  }
}
