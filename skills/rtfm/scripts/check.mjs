#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  JS_TS_EXTENSIONS,
  extractDeclaredMajor,
  extractDtsExports,
  extractExportSubpaths,
  extractExportsDetailed,
  findNodeModulesRoot,
  hasVerbatimModuleSyntax,
  inspectNodePackage,
  isDtsFile,
  lineNumberAt,
  loadPathAliases,
  matchSubpathExport,
  parsePackageJson,
  parseSourceImports,
  resolveDtsEntryForSubpath,
} from './node-inspector.mjs';
import {
  PYTHON_EXTENSIONS,
  discoverPythonVenv,
  inspectPythonVenv,
  isLocalPythonModule,
  normalizePyName,
  parsePyprojectToml,
  parsePythonImports,
  parseRequirementsTxt,
} from './python-inspector.mjs';
import { inspectGoWorkspace, parseGoMod } from './go-inspector.mjs';
import {
  RUST_EXTENSIONS,
  inspectRustWorkspace,
  parseCargoLock,
  parseCargoToml,
  parseRustImports,
} from './rust-inspector.mjs';
import { discoverWorkspaces, lookupSignature } from './signature-lookup.mjs';
import {
  parsePackageLock,
  parsePnpmLock,
  parseUvLock,
  parseYarnLock,
} from './lockfile-inspector.mjs';

export {
  parsePackageJson,
  inspectNodePackage,
  extractDtsExports,
  extractExportsDetailed,
  loadPathAliases,
  parseSourceImports,
  parsePythonImports,
  parseGoMod,
  inspectGoWorkspace,
  parseRequirementsTxt,
  parsePyprojectToml,
  discoverPythonVenv,
  inspectPythonVenv,
  parseCargoToml,
  parseCargoLock,
  inspectRustWorkspace,
  parseRustImports,
  discoverWorkspaces,
  lookupSignature,
  parsePackageLock,
  parsePnpmLock,
  parseYarnLock,
  parseUvLock,
};

export const RULES_VERSION = '2.2.0';

const CACHE_SCHEMA_VERSION = 1;
const MANIFEST_NAMES = [
  'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock',
  'go.mod', 'requirements.txt', 'pyproject.toml', 'uv.lock', 'Cargo.toml', 'Cargo.lock',
];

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
  '  --file <path>        Target source file (.js/.ts/.py/.rs) to check imports (repeatable)',
  '  --lookup <pkg> [sym] Extract live local signature & related types for a package symbol',
  '  --symbol <name>      Explicit symbol name for --lookup (alternative to positional/pkg:sym)',
  '  --workspaces         Discover monorepo workspaces (npm, pnpm, Cargo) in Reality Sheet',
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

function parseMajorVersion(versionStr) {
  const m = String(versionStr ?? '').match(/^v?(\d+)/);
  return m ? Number(m[1]) : null;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = new Array(n + 1);
  let curr = new Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[n];
}

export function suggestExports(missingSym, availableSymbols, limit = 3) {
  const target = String(missingSym ?? '');
  const targetLower = target.toLowerCase();
  const candidates = [...availableSymbols].filter((s) => s && s !== 'default' && s !== target);
  const scored = [];

  for (const sym of candidates) {
    const symLower = sym.toLowerCase();
    const dist = levenshtein(targetLower, symLower);
    const maxDist = Math.max(2, Math.floor(Math.max(target.length, sym.length) * 0.35));
    const isSub = targetLower.length >= 3 && (symLower.includes(targetLower) || targetLower.includes(symLower));
    if (dist <= maxDist || isSub) {
      scored.push({ sym, dist, isSub: isSub ? 0 : 1 });
    }
  }

  scored.sort((a, b) => a.dist - b.dist || a.isSub - b.isSub || asciiCompare(a.sym, b.sym));
  return scored.slice(0, limit).map((s) => s.sym);
}

function formatExportHint(missingSym, availableSymbols) {
  const suggestions = suggestExports(missingSym, availableSymbols);
  if (suggestions.length > 0) {
    return ` — did you mean: ${suggestions.join(', ')}?`;
  }
  const sorted = [...availableSymbols].filter((s) => s && s !== 'default').sort(asciiCompare);
  if (sorted.length > 0) {
    const suffix = sorted.length > 6 ? ', ...' : '';
    return ` — available: ${sorted.slice(0, 6).join(', ')}${suffix}`;
  }
  return '';
}

function readValueArg(argv, i, flag) {
  const next = argv[i + 1];
  if (next === undefined) throw new Error(`Missing value for ${flag}`);
  return next;
}

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    root: process.cwd(),
    files: [],
    lookup: undefined,
    symbol: undefined,
    workspaces: false,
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
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--workspaces') opts.workspaces = true;
    else if (arg === '--check-skills') opts.checkSkills = true;
    else if (arg === '--no-go-doc') opts.noGoDoc = true;
    else if (arg === '--lookup') {
      const val = readValueArg(argv, i, '--lookup');
      if (val.includes(':') && !val.startsWith('@')) {
        const [p, s] = val.split(':');
        opts.lookup = p;
        opts.symbol = opts.symbol ?? s;
      } else {
        opts.lookup = val;
        if (argv[i + 2] && !argv[i + 2].startsWith('-')) {
          opts.symbol = opts.symbol ?? argv[i + 2];
          i++;
        }
      }
      i++;
    } else if (arg.startsWith('--lookup=')) {
      const val = arg.slice('--lookup='.length);
      if (val.includes(':') && !val.startsWith('@')) {
        const [p, s] = val.split(':');
        opts.lookup = p;
        opts.symbol = opts.symbol ?? s;
      } else {
        opts.lookup = val;
      }
    } else if (arg === '--symbol') { opts.symbol = readValueArg(argv, i, '--symbol'); i++; }
    else if (arg.startsWith('--symbol=')) opts.symbol = arg.slice('--symbol='.length);
    else if (arg === '--root') { opts.root = path.resolve(readValueArg(argv, i, '--root')); i++; }
    else if (arg.startsWith('--root=')) opts.root = path.resolve(arg.slice('--root='.length));
    else if (arg === '--file') { opts.files.push(path.resolve(readValueArg(argv, i, '--file'))); i++; }
    else if (arg.startsWith('--file=')) opts.files.push(path.resolve(arg.slice('--file='.length)));
    else if (arg === '--skills-dir') { opts.skillsDir = path.resolve(readValueArg(argv, i, '--skills-dir')); i++; }
    else if (arg.startsWith('--skills-dir=')) opts.skillsDir = path.resolve(arg.slice('--skills-dir='.length));
    else if (arg === '--cache') { opts.cache = path.resolve(readValueArg(argv, i, '--cache')); i++; }
    else if (arg.startsWith('--cache=')) opts.cache = path.resolve(arg.slice('--cache='.length));
    else throw new Error(`Unknown option: ${arg}`);
  }

  return {
    root: opts.root,
    files: opts.files,
    lookup: opts.lookup,
    symbol: opts.symbol,
    workspaces: opts.workspaces,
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
        manifests[name] = { path: fullPath, hash: sha256File(fullPath) };
      } catch {
        // Ignore unreadable manifest safely.
      }
    }
  }
  return manifests;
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

  if (RUST_EXTENSIONS.has(ext)) {
    const rustInfo = options.rust;
    if (rustInfo) {
      const known = new Set();
      if (rustInfo.normalizedPackageName) known.add(rustInfo.normalizedPackageName);
      for (const c of rustInfo.crates) {
        known.add(c.normalized);
        known.add(c.name.toLowerCase().replaceAll('_', '-'));
      }
      for (const imp of parseRustImports(content)) {
        if (!known.has(imp.normalized)) {
          findings.push({
            rule: 'UNINSTALLED_IMPORT',
            severity: 'HIGH',
            file: relFile,
            line: imp.line,
            message: `Rust crate "${imp.crate}" is not declared in Cargo.toml.`,
          });
        }
      }
    }
    return findings;
  }

  if (PYTHON_EXTENSIONS.has(ext)) {
    const pythonPackages = options.pythonPackages ?? new Map();
    const hasVenv = options.hasVenv ?? pythonPackages.size > 0;
    if (hasVenv) {
      for (const imp of parsePythonImports(content)) {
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
              const hint = formatExportHint(sym, exportSet);
              findings.push({
                rule: 'MISSING_EXPORT',
                severity: 'HIGH',
                file: relFile,
                line: imp.line,
                message: `Symbol "${sym}" is not exported in __all__ by "${imp.topPkg}" (installed ${pkgInfo.name}==${pkgInfo.version})${hint}`,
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
  for (const imp of parseSourceImports(content, { aliases })) {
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

    if (imp.kind === 'cjs' && pkgInfo.isEsmOnly) {
      findings.push({
        rule: 'CJS_REQUIRE_ESM',
        severity: 'HIGH',
        file: relFile,
        line: imp.line,
        message: `CommonJS require("${imp.specifier}") targets ESM-only package ${imp.pkgName}@${pkgInfo.version ?? 'unknown'}.`,
      });
    }

    if (pkgInfo.exportsMap && !pkgInfo.ambientSubpaths?.has(imp.subpath)) {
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
      meta = entry.file ? extractExportsDetailed(entry.file, { root, pkgName: imp.pkgName, subpath: imp.subpath }) : { symbols: new Set(), symbolKinds: new Map(), complete: false };
      if (pkgInfo.subpathMeta) pkgInfo.subpathMeta.set(imp.subpath, meta);
      if (pkgInfo.subpathSymbols) pkgInfo.subpathSymbols.set(imp.subpath, meta.symbols);
    }

    if (meta && meta.complete && meta.symbols.size > 0 && imp.names.length > 0) {
      const isJsSource = /\.[mc]?js$|\.jsx$/i.test(filePath);
      const isTsSource = /\.[mc]?ts$|\.tsx$/i.test(filePath);
      const verbatim = options.verbatimModuleSyntax ?? (isTsSource ? hasVerbatimModuleSyntax(root) : false);
      for (const sym of imp.names) {
        if (!meta.symbols.has(sym)) {
          const hint = formatExportHint(sym, meta.symbols);
          findings.push({
            rule: 'MISSING_EXPORT',
            severity: 'HIGH',
            file: relFile,
            line: imp.line,
            message: `Symbol "${sym}" is not exported by "${imp.specifier}" (installed ${imp.pkgName}@${pkgInfo.version ?? 'unknown'})${hint}`,
          });
        } else if (meta.symbolKinds && meta.symbolKinds.get(sym) === 'type' && !imp.isTypeOnly) {
          if (isJsSource) {
            findings.push({
              rule: 'TYPE_IMPORT_IN_JS',
              severity: 'HIGH',
              file: relFile,
              line: imp.line,
              message: `Type-only symbol "${sym}" from "${imp.specifier}" cannot be imported at runtime in JS.`,
            });
          } else if (isTsSource && verbatim) {
            findings.push({
              rule: 'TYPE_ONLY_VALUE_IMPORT',
              severity: 'LOW',
              file: relFile,
              line: imp.line,
              message: `Type-only symbol "${sym}" should use "import type" with verbatimModuleSyntax enabled.`,
            });
          }
        }
      }
    }
  }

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

export function checkSkillDrift(skillsDir, installed) {
  const findings = [];
  if (!skillsDir || !fs.existsSync(skillsDir)) return findings;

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
  if (installed.rust && installed.rust.crates) {
    for (const c of installed.rust.crates) {
      const ver = c.versions && c.versions.length > 0 ? c.versions[0] : null;
      if (ver) {
        versionMap.set(`cargo:${c.normalized}`, { name: c.pkgName, version: ver, major: parseMajorVersion(ver), ecosystem: 'rust' });
      }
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

    const fenceRe = /```(?:js|mjs|cjs|ts|tsx|jsx|javascript|typescript)\r?\n([\s\S]*?)```/gi;
    let fm;
    while ((fm = fenceRe.exec(content)) !== null) {
      const fenceStartLine = lineNumberAt(content, fm.index) + 1;
      for (const imp of parseSourceImports(fm[1])) {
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
              message: `Code example imports missing subpath "${imp.specifier}" (installed ${imp.pkgName}@${pkgInfo.version}).`,
            });
            continue;
          }
        }
        const meta = pkgInfo.subpathMeta ? pkgInfo.subpathMeta.get(imp.subpath) : null;
        if (meta && meta.complete && meta.symbols.size > 0) {
          for (const sym of imp.names) {
            if (!meta.symbols.has(sym)) {
              const hint = formatExportHint(sym, meta.symbols);
              findings.push({
                rule: 'SKILL_API_DRIFT',
                severity: 'HIGH',
                file: relSkillPath,
                line: absLine,
                message: `Code example imports "${sym}" from "${imp.specifier}", which is missing in installed ${imp.pkgName}@${pkgInfo.version}${hint}`,
              });
            }
          }
        }
      }
    }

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
        return s && (JS_TS_EXTENSIONS.has(ext) || PYTHON_EXTENSIONS.has(ext) || RUST_EXTENSIONS.has(ext));
      })
      .map((s) => path.resolve(root, s))
      .filter((p) => fs.existsSync(p));
  } catch {
    return [];
  }
}

function readCache(cachePath) {
  if (!cachePath || !fs.existsSync(cachePath)) return { schemaVersion: CACHE_SCHEMA_VERSION };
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

  if (rawOptions.lookup) {
    const sig = lookupSignature(root, rawOptions.lookup, rawOptions.symbol ?? null, {
      noGoDoc,
      cargoRegistryDir: rawOptions.cargoRegistryDir,
    });
    return {
      rulesVersion: RULES_VERSION,
      root,
      manifestCount: 0,
      scannedCount: 0,
      changedCount: 0,
      skipped: false,
      lookupResult: sig,
      workspaces: [],
      realitySheet: { node: [], go: null, python: [], rust: null },
      findings: [],
      diagnostics: [],
      exitCode: sig.found ? 0 : 1,
    };
  }

  const workspaces = rawOptions.workspaces ? discoverWorkspaces(root) : [];
  const manifestEntries = discoverManifests(root);
  const manifestHashes = {};
  for (const [name, entry] of Object.entries(manifestEntries)) {
    manifestHashes[name] = entry.hash;
  }
  const manifestCount = Object.keys(manifestHashes).length;

  const dirtyGitFiles = explicitFiles.length === 0 ? getDirtyGitSourceFiles(root) : [];
  const targetFiles = explicitFiles.length > 0 ? explicitFiles : dirtyGitFiles;

  const canSkip = !force && explicitFiles.length === 0 && !checkSkills && !rawOptions.workspaces && dirtyGitFiles.length === 0;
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
      realitySheet: { node: [], go: null, python: [], rust: null },
      findings: [],
      diagnostics: [],
      exitCode: 0,
    };
  }

  const findings = [];
  const diagnostics = [];

  const aliases = loadPathAliases(root);
  const hasNodeModules = Boolean(findNodeModulesRoot(root));
  const nodeLockVersions = new Map();
  if (manifestEntries['package-lock.json']) {
    for (const [k, v] of parsePackageLock(manifestEntries['package-lock.json'].path)) nodeLockVersions.set(k, v);
  }
  if (manifestEntries['pnpm-lock.yaml']) {
    for (const [k, v] of parsePnpmLock(manifestEntries['pnpm-lock.yaml'].path)) {
      if (!nodeLockVersions.has(k)) nodeLockVersions.set(k, v);
    }
  }
  if (manifestEntries['yarn.lock']) {
    for (const [k, v] of parseYarnLock(manifestEntries['yarn.lock'].path)) {
      if (!nodeLockVersions.has(k)) nodeLockVersions.set(k, v);
    }
  }
  const hasNodeLock = nodeLockVersions.size > 0;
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
        const lockedVer = !info.installed && hasNodeLock ? (nodeLockVersions.get(name) ?? null) : null;
        if (lockedVer) {
          info.version = lockedVer;
          info.lockedOnly = true;
          info.installed = true;
        }
        nodePackages.set(name, info);
        nodeSummary.push({
          name,
          declared: declared[name],
          installed: info.installed ? (lockedVer ? `${lockedVer} (lockfile)` : info.version) : null,
          exports: info.exportsList,
          symbols: [...info.symbols].sort(asciiCompare).slice(0, 12),
        });
        if (Object.prototype.hasOwnProperty.call(pkg.dependencies, name)) {
          if (hasNodeModules && !info.installed) {
            findings.push({
              rule: 'UNINSTALLED_DEPENDENCY',
              severity: 'MEDIUM',
              file: 'package.json',
              line: 1,
              message: `Declared dependency "${name}" (${declared[name]}) is not installed in node_modules.`,
            });
          } else if (info.installed && info.version) {
            const declaredMajor = extractDeclaredMajor(declared[name]);
            const installedMajor = parseMajorVersion(info.version);
            if (declaredMajor !== null && installedMajor !== null && declaredMajor !== installedMajor) {
              findings.push({
                rule: 'VERSION_MISMATCH',
                severity: 'MEDIUM',
                file: 'package.json',
                line: 1,
                message: `Declared "${name}": "${declared[name]}" (major ${declaredMajor}), but ${lockedVer ? 'lockfile' : 'installed'} version is ${info.version} (major ${installedMajor}).`,
              });
            }
          }
        }
      }
    }
  }

  const goInfo = manifestEntries['go.mod'] ? inspectGoWorkspace(root, { noGoDoc }) : null;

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
  const uvLocked = manifestEntries['uv.lock'] ? parseUvLock(manifestEntries['uv.lock'].path) : new Map();
  if (!venv && uvLocked.size > 0) {
    for (const [norm, ver] of uvLocked.entries()) {
      pythonPackages.set(norm, { name: norm, version: ver, exports: [], lockedOnly: true });
    }
  }
  const pythonSummary = [];
  for (const [norm, req] of [...pyDeclared.entries()].sort((a, b) => asciiCompare(a[0], b[0]))) {
    const inst = pythonPackages.get(norm);
    if (!inst && uvLocked.has(norm)) {
      const lv = uvLocked.get(norm);
      pythonPackages.set(norm, { name: req.name, version: lv, exports: [], lockedOnly: true });
    }
    const finalInst = pythonPackages.get(norm);
    pythonSummary.push({
      name: req.name,
      declared: req.constraint,
      installed: finalInst ? (finalInst.lockedOnly ? `${finalInst.version} (lockfile)` : finalInst.version) : null,
      exports: finalInst ? finalInst.exports.slice(0, 10) : [],
    });
    if (finalInst && finalInst.lockedOnly && req.constraint) {
      const cm = String(req.constraint).match(/^(?:==|~=)(\d+)/);
      const dm = cm ? Number(cm[1]) : null;
      const lm = parseMajorVersion(finalInst.version);
      if (dm !== null && lm !== null && dm !== lm) {
        findings.push({
          rule: 'VERSION_MISMATCH',
          severity: 'MEDIUM',
          file: manifestEntries['pyproject.toml'] ? 'pyproject.toml' : 'requirements.txt',
          line: 1,
          message: `Declared "${req.name}" (${req.constraint}, major ${dm}), but uv.lock has ${finalInst.version} (major ${lm}).`,
        });
      }
    }
  }

  const rustInfo = manifestEntries['Cargo.toml'] ? inspectRustWorkspace(root) : null;
  if (rustInfo && rustInfo.findings.length > 0) {
    findings.push(...rustInfo.findings);
  }

  for (const filePath of targetFiles) {
    findings.push(...checkSourceFileDrift(filePath, root, nodePackages, {
      pythonPackages,
      hasVenv: Boolean(venv),
      aliases,
      rust: rustInfo,
    }));
  }

  if (checkSkills) {
    findings.push(...checkSkillDrift(skillsDir, { nodePackages, pythonPackages, go: goInfo, rust: rustInfo }));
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
    lookupResult: null,
    workspaces,
    realitySheet: {
      node: nodeSummary,
      go: goInfo,
      python: pythonSummary,
      rust: rustInfo,
    },
    findings,
    diagnostics,
    exitCode,
  };
}

export function formatReport(report, options = {}) {
  if (options.json) return JSON.stringify(report, null, 2);
  if (report.lookupResult) {
    const lr = report.lookupResult;
    if (!lr.found) {
      return `NOT FOUND: ${lr.package}${lr.symbol ? `.${lr.symbol}` : ''} (${lr.ecosystem}${lr.version ? `@${lr.version}` : ''})`;
    }
    const lines = [
      `SIGNATURE: ${lr.package}${lr.symbol ? `.${lr.symbol}` : ''} (${lr.ecosystem}${lr.version ? `@${lr.version}` : ''})`,
    ];
    for (const sig of lr.signatures) {
      lines.push(sig);
    }
    if (lr.relatedTypes && lr.relatedTypes.length > 0) {
      lines.push('', '## Related Types');
      for (const rt of lr.relatedTypes) lines.push(rt);
    }
    return lines.join('\n');
  }
  if (report.skipped && report.findings.length === 0) {
    return `OK: ${report.manifestCount} manifests verified (0 changed, 0 scanned).`;
  }
  if (
    report.findings.length === 0 &&
    report.realitySheet.node.length === 0 &&
    !report.realitySheet.go &&
    report.realitySheet.python.length === 0 &&
    !report.realitySheet.rust
  ) {
    return `OK: ${report.manifestCount} manifests verified (${report.changedCount} changed, ${report.scannedCount} scanned, 0 drift).`;
  }

  const lines = [];
  const headerPrefix = report.findings.length > 0 ? 'DRIFT' : 'OK';
  lines.push(`${headerPrefix}: ${report.manifestCount} manifests inspected (${report.findings.length} findings)`);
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

  if (report.realitySheet.rust) {
    const r = report.realitySheet.rust;
    lines.push(`### Rust (${r.packageName ?? 'workspace'}, edition ${r.edition ?? '?'})`);
    for (const c of r.crates) {
      const ver = c.installed ? c.installed : 'not in Cargo.lock';
      const tag = c.dev ? ' (dev)' : '';
      lines.push(`- \`${c.pkgName}\`: declared \`${c.declared}\`, locked \`${ver}\`${tag}`);
    }
  }

  if (report.workspaces && report.workspaces.length > 0) {
    lines.push('### Workspaces');
    for (const ws of report.workspaces) {
      lines.push(`- \`${ws.name}\` (${ws.ecosystem}) — \`${ws.relPath}\``);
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
  if (process.platform === 'win32') return selfPath.toLowerCase() === entryPath.toLowerCase();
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
