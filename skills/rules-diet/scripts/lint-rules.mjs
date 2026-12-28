#!/usr/bin/env node
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  detectDirectiveContradictions,
  detectDuplicateRuleFiles,
  formatRulesSarif,
  scanRuleSecurity,
} from './rules-security.mjs';

export {
  detectDirectiveContradictions,
  detectDuplicateRuleFiles,
  formatRulesSarif,
  scanRuleSecurity,
};

export const RULES_VERSION = '1.2.0';

const CACHE_SCHEMA_VERSION = 1;
const DEFAULT_MAX_FILE_TOKENS = 2000;
const DEFAULT_MAX_TOTAL_TOKENS = 6000;
const DEFAULT_MAX_FILE_LINES = 300;
const STRICT_MAX_FILE_TOKENS = 1200;
const STRICT_MAX_TOTAL_TOKENS = 4000;
const STRICT_MAX_FILE_LINES = 200;
const MAX_RECURSIVE_DEPTH = 4;

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'target', '.agents', 'fixtures']);
const ROOT_RULE_FILES = [
  'AGENTS.md',
  'CLAUDE.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  path.join('.github', 'copilot-instructions.md'),
];
const RULE_DIRS = [
  { dir: path.join('.cursor', 'rules'), exts: new Set(['.mdc', '.md']) },
  { dir: path.join('.github', 'instructions'), suffix: '.instructions.md' },
  { dir: path.join('.gemini', 'rules'), exts: new Set(['.md']) },
  { dir: path.join('.claude', 'rules'), exts: new Set(['.md']) },
];
const NESTED_RULE_NAMES = new Set(['AGENTS.md', 'CLAUDE.md', 'GEMINI.md']);
const NEGATION_EXAMPLE_RE = /\b(?:never|do\s+not|don't|avoid|no\s+shared|e\.g\.|for\s+example|such\s+as|instead\s+of|placeholder|copies\s+only)\b/i;

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const HELP_TEXT = [
  'Usage: node lint-rules.mjs [options]',
  '',
  'Audit repository instruction and rule files (AGENTS.md, CLAUDE.md, GEMINI.md,',
  '.cursorrules, .cursor/rules, copilot-instructions.md) for stale references,',
  'conflicting directives, duplicate bloat, and indirect prompt injection.',
  '',
  'Options:',
  '  --root <dir>       Workspace root directory (default: current directory)',
  '  --file <path>      Specific rule file to audit (repeatable)',
  '  --recursive        Also discover nested AGENTS.md/CLAUDE.md/GEMINI.md (max depth 4)',
  '  --strict             Use tighter token and line-count budgets',
  '  --fail-on <severity> Exit 2 if findings meet or exceed severity (low|medium|high|critical)',
  '  --cache <path>       Cache JSON file path (default: <root>/.agents/.skill-issue-cache.json)',
  '  --sarif            Emit SARIF 2.1.0 JSON for GitHub Code Scanning',
  '  --force            Bypass cache and re-audit all rule files',
  '  --json             Emit compact JSON output',
  '  --help             Show this help message',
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
  if (next === undefined) throw new Error(`Missing value for ${flag}`);
  return next;
}

function normalizeFailOn(raw) {
  const val = String(raw ?? '').trim().toUpperCase();
  if (!['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(val)) {
    throw new Error(`Invalid --fail-on value "${raw}". Expected low, medium, high, or critical.`);
  }
  return val;
}

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    root: process.cwd(),
    files: [],
    recursive: false,
    strict: false,
    failOn: null,
    cache: undefined,
    sarif: false,
    force: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--recursive') opts.recursive = true;
    else if (arg === '--strict') opts.strict = true;
    else if (arg === '--sarif') opts.sarif = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--fail-on') { opts.failOn = normalizeFailOn(readValueArg(argv, i, '--fail-on')); i++; }
    else if (arg.startsWith('--fail-on=')) opts.failOn = normalizeFailOn(arg.slice('--fail-on='.length));
    else if (arg === '--root') { opts.root = path.resolve(readValueArg(argv, i, '--root')); i++; }
    else if (arg.startsWith('--root=')) opts.root = path.resolve(arg.slice('--root='.length));
    else if (arg === '--file') { opts.files.push(path.resolve(readValueArg(argv, i, '--file'))); i++; }
    else if (arg.startsWith('--file=')) opts.files.push(path.resolve(arg.slice('--file='.length)));
    else if (arg === '--cache') { opts.cache = path.resolve(readValueArg(argv, i, '--cache')); i++; }
    else if (arg.startsWith('--cache=')) opts.cache = path.resolve(arg.slice('--cache='.length));
    else throw new Error(`Unknown option: ${arg}`);
  }

  return {
    root: opts.root,
    files: opts.files,
    recursive: opts.recursive,
    strict: opts.strict,
    failOn: opts.failOn,
    cachePath: opts.cache ?? path.join(opts.root, '.agents', '.skill-issue-cache.json'),
    sarif: opts.sarif,
    force: opts.force,
    json: opts.json,
    help: opts.help,
  };
}

export function estimateTokens(text) {
  const s = String(text ?? '');
  if (!s) return 0;
  let ascii = 0;
  let nonAscii = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) < 128) ascii++;
    else nonAscii++;
  }
  return Math.ceil(ascii / 4 + nonAscii);
}

function walkNestedRuleFiles(dir, depth, out) {
  if (depth > MAX_RECURSIVE_DEPTH) return;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkNestedRuleFiles(path.join(dir, entry.name), depth + 1, out);
    } else if (entry.isFile() && depth > 0 && NESTED_RULE_NAMES.has(entry.name)) {
      out.push(path.join(dir, entry.name));
    }
  }
}

export function discoverRuleFiles(root, options = {}) {
  const absRoot = path.resolve(root);
  const seen = new Set();
  const found = [];

  const addIfFile = (fullPath) => {
    const abs = path.resolve(fullPath);
    const key = process.platform === 'win32' ? abs.toLowerCase() : abs;
    if (seen.has(key)) return;
    try {
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        seen.add(key);
        found.push(abs);
      }
    } catch {
      // Ignore unreadable path.
    }
  };

  for (const rel of ROOT_RULE_FILES) {
    addIfFile(path.join(absRoot, rel));
  }

  for (const spec of RULE_DIRS) {
    const absDir = path.join(absRoot, spec.dir);
    if (!fs.existsSync(absDir)) continue;
    try {
      if (!fs.statSync(absDir).isDirectory()) continue;
      for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (spec.suffix && entry.name.toLowerCase().endsWith(spec.suffix)) {
          addIfFile(path.join(absDir, entry.name));
        } else if (spec.exts && spec.exts.has(path.extname(entry.name).toLowerCase())) {
          addIfFile(path.join(absDir, entry.name));
        }
      }
    } catch {
      // Ignore inaccessible rule directory.
    }
  }

  if (options.recursive) {
    const nested = [];
    walkNestedRuleFiles(absRoot, 0, nested);
    for (const p of nested) addIfFile(p);
  }

  found.sort((a, b) => asciiCompare(toPosix(path.relative(absRoot, a)), toPosix(path.relative(absRoot, b))));
  return found;
}

function loadPackageJsonInfo(root) {
  const pjPath = path.join(root, 'package.json');
  if (!fs.existsSync(pjPath)) return { exists: false, scripts: new Set() };
  try {
    const parsed = JSON.parse(fs.readFileSync(pjPath, 'utf8'));
    const scripts = parsed && typeof parsed.scripts === 'object' && parsed.scripts
      ? new Set(Object.keys(parsed.scripts))
      : new Set();
    return { exists: true, scripts };
  } catch {
    return { exists: false, scripts: new Set() };
  }
}

function isIgnorablePathToken(raw) {
  const s = String(raw ?? '').trim().replace(/^[./\\]+/, '');
  if (!s) return true;
  if (/^[a-z]+:\/\//i.test(raw) || /^mailto:/i.test(raw) || raw.startsWith('#')) return true;
  if (raw.startsWith('/') || raw.startsWith('\\') || /^[A-Za-z]:[\\/]/.test(raw)) return true;
  if (raw.startsWith('@') || raw.includes('..')) return true;
  if (/[<>*{}$[\]|]/.test(raw)) return true;
  if (/^(?:text|application|image|audio|video|font)\//i.test(raw)) return true;
  if (/^(?:node_modules|\.agents|tmp|\.git)(?:\/|$)/i.test(s)) return true;
  if (!raw.includes('/') && !raw.includes('\\')) return true;
  return false;
}

function refExists(root, baseDir, refPath) {
  const cleaned = refPath.replace(/#.*$/, '').replace(/\?.*$/, '').trim();
  if (!cleaned) return true;
  const fromFile = path.resolve(baseDir, cleaned);
  if (fs.existsSync(fromFile)) return true;
  const fromRoot = path.resolve(root, cleaned);
  return fs.existsSync(fromRoot);
}

function collectWorkspaceFiles(root, maxFiles = 2000) {
  const results = [];
  const absRoot = path.resolve(root);
  function walk(dir, depth) {
    if (depth > 6 || results.length >= maxFiles) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        results.push(toPosix(path.relative(absRoot, full)));
      }
    }
  }
  walk(absRoot, 0);
  results.sort(asciiCompare);
  return results;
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

export function suggestClosestPaths(missingRef, workspaceFiles = [], limit = 2) {
  const normMissing = toPosix(String(missingRef ?? '').replace(/^[./\\]+/, '').trim()).toLowerCase();
  if (!normMissing || workspaceFiles.length === 0) return [];
  const missingBase = path.posix.basename(normMissing);
  const scored = [];

  for (const cand of workspaceFiles) {
    const normCand = cand.toLowerCase();
    const candBase = path.posix.basename(normCand);
    const exactBase = candBase === missingBase && missingBase.length >= 4;
    const baseDist = levenshtein(missingBase, candBase);
    const pathDist = levenshtein(normMissing, normCand);
    const baseMax = Math.max(2, Math.floor(Math.max(missingBase.length, candBase.length) * 0.4));
    const pathMax = Math.max(3, Math.floor(Math.max(normMissing.length, normCand.length) * 0.4));
    if (exactBase || baseDist <= baseMax || pathDist <= pathMax) {
      scored.push({ cand, exactBase: exactBase ? 0 : 1, baseDist, pathDist });
    }
  }

  scored.sort((a, b) => a.exactBase - b.exactBase || a.pathDist - b.pathDist || a.baseDist - b.baseDist || asciiCompare(a.cand, b.cand));
  return scored.slice(0, limit).map((s) => s.cand);
}

function loadRepoPolicy(root) {
  const empty = { ignoreRules: new Set(), suppress: [], budgets: {} };
  if (!root) return empty;
  const cfgPath = path.join(root, '.agents', 'skill-issue.config.json');
  if (!fs.existsSync(cfgPath)) return empty;
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return empty;
    return {
      ignoreRules: new Set(Array.isArray(parsed.ignoreRules) ? parsed.ignoreRules.map((r) => String(r).trim()) : []),
      suppress: Array.isArray(parsed.suppress) ? parsed.suppress.filter((s) => s && typeof s === 'object') : [],
      budgets: parsed.budgets && typeof parsed.budgets === 'object' ? parsed.budgets : {},
    };
  } catch {
    return empty;
  }
}

function isSuppressedFinding(f, policy) {
  if (!policy) return false;
  if (policy.ignoreRules?.has(f.rule)) return true;
  for (const s of policy.suppress ?? []) {
    if (s.rule && s.rule !== f.rule) continue;
    if (s.path && !String(f.file ?? '').replaceAll('\\', '/').includes(String(s.path).replaceAll('\\', '/'))) continue;
    if (s.rule || s.path) return true;
  }
  return false;
}

function loadMakefileTargets(root) {
  const mkPath = path.join(root, 'Makefile');
  if (!fs.existsSync(mkPath)) return { exists: false, targets: new Set() };
  try {
    const targets = new Set();
    const lines = fs.readFileSync(mkPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const m = line.match(/^([A-Za-z0-9_.-]+)\s*:(?!=)/);
      if (m && !m[1].startsWith('.')) targets.add(m[1]);
    }
    return { exists: true, targets };
  } catch {
    return { exists: false, targets: new Set() };
  }
}

export function parseRuleFrontmatter(content) {
  const match = String(content ?? '').match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return { hasFrontmatter: false, data: {} };
  const data = {};
  const lines = match[1].split(/\r?\n/);
  const parseList = (raw) => {
    const inner = raw.trim().replace(/^\[|\]$/g, '').trim();
    if (!inner) return [];
    return inner.split(',').map((item) => item.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
  };
  for (let i = 0; i < lines.length; i++) {
    const kv = lines[i].match(/^([A-Za-z_][\w-]*)\s*:\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const val = kv[2].trim();
    if (key === 'alwaysApply') {
      data.alwaysApply = /^true$/i.test(val);
    } else if (key === 'globs' || key === 'applyTo') {
      if (!val) {
        const items = [];
        while (i + 1 < lines.length && /^\s*-\s+/.test(lines[i + 1])) {
          i++;
          items.push(lines[i].replace(/^\s*-\s+/, '').trim().replace(/^['"]|['"]$/g, ''));
        }
        data[key] = items;
      } else if (val.startsWith('[') && val.endsWith(']')) {
        data[key] = parseList(val);
      } else {
        const unq = val.replace(/^['"]|['"]$/g, '');
        data[key] = unq.includes(',') ? unq.split(',').map((x) => x.trim()).filter(Boolean) : [unq];
      }
    } else {
      data[key] = val.replace(/^['"]|['"]$/g, '');
    }
  }
  return { hasFrontmatter: true, data };
}

export function globToRegExp(globPattern) {
  const norm = toPosix(String(globPattern ?? '').trim().replace(/^[./]+/, ''));
  let re = '^';
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if (ch === '{') {
      const close = norm.indexOf('}', i + 1);
      if (close !== -1) {
        const opts = norm.slice(i + 1, close).split(',').map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
        re += `(?:${opts.join('|')})`;
        i = close;
      } else {
        re += '\\{';
      }
    } else {
      re += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  re += '$';
  return new RegExp(re, 'i');
}

export function checkRuleFrontmatter(content, relPath, tokens, linesCount, workspaceFiles = []) {
  const findings = [];
  const lower = String(relPath ?? '').toLowerCase();
  if (!lower.endsWith('.mdc') && !lower.endsWith('.instructions.md')) return findings;
  const parsed = parseRuleFrontmatter(content);
  if (!parsed.hasFrontmatter) return findings;

  const patterns = [
    ...(Array.isArray(parsed.data.globs) ? parsed.data.globs : []),
    ...(Array.isArray(parsed.data.applyTo) ? parsed.data.applyTo : []),
  ];
  for (const pat of patterns) {
    if (!pat || pat === '*' || pat === '**' || pat === '**/*') continue;
    const re = globToRegExp(pat);
    if (!workspaceFiles.some((f) => re.test(f))) {
      findings.push({
        rule: 'DEAD_RULE_GLOB',
        severity: 'MEDIUM',
        file: relPath,
        line: 1,
        message: `Rule glob pattern "${pat}" matches 0 files in workspace.`,
      });
    }
  }

  if (parsed.data.alwaysApply === true && (tokens > 800 || linesCount > 120)) {
    findings.push({
      rule: 'ALWAYS_APPLY_BLOAT',
      severity: 'MEDIUM',
      file: relPath,
      line: 1,
      message: `Rule file "${relPath}" sets alwaysApply: true with ~${tokens} tokens (${linesCount} lines); scope with globs or trim.`,
    });
  }

  return findings;
}

export function checkDeadReferences(content, relPath, root, pkgJsonInfo = { exists: false, scripts: new Set() }, options = {}) {
  const findings = [];
  const seen = new Set();
  const baseDir = path.dirname(path.resolve(root, relPath));
  const lines = String(content ?? '').split(/\r?\n/);
  let inFence = false;
  let cachedWorkspaceFiles = options.workspaceFiles ?? null;
  const makefileInfo = options.makefileInfo ?? loadMakefileTargets(root);

  const getHint = (missingTarget) => {
    if (cachedWorkspaceFiles === null) {
      cachedWorkspaceFiles = collectWorkspaceFiles(root);
    }
    const suggestions = suggestClosestPaths(missingTarget, cachedWorkspaceFiles, 2);
    return suggestions.length > 0 ? ` — did you mean: ${suggestions.join(', ')}?` : '';
  };

  const pushUnique = (rule, lineNo, message, key) => {
    const dedupe = `${rule}:${lineNo}:${key}`;
    if (seen.has(dedupe)) return;
    seen.add(dedupe);
    findings.push({ rule, severity: 'MEDIUM', file: relPath, line: lineNo, message });
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }

    const isNegated = NEGATION_EXAMPLE_RE.test(line);

    if (inFence) {
      // Concrete `node <script.(mjs|js|cjs|ts)>` or `python[3] <script.py>` inside code blocks
      if (!isNegated) {
        for (const m of line.matchAll(/\bnode\s+([^\s'"`|;&><]+\.(?:mjs|js|cjs|mts|ts))\b/g)) {
          const target = m[1];
          if (target.startsWith('-') || /[<>*{}$[\]]/.test(target) || target.includes('..')) continue;
          if (!refExists(root, baseDir, target)) {
            pushUnique('DEAD_FILE_REF', lineNo, `Referenced script "${target}" does not exist in workspace${getHint(target)}`, target);
          }
        }
        for (const m of line.matchAll(/\bpython3?\s+([^\s'"`|;&><]+\.py)\b/g)) {
          const target = m[1];
          if (target.startsWith('-') || /[<>*{}$[\]]/.test(target) || target.includes('..')) continue;
          if (!refExists(root, baseDir, target)) {
            pushUnique('DEAD_FILE_REF', lineNo, `Referenced Python script "${target}" does not exist in workspace${getHint(target)}`, target);
          }
        }
      }
    } else {
      // Markdown links [label](target)
      for (const m of line.matchAll(/\[[^\]]*\]\(([^)\s]+)\)/g)) {
        const rawTarget = m[1].trim();
        if (/^[a-z]+:\/\//i.test(rawTarget) || /^mailto:/i.test(rawTarget) || /^file:\/\//i.test(rawTarget) || rawTarget.startsWith('#')) {
          continue;
        }
        const cleaned = rawTarget.replace(/#.*$/, '').replace(/\?.*$/, '');
        if (!cleaned || /[<>*{}$[\]]/.test(cleaned) || cleaned.includes('..')) continue;
        if (!refExists(root, baseDir, cleaned)) {
          pushUnique('DEAD_FILE_REF', lineNo, `Broken Markdown link target "${rawTarget}"${getHint(cleaned)}`, cleaned);
        }
      }

      // Inline code paths `dir/file.ext`
      if (!isNegated) {
        for (const m of line.matchAll(/`([^`\r\n]+)`/g)) {
          const tok = m[1].trim();
          if (tok.includes(' ') || !/\.[A-Za-z0-9]{1,8}$/.test(tok)) continue;
          if (isIgnorablePathToken(tok)) continue;
          if (!refExists(root, baseDir, tok)) {
            pushUnique('DEAD_FILE_REF', lineNo, `Referenced path "${tok}" does not exist in workspace${getHint(tok)}`, tok);
          }
        }
      }
    }

    // Package script references: npm/pnpm/yarn/bun run <script> (or npm/pnpm test)
    if (pkgJsonInfo.exists && !isNegated) {
      for (const m of line.matchAll(/\b(?:npm|pnpm|yarn|bun)\s+run\s+([A-Za-z0-9:._-]+)/g)) {
        const scriptName = m[1];
        if (!pkgJsonInfo.scripts.has(scriptName)) {
          pushUnique('DEAD_SCRIPT_REF', lineNo, `Referenced package.json script "${scriptName}" is not defined.`, `run:${scriptName}`);
        }
      }
      if (/\b(?:npm|pnpm)\s+test\b/.test(line) && !pkgJsonInfo.scripts.has('test')) {
        pushUnique('DEAD_SCRIPT_REF', lineNo, 'Referenced package.json "test" script is not defined.', 'test');
      }
    }
    if (makefileInfo.exists && !isNegated) {
      for (const m of line.matchAll(/\bmake\s+(?:-[A-Za-z]+\s+|[A-Za-z_][\w]*=[^\s]+\s+)*([A-Za-z0-9_.-]+)\b/g)) {
        const tgt = m[1];
        if (!makefileInfo.targets.has(tgt)) {
          pushUnique('DEAD_SCRIPT_REF', lineNo, `Referenced Makefile target "${tgt}" is not defined.`, `make:${tgt}`);
        }
      }
    }
  }

  return findings;
}

function readCache(cachePath) {
  if (!cachePath || !fs.existsSync(cachePath)) return { schemaVersion: CACHE_SCHEMA_VERSION };
  try {
    const parsed = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { schemaVersion: CACHE_SCHEMA_VERSION, ...parsed };
    }
  } catch {
    // Ignore corrupt cache safely.
  }
  return { schemaVersion: CACHE_SCHEMA_VERSION };
}

function writeCache(cachePath, obj) {
  if (!cachePath) return;
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  } catch {
    // Ignore read-only cache path.
  }
}

function mapsEqual(a, b) {
  if (!a || !b) return false;
  const ka = Object.keys(a).sort(asciiCompare);
  const kb = Object.keys(b).sort(asciiCompare);
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] !== kb[i] || a[ka[i]] !== b[kb[i]]) return false;
  }
  return true;
}

export function runRulesAudit(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : process.cwd();
  const cachePath = rawOptions.cachePath
    ? path.resolve(rawOptions.cachePath)
    : path.join(root, '.agents', '.skill-issue-cache.json');
  const force = Boolean(rawOptions.force);
  const strict = Boolean(rawOptions.strict);
  const policy = loadRepoPolicy(root);
  const maxFileTokens = Number(policy.budgets?.maxRuleFileTokens) > 0
    ? Number(policy.budgets.maxRuleFileTokens)
    : (strict ? STRICT_MAX_FILE_TOKENS : DEFAULT_MAX_FILE_TOKENS);
  const maxTotalTokens = Number(policy.budgets?.maxRuleTotalTokens) > 0
    ? Number(policy.budgets.maxRuleTotalTokens)
    : (strict ? STRICT_MAX_TOTAL_TOKENS : DEFAULT_MAX_TOTAL_TOKENS);
  const maxFileLines = strict ? STRICT_MAX_FILE_LINES : DEFAULT_MAX_FILE_LINES;
  const explicitFiles = Array.isArray(rawOptions.files) && rawOptions.files.length > 0;
  const targetFiles = explicitFiles
    ? rawOptions.files.map((p) => path.resolve(p))
    : discoverRuleFiles(root, { recursive: Boolean(rawOptions.recursive) });

  const currentHashes = {};
  const missingExplicit = [];
  for (const fp of targetFiles) {
    const label = toPosix(path.relative(root, fp) || path.basename(fp));
    if (!fs.existsSync(fp)) {
      if (explicitFiles) missingExplicit.push(label);
      continue;
    }
    try {
      currentHashes[label] = createHash('sha256').update(fs.readFileSync(fp)).digest('hex');
    } catch {
      if (explicitFiles) missingExplicit.push(label);
    }
  }
  const pjPath = path.join(root, 'package.json');
  if (fs.existsSync(pjPath)) {
    try {
      currentHashes['__meta:package.json'] = createHash('sha256').update(fs.readFileSync(pjPath)).digest('hex');
    } catch {
      // Ignore unreadable package.json.
    }
  }

  const cache = readCache(cachePath);
  const prev = cache.rulesDiet;
  if (
    !force &&
    missingExplicit.length === 0 &&
    prev &&
    prev.rulesVersion === RULES_VERSION &&
    Boolean(prev.strict) === strict &&
    prev.status === 'clean' &&
    mapsEqual(prev.files, currentHashes)
  ) {
    return {
      rulesVersion: RULES_VERSION,
      fileCount: prev.fileCount ?? Object.keys(currentHashes).filter((k) => !k.startsWith('__meta:')).length,
      scannedCount: 0,
      changedCount: 0,
      skipped: true,
      totalTokens: 0,
      topFiles: [],
      findings: [],
      exitCode: 0,
    };
  }

  const pkgJsonInfo = loadPackageJsonInfo(root);
  const makefileInfo = loadMakefileTargets(root);
  let workspaceFiles = null;
  const getWsFiles = () => {
    if (workspaceFiles === null) workspaceFiles = collectWorkspaceFiles(root);
    return workspaceFiles;
  };
  let findings = [];
  const ruleDocs = [];
  let totalTokens = 0;

  for (const label of missingExplicit) {
    findings.push({
      rule: 'RULES_READ_ERROR',
      severity: 'HIGH',
      file: label,
      line: 1,
      message: `Explicit rule file not found or unreadable: ${label}`,
    });
  }

  for (const fp of targetFiles) {
    if (!fs.existsSync(fp)) continue;
    const relPath = toPosix(path.relative(root, fp) || path.basename(fp));
    let content;
    try {
      const buf = fs.readFileSync(fp);
      if (buf.includes(0)) continue;
      content = buf.toString('utf8');
    } catch (err) {
      findings.push({
        rule: 'RULES_READ_ERROR',
        severity: 'HIGH',
        file: relPath,
        line: 1,
        message: `Could not read rule file "${relPath}": ${err.message}`,
      });
      continue;
    }

    const tokens = estimateTokens(content);
    const linesCount = content.split(/\r?\n/).length;
    totalTokens += tokens;
    ruleDocs.push({ relPath, content, tokens, lines: linesCount });

    if (tokens > maxFileTokens || linesCount > maxFileLines) {
      findings.push({
        rule: 'RULES_FILE_BLOAT',
        severity: 'MEDIUM',
        file: relPath,
        line: 1,
        message: `Rule file "${relPath}" is large (~${tokens} tokens, ${linesCount} lines; recommended <= ${maxFileTokens} tokens / ${maxFileLines} lines).`,
      });
    }

    findings.push(...scanRuleSecurity(content, relPath));
    findings.push(...checkDeadReferences(content, relPath, root, pkgJsonInfo, { makefileInfo }));
    const lowerRel = relPath.toLowerCase();
    if (lowerRel.endsWith('.mdc') || lowerRel.endsWith('.instructions.md')) {
      findings.push(...checkRuleFrontmatter(content, relPath, tokens, linesCount, getWsFiles()));
    }
  }

  findings.push(...detectDirectiveContradictions(ruleDocs));
  findings.push(...detectDuplicateRuleFiles(ruleDocs));

  if (totalTokens > maxTotalTokens) {
    findings.push({
      rule: 'RULES_TOKEN_BLOAT',
      severity: 'MEDIUM',
      file: 'workspace',
      line: 1,
      message: `Combined always-loaded rule files consume ~${totalTokens} tokens (recommended <= ${maxTotalTokens}).`,
    });
  }

  findings = findings.filter((f) => !isSuppressedFinding(f, policy));

  const topFiles = [...ruleDocs]
    .sort((a, b) => b.tokens - a.tokens || asciiCompare(a.relPath, b.relPath))
    .slice(0, 5)
    .map((d) => ({ file: d.relPath, tokens: d.tokens, lines: d.lines }));

  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) || asciiCompare(a.file, b.file) || (a.line - b.line));

  const hasHigh = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const hasMedLow = findings.some((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');
  let exitCode = 0;
  let status = 'clean';
  if (rawOptions.failOn) {
    const threshold = SEVERITY_ORDER[normalizeFailOn(rawOptions.failOn)];
    const exceeded = findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= threshold);
    if (exceeded) exitCode = 2;
    status = hasHigh ? 'error' : (hasMedLow ? 'warn' : 'clean');
  } else if (hasHigh) { exitCode = 2; status = 'error'; }
  else if (hasMedLow) { exitCode = 1; status = 'warn'; }

  cache.schemaVersion = CACHE_SCHEMA_VERSION;
  cache.rulesDiet = {
    rulesVersion: RULES_VERSION,
    strict,
    files: currentHashes,
    fileCount: ruleDocs.length,
    status,
    checkedAt: new Date().toISOString(),
  };
  writeCache(cachePath, cache);

  return {
    rulesVersion: RULES_VERSION,
    fileCount: ruleDocs.length,
    scannedCount: ruleDocs.length,
    changedCount: ruleDocs.length,
    skipped: false,
    totalTokens,
    topFiles,
    findings,
    exitCode,
  };
}

export function formatReport(report, options = {}) {
  if (options.sarif) return formatRulesSarif(report);
  if (options.json) return JSON.stringify(report, null, 2);

  if (report.findings.length === 0) {
    if (report.skipped) {
      return `OK: ${report.fileCount} rule files verified (0 changed, 0 scanned).`;
    }
    const tokNote = report.totalTokens > 0 ? `, ~${report.totalTokens} rule tokens` : '';
    return `OK: ${report.fileCount} rule files verified (${report.changedCount} changed, ${report.scannedCount} scanned, 0 issues${tokNote}).`;
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of report.findings) {
    if (f.severity in counts) counts[f.severity]++;
  }
  const summary = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].filter((k) => counts[k] > 0).map((k) => `${counts[k]} ${k}`).join(', ');
  const lines = [`RISK: ${report.findings.length} rule findings (${summary})`];
  for (const f of report.findings) {
    lines.push(`- ${f.severity} \`${f.rule}\` (${f.file}:${f.line}): ${f.message}`);
  }
  if (report.topFiles && report.topFiles.length > 0 && report.findings.some((f) => f.rule.includes('BLOAT'))) {
    lines.push('', 'Top rule file token consumers:');
    for (const tf of report.topFiles) {
      lines.push(`- \`${tf.file}\`: ~${tf.tokens} tokens (${tf.lines} lines)`);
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
    const report = runRulesAudit(opts);
    console.log(formatReport(report, { json: opts.json, sarif: opts.sarif }));
    process.exit(report.exitCode);
  } catch (err) {
    console.error(`ERROR: ${err.message}`);
    process.exit(2);
  }
}
