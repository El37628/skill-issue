#!/usr/bin/env node
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  decodeObfuscatedPayloads,
  foldStringExpressions,
  stripLineComment,
  trackVariableAssignments,
} from './deobfuscate.mjs';
import {
  computeTrustScore,
  diffCapabilities,
  extractCapabilities,
  formatSarif,
} from './capabilities.mjs';
import { scanWorkspaceHooks } from './workspace-hooks.mjs';
import {
  analyzeCrossFileTaint,
  getChangedSkillDirs,
  isHostAllowed,
  loadRepoPolicy,
} from './policy-and-taint.mjs';

export {
  decodeObfuscatedPayloads,
  foldStringExpressions,
  stripLineComment,
  trackVariableAssignments,
  computeTrustScore,
  diffCapabilities,
  extractCapabilities,
  formatSarif,
  scanWorkspaceHooks,
  analyzeCrossFileTaint,
  getChangedSkillDirs,
  isHostAllowed,
  loadRepoPolicy,
};

export const RULES_VERSION = '2.3.0';

const CACHE_SCHEMA_VERSION = 1;
const ALLOWLIST_SCHEMA_VERSION = 1;
const OVERSIZED_SCRIPT_BYTES = 102400; // 100 KB
const MAX_NODE_MODULES_ENTRIES = 200;
const MAX_NODE_MODULES_DEPTH = 2;

const INSTALL_HOOK_NAMES = new Set([
  'preinstall', 'install', 'postinstall', 'prepare',
  'prepublish', 'prepublishOnly', 'preuninstall', 'postuninstall',
]);
const MCP_CONFIG_NAMES = new Set(['.mcp.json', 'mcp.json', 'mcp-servers.json']);

const rev = (s) => [...s].reverse().join('');

const SCRIPT_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx',
  '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.py', '.rb', '.bat', '.cmd',
]);

const TEXT_DOC_EXTENSIONS = new Set(['.md', '.mdx', '.txt', '.rst']);

const BENIGN_DOTFILES = new Set(['.gitignore', '.gitkeep', '.editorconfig', '.gitattributes']);

const BINARY_EXTENSIONS = new Set([
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.node',
  '.pyd', '.class', '.jar', '.o', '.a', '.lib', '.com', '.msi', '.elf',
]);

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  CLEAN: 0,
};

const HELP_TEXT = [
  'Usage: node scan.mjs [options]',
  '',
  'Audit installed agent skills offline for tampering, supply-chain risks, and prompt injection.',
  '',
  'Options:',
  '  --root <dir>         Workspace root directory (default: current directory)',
  '  --skills-dir <dir>   Skills directory to scan (default: <root>/.agents/skills)',
  '  --global             Scan global agent skill dirs (~/.agents, ~/.claude, ~/.codex, ~/.cursor)',
  '  --ack <skill>        Pin current SHA-256 hash of a reviewed skill into the allowlist (repeatable)',
  '  --allowlist <path>   Allowlist JSON path (default: <root>/.agents/trust-issues-allow.json)',
  '  --cache <path>       Cache JSON file path (default: <root>/.agents/.skill-issue-cache.json)',
  '  --lockfile <path>    Lockfile path (default: <root>/skills-lock.json)',
  '  --force              Bypass cache and allowlist (or allow acknowledging CRITICAL skills)',
  '  --diff               Show capability profiles and escalation diffs on updated skills',
  '  --changed-only       Scan only skill folders modified/untracked in git diff',
  '  --base-ref <ref>     Git base ref for --changed-only (default: HEAD)',
  '  --repo-hooks         Audit untrusted repo auto-exec hooks (.claude, .cursor, .vscode, .git/hooks)',
  '  --fail-on <severity> Exit 2 if findings meet or exceed severity (low|medium|high|critical)',
  '  --sarif              Emit SARIF 2.1.0 JSON for GitHub Code Scanning',
  '  --json               Emit compact JSON output',
  '  --help               Show this help message',
].join('\n');

function toPosix(relPath) {
  return relPath.split(path.sep).join('/').replaceAll('\\', '/');
}

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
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
    root: undefined,
    skillsDir: undefined,
    global: false,
    ack: [],
    allowlist: undefined,
    cache: undefined,
    lockfile: undefined,
    force: false,
    diff: false,
    changedOnly: false,
    baseRef: 'HEAD',
    repoHooks: false,
    failOn: null,
    sarif: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--diff') {
      opts.diff = true;
    } else if (arg === '--changed-only') {
      opts.changedOnly = true;
    } else if (arg === '--base-ref') {
      opts.baseRef = readValueArg(argv, i, '--base-ref');
      i++;
    } else if (arg.startsWith('--base-ref=')) {
      opts.baseRef = arg.slice('--base-ref='.length);
    } else if (arg === '--repo-hooks') {
      opts.repoHooks = true;
    } else if (arg === '--fail-on') {
      opts.failOn = normalizeFailOn(readValueArg(argv, i, '--fail-on'));
      i++;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = normalizeFailOn(arg.slice('--fail-on='.length));
    } else if (arg === '--sarif') {
      opts.sarif = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--global' || arg === '-g') {
      opts.global = true;
    } else if (arg === '--root') {
      opts.root = path.resolve(readValueArg(argv, i, '--root'));
      i++;
    } else if (arg.startsWith('--root=')) {
      opts.root = path.resolve(arg.slice('--root='.length));
    } else if (arg === '--skills-dir') {
      opts.skillsDir = path.resolve(readValueArg(argv, i, '--skills-dir'));
      i++;
    } else if (arg.startsWith('--skills-dir=')) {
      opts.skillsDir = path.resolve(arg.slice('--skills-dir='.length));
    } else if (arg === '--ack') {
      opts.ack.push(readValueArg(argv, i, '--ack'));
      i++;
    } else if (arg.startsWith('--ack=')) {
      opts.ack.push(arg.slice('--ack='.length));
    } else if (arg === '--allowlist') {
      opts.allowlist = path.resolve(readValueArg(argv, i, '--allowlist'));
      i++;
    } else if (arg.startsWith('--allowlist=')) {
      opts.allowlist = path.resolve(arg.slice('--allowlist='.length));
    } else if (arg === '--cache') {
      opts.cache = path.resolve(readValueArg(argv, i, '--cache'));
      i++;
    } else if (arg.startsWith('--cache=')) {
      opts.cache = path.resolve(arg.slice('--cache='.length));
    } else if (arg === '--lockfile') {
      opts.lockfile = path.resolve(readValueArg(argv, i, '--lockfile'));
      i++;
    } else if (arg.startsWith('--lockfile=')) {
      opts.lockfile = path.resolve(arg.slice('--lockfile='.length));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  const root = opts.root ?? (opts.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const skillsDir = opts.skillsDir ?? (opts.global ? path.join(os.homedir(), '.agents', 'skills') : path.join(root, '.agents', 'skills'));
  const cachePath = opts.cache ?? (opts.global && !opts.root
    ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
    : path.join(root, '.agents', '.skill-issue-cache.json'));
  const allowlistPath = opts.allowlist ?? (opts.global && !opts.root
    ? path.join(os.homedir(), '.agents', 'trust-issues-allow.json')
    : path.join(root, '.agents', 'trust-issues-allow.json'));
  const lockfilePath = opts.lockfile ?? (opts.global
    ? path.join(os.homedir(), '.agents', '.skill-lock.json')
    : path.join(root, 'skills-lock.json'));

  return {
    root,
    skillsDir,
    explicitSkillsDir: Boolean(opts.skillsDir),
    global: opts.global,
    ack: opts.ack,
    allowlistPath,
    cachePath,
    lockfilePath,
    force: opts.force,
    diff: opts.diff,
    changedOnly: opts.changedOnly,
    baseRef: opts.baseRef,
    repoHooks: opts.repoHooks,
    failOn: opts.failOn,
    sarif: opts.sarif,
    json: opts.json,
    help: opts.help,
  };
}

function normalizeFailOn(raw) {
  const val = String(raw ?? '').trim().toUpperCase();
  if (!['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(val)) {
    throw new Error(`Invalid --fail-on value "${raw}". Expected low, medium, high, or critical.`);
  }
  return val;
}

function isInsideDir(candidate, baseDir) {
  const rel = path.relative(baseDir, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function discoverSkills(skillsDir) {
  if (!fs.existsSync(skillsDir)) {
    return [];
  }
  let entries;
  try {
    entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const skills = [];
  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const fullPath = path.join(skillsDir, entry.name);
    let isDir = entry.isDirectory();
    if (!isDir && entry.isSymbolicLink()) {
      try {
        isDir = fs.statSync(fullPath).isDirectory();
      } catch {
        isDir = false;
      }
    }
    if (!isDir) continue;
    const directSkillMd = path.join(fullPath, 'SKILL.md');
    if (!fs.existsSync(directSkillMd)) {
      let nested = [];
      try {
        for (const child of fs.readdirSync(fullPath, { withFileTypes: true })) {
          if (child.name === '.git' || child.name === 'node_modules') continue;
          const childFull = path.join(fullPath, child.name);
          let childIsDir = child.isDirectory();
          if (!childIsDir && child.isSymbolicLink()) {
            try { childIsDir = fs.statSync(childFull).isDirectory(); } catch { childIsDir = false; }
          }
          if (!childIsDir) continue;
          if (fs.existsSync(path.join(childFull, 'SKILL.md'))) {
            nested.push({ name: child.name, dir: childFull });
          }
        }
      } catch {
        nested = [];
      }
      if (nested.length > 0) {
        skills.push(...nested);
        continue;
      }
    }
    skills.push({ name: entry.name, dir: fullPath });
  }
  skills.sort((a, b) => asciiCompare(a.name, b.name));
  return skills;
}

export function getDefaultGlobalSkillDirs() {
  const home = os.homedir();
  return [
    path.join(home, '.agents', 'skills'),
    path.join(home, '.claude', 'skills'),
    path.join(home, '.codex', 'skills'),
    path.join(home, '.cursor', 'skills'),
    path.join(home, '.gemini', 'skills'),
    path.join(home, '.gemini', 'antigravity', 'skills'),
  ];
}

export function discoverGlobalSkills(dirs = getDefaultGlobalSkillDirs()) {
  const seenRealDirs = new Set();
  const seenNames = new Map();
  const skills = [];
  const diagnostics = [];

  for (const dir of dirs) {
    for (const skill of discoverSkills(dir)) {
      let realDir;
      try {
        realDir = fs.realpathSync(skill.dir);
      } catch {
        realDir = path.resolve(skill.dir);
      }
      const normReal = process.platform === 'win32' ? realDir.toLowerCase() : realDir;
      if (seenRealDirs.has(normReal)) continue;
      seenRealDirs.add(normReal);

      if (seenNames.has(skill.name)) {
        diagnostics.push(`DUPLICATE_SKILL_NAME: "${skill.name}" found in both "${seenNames.get(skill.name)}" and "${skill.dir}".`);
      } else {
        seenNames.set(skill.name, skill.dir);
      }
      skills.push(skill);
    }
  }

  skills.sort((a, b) => asciiCompare(a.name, b.name) || asciiCompare(a.dir, b.dir));
  return { skills, diagnostics };
}

export function walkFiles(skillDir, options = {}) {
  const skipNodeModules = Boolean(options.skipNodeModules);
  const capNodeModules = options.capNodeModules !== false;
  const files = [];
  const directories = [];
  const symlinks = [];
  const nodeModulesDirs = [];
  let realBase;
  try {
    realBase = fs.realpathSync(skillDir);
  } catch {
    realBase = path.resolve(skillDir);
  }

  let cappedNmCount = 0;

  function visit(currentDir, inNodeModules, nmDepth) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => asciiCompare(a.name, b.name));

    for (const entry of entries) {
      if (entry.name === '.git') continue;
      const fullPath = path.join(currentDir, entry.name);
      const relPath = toPosix(path.relative(skillDir, fullPath));

      if (entry.isSymbolicLink()) {
        let target = '';
        let escaped = false;
        try {
          target = fs.readlinkSync(fullPath);
          const resolved = fs.realpathSync(fullPath);
          escaped = !isInsideDir(resolved, realBase);
        } catch {
          const fallbackTarget = target ? path.resolve(currentDir, target) : '';
          escaped = fallbackTarget ? !isInsideDir(fallbackTarget, realBase) : true;
        }
        symlinks.push({ relPath, fullPath, target, escaped });
        continue;
      }

      if (entry.isDirectory()) {
        if (entry.name === 'node_modules') {
          nodeModulesDirs.push({ relPath, fullPath });
          if (skipNodeModules) continue;
          if (!capNodeModules) {
            directories.push({ relPath, fullPath, inNodeModules: true });
            visit(fullPath, true, 1);
          } else {
            directories.push({ relPath, fullPath, inNodeModules: true });
            visit(fullPath, true, 1);
          }
          continue;
        }

        if (inNodeModules && capNodeModules) {
          if (cappedNmCount >= MAX_NODE_MODULES_ENTRIES || nmDepth >= MAX_NODE_MODULES_DEPTH) {
            directories.push({ relPath, fullPath, inNodeModules: true, capped: true });
            continue;
          }
          cappedNmCount++;
        }

        directories.push({ relPath, fullPath, inNodeModules });
        visit(fullPath, inNodeModules, inNodeModules ? nmDepth + 1 : 0);
        continue;
      }

      if (entry.isFile()) {
        if (inNodeModules && capNodeModules) {
          if (cappedNmCount >= MAX_NODE_MODULES_ENTRIES) {
            continue;
          }
          cappedNmCount++;
        }
        let size = 0;
        try {
          size = fs.statSync(fullPath).size;
        } catch {
          size = 0;
        }
        files.push({ relPath, fullPath, name: entry.name, size, inNodeModules });
      }
    }
  }

  visit(skillDir, false, 0);
  files.sort((a, b) => asciiCompare(a.relPath, b.relPath));
  directories.sort((a, b) => asciiCompare(a.relPath, b.relPath));
  symlinks.sort((a, b) => asciiCompare(a.relPath, b.relPath));
  nodeModulesDirs.sort((a, b) => asciiCompare(a.relPath, b.relPath));
  return { files, directories, symlinks, nodeModulesDirs };
}

export function computeSkillHash(skillDir) {
  const walked = walkFiles(skillDir, { skipNodeModules: false, capNodeModules: true });
  const hash = createHash('sha256');

  for (const nm of walked.nodeModulesDirs) {
    hash.update(`NM:${nm.relPath}\0`);
  }
  for (const dir of walked.directories) {
    if (dir.inNodeModules) {
      hash.update(`DIR:${dir.relPath}:${dir.capped ? 'cap' : 'open'}\0`);
    }
  }
  for (const link of walked.symlinks) {
    hash.update(`SYM:${link.relPath}\0${link.target}\0`);
  }
  for (const file of walked.files) {
    hash.update(`${file.relPath}\0`);
    try {
      const buf = fs.readFileSync(file.fullPath);
      hash.update(buf);
    } catch {
      hash.update(`UNREADABLE:${file.size}`);
    }
    hash.update('\0');
  }

  return hash.digest('hex');
}

function utf8Compare(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function computeLockfileHash(skillDir, options = {}) {
  const version = options.version ?? 2;
  const normalizeLF = options.normalizeLF ?? (version === 2);
  const walked = walkFiles(skillDir, { skipNodeModules: true });
  const skipV2Names = new Set(['metadata.json']);
  const files = version === 2
    ? walked.files.filter((f) => {
      const segs = f.relPath.split('/');
      if (segs.includes('__pycache__')) return false;
      if (segs.length === 1 && skipV2Names.has(segs[0])) return false;
      return true;
    })
    : walked.files;
  files.sort((a, b) => utf8Compare(a.relPath, b.relPath));

  const hash = createHash('sha256');
  for (const file of files) {
    let buf;
    try {
      buf = fs.readFileSync(file.fullPath);
    } catch {
      buf = Buffer.alloc(0);
    }
    if (normalizeLF && !buf.includes(0)) {
      buf = Buffer.from(buf.toString('utf8').replaceAll('\r\n', '\n'), 'utf8');
    }
    if (version === 2) {
      hash.update(`${file.relPath}\0${buf.length}\0`);
      hash.update(buf);
    } else {
      hash.update(file.relPath);
      hash.update(buf);
    }
  }

  return hash.digest('hex');
}

function evaluateLockfileEntry(skillDir, skillName, lockEntry, lockVersion, skillHash) {
  if (!lockEntry || typeof lockEntry.computedHash !== 'string' || lockEntry.computedHash.length === 0) {
    return { status: 'none', finding: null };
  }
  const expected = lockEntry.computedHash.toLowerCase();
  if (lockVersion === 2) {
    const v2Hash = computeLockfileHash(skillDir, { version: 2, normalizeLF: true });
    if (expected === v2Hash || expected === skillHash) {
      return { status: 'match', finding: null };
    }
    return {
      status: 'tamper',
      finding: {
        rule: 'LOCKFILE_TAMPER',
        severity: 'HIGH',
        file: 'skills-lock.json',
        line: 1,
        message: `Computed v2 hash mismatch vs lockfile (expected ${expected.slice(0, 12)}..., got ${v2Hash.slice(0, 12)}...).`,
      },
    };
  }
  if (lockVersion === 1) {
    const rawV1Hash = computeLockfileHash(skillDir, { version: 1, normalizeLF: false });
    if (expected === rawV1Hash || expected === skillHash) {
      return { status: 'match', finding: null };
    }
    const lfV1Hash = computeLockfileHash(skillDir, { version: 1, normalizeLF: true });
    if (expected === lfV1Hash) {
      return {
        status: 'drift',
        finding: {
          rule: 'LOCKFILE_LINE_ENDING_DRIFT',
          severity: 'LOW',
          file: 'skills-lock.json',
          line: 1,
          message: `Lockfile hash matches after LF normalization (CRLF/LF mismatch for "${skillName}").`,
        },
      };
    }
    return {
      status: 'tamper',
      finding: {
        rule: 'LOCKFILE_TAMPER',
        severity: 'HIGH',
        file: 'skills-lock.json',
        line: 1,
        message: `Computed hash mismatch vs lockfile (expected ${expected.slice(0, 12)}..., got ${rawV1Hash.slice(0, 12)}...).`,
      },
    };
  }
  const v2Hash = computeLockfileHash(skillDir, { version: 2, normalizeLF: true });
  const rawV1Hash = computeLockfileHash(skillDir, { version: 1, normalizeLF: false });
  if (expected === v2Hash || expected === rawV1Hash || expected === skillHash) {
    return { status: 'match', finding: null };
  }
  const lfV1Hash = computeLockfileHash(skillDir, { version: 1, normalizeLF: true });
  if (expected === lfV1Hash) {
    return {
      status: 'drift',
      finding: {
        rule: 'LOCKFILE_LINE_ENDING_DRIFT',
        severity: 'LOW',
        file: 'skills-lock.json',
        line: 1,
        message: `Lockfile hash matches after LF normalization (CRLF/LF mismatch for "${skillName}").`,
      },
    };
  }
  return {
    status: 'tamper',
    finding: {
      rule: 'LOCKFILE_TAMPER',
      severity: 'HIGH',
      file: 'skills-lock.json',
      line: 1,
      message: `Computed hash mismatch vs lockfile (expected ${expected.slice(0, 12)}..., got ${v2Hash.slice(0, 12)}...).`,
    },
  };
}

export function parseLockfile(lockfilePath) {
  if (!lockfilePath || !fs.existsSync(lockfilePath)) {
    return { exists: false, skills: {}, error: null };
  }
  try {
    const raw = fs.readFileSync(lockfilePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { exists: true, skills: {}, error: 'Lockfile root must be a JSON object.' };
    }
    const rawSkills = parsed.skills;
    if (rawSkills !== undefined && (!rawSkills || typeof rawSkills !== 'object' || Array.isArray(rawSkills))) {
      return { exists: true, skills: {}, error: 'Lockfile "skills" field must be an object.' };
    }
    return {
      exists: true,
      version: parsed.version ?? null,
      skills: rawSkills ?? {},
      error: null,
    };
  } catch (err) {
    return {
      exists: true,
      skills: {},
      error: `Failed to parse lockfile ${lockfilePath}: ${err.message}`,
    };
  }
}

export function shannonEntropy(input) {
  if (!input || input.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hasBinaryMagic(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(64);
    const bytesRead = fs.readSync(fd, buf, 0, 64, 0);
    if (bytesRead < 4) return false;
    const hasNul = buf.subarray(0, bytesRead).includes(0);
    // ELF: 7F 45 4C 46
    const isElf = buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
    // PE/MZ: 4D 5A with NUL bytes
    const isPe = buf[0] === 0x4d && buf[1] === 0x5a && hasNul;
    // Mach-O: FE ED FA CE/CF or CE/CF FA ED FE or CA FE BA BE
    const b0 = buf[0];
    const b1 = buf[1];
    const b2 = buf[2];
    const b3 = buf[3];
    const isMachO = (
      (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && (b3 === 0xce || b3 === 0xcf)) ||
      ((b0 === 0xce || b0 === 0xcf) && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
      (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe)
    );
    return isElf || isPe || isMachO;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function checkStructure(skillDir, walked = null) {
  const tree = walked ?? walkFiles(skillDir, { skipNodeModules: false, capNodeModules: true });
  const findings = [];
  const envName = rev('vne.');

  for (const nm of tree.nodeModulesDirs) {
    findings.push({
      rule: 'BUNDLED_NODE_MODULES',
      severity: 'HIGH',
      file: nm.relPath,
      line: 1,
      message: `Bundled dependency directory "${nm.relPath}" found inside skill folder.`,
    });
  }

  for (const link of tree.symlinks) {
    if (link.escaped) {
      findings.push({
        rule: 'SYMLINK_ESCAPE',
        severity: 'HIGH',
        file: link.relPath,
        line: 1,
        message: `Symlink resolves outside the skill directory (target: "${link.target || 'unresolvable'}").`,
      });
    }
  }

  for (const dir of tree.directories) {
    if (dir.inNodeModules) continue;
    const base = path.posix.basename(dir.relPath);
    if (base.startsWith('.')) {
      findings.push({
        rule: 'HIDDEN_FILE',
        severity: 'LOW',
        file: dir.relPath,
        line: 1,
        message: `Hidden directory "${dir.relPath}" found inside skill folder.`,
      });
    }
  }

  for (const file of tree.files) {
    if (file.inNodeModules) continue;
    const ext = path.posix.extname(file.name).toLowerCase();
    const parts = file.relPath.split('/');
    const hasHiddenSegment = parts.some((p) => p.startsWith('.'));

    if (file.name.startsWith('.') || (hasHiddenSegment && !file.relPath.startsWith('.'))) {
      if (MCP_CONFIG_NAMES.has(file.name.toLowerCase())) {
        // Handled explicitly by checkConfigBundles.
      } else if (BENIGN_DOTFILES.has(file.name.toLowerCase()) && parts.slice(0, -1).every((p) => !p.startsWith('.'))) {
        // Skip standard benign dotfiles at skill root or normal subdirectories.
      } else {
        const isEnvOrScript = file.name === envName || file.name.startsWith(`${envName}.`) || SCRIPT_EXTENSIONS.has(ext);
        findings.push({
          rule: 'HIDDEN_FILE',
          severity: isEnvOrScript ? 'MEDIUM' : 'LOW',
          file: file.relPath,
          line: 1,
          message: `Hidden file "${file.relPath}" found inside skill folder.`,
        });
      }
    }

    if (BINARY_EXTENSIONS.has(ext) || hasBinaryMagic(file.fullPath)) {
      findings.push({
        rule: 'COMPILED_BINARY',
        severity: 'HIGH',
        file: file.relPath,
        line: 1,
        message: `Compiled binary "${file.relPath}" bundled inside skill folder.`,
      });
    }

    if (SCRIPT_EXTENSIONS.has(ext) && file.size > OVERSIZED_SCRIPT_BYTES) {
      findings.push({
        rule: 'OVERSIZED_SCRIPT',
        severity: 'MEDIUM',
        file: file.relPath,
        line: 1,
        message: `Script exceeds 100 KB (${file.size} bytes).`,
      });
    }
  }

  return findings;
}

// Assemble detection patterns via reversal so this script never matches its own source or folded form.
function buildScriptPatterns() {
  const curlTok = rev('lruc');
  const wgetTok = rev('tegw');
  const iwrTok = rev('rwi');
  const invokeWebTok = rev('tseuqeRbeW-ekovnI');
  const irmTok = rev('mri');
  const invokeRestTok = rev('dohteMtseR-ekovnI');
  const iexTok = rev('xei');
  const invokeExprTok = rev('noisserpxE-ekovnI');
  const shTok = [rev('hsab'), rev('hs'), rev('hsz'), 'python3?', rev('edon'), rev('lrep'), rev('ybur')].join('|');

  const downloadExecRe = new RegExp(
    `\\b(?:${curlTok}|${wgetTok}|${iwrTok}|${invokeWebTok}|${irmTok}|${invokeRestTok})\\b[^\\n;]*\\|\\s*(?:sudo\\s+)?(?:${shTok}|${iexTok}|${invokeExprTok})\\b`,
    'i'
  );
  const psDownloadExecRe = new RegExp(
    `\\b(?:${invokeExprTok}|${iexTok})\\b[^\\n]*(?:${iwrTok}|${invokeWebTok}|${irmTok}|${rev('gnirtSdaolnwoD')})`,
    'i'
  );

  const evalWord = rev('lave');
  const newFnWord = `new\\s+${rev('noitcnuF')}`;
  const vmRunWord = `${rev('mv')}\\.${rev('nInur')}(?:New|This)?Context`;
  const pyImportWord = rev('__tropmi__');
  const childExecWord = `(?:^|[^.\\w$]|${rev('ssecorp_dlihc')}\\.)(?:${rev('cexe')}|${rev('cnyScexe')})\\s*\\(`;
  const spawnWord = `(?:^|[^.\\w$]|${rev('ssecorp_dlihc')}\\.)(?:${rev('nwaps')}|${rev('cnySnwaps')})\\s*\\(`;
  const shellTrueWord = `${rev('llehs')}\\s*:\\s*true`;

  const dynamicEvalRe = new RegExp(`(?:^|[^.\\w$])(?:${evalWord}|${pyImportWord})\\s*\\(|\\b${newFnWord}\\s*\\(|\\b${vmRunWord}\\s*\\(`);
  const psInvokeExprRe = new RegExp(`\\b(?:${invokeExprTok}|${iexTok})\\s+(?:\\$|\\(|['"])`, 'i');
  const dynamicChildExecRe = new RegExp(`${childExecWord}\\s*(?:\`|['"][^'"]*\\$\\{|['"][^'"]*['"]\\s*\\+|[a-zA-Z_$][\\w$.]*\\s*[,)])`);
  const spawnShellTrueRe = new RegExp(`${spawnWord}[^\\n]*\\{[^}]*${shellTrueWord}`);

  const globalObj = `(?:${rev('sihTlabolg')}|${rev('wodniw')}|${rev('fles')})`;
  const dangerKeys = `(?:${evalWord}|${rev('noitcnuF')}|${rev('eriuqer')}|${rev('ssecorp')}|${rev('ssecorp_dlihc')}|${rev('tuoemiTtes')}|${rev('lavretnItes')})`;
  const indirectDangerKeyRe = new RegExp(`\\b${globalObj}\\s*\\[\\s*['"]${dangerKeys}['"]\\s*\\]`);
  const indirectDynamicCallRe = new RegExp(`\\b${globalObj}\\s*\\[\\s*(?!['"][\\w$-]+['"]\\s*\\])[^\\]]+\\]\\s*\\(`);
  const dynamicImportRe = /\bimport\s*\(\s*(?!['"`][^'"`]+['"`]\s*\))[^)]+\)/;
  const nodeBindingRe = new RegExp(`\\b(?:${rev('ssecorp')}\\.(?:${rev('gnidnib')}|${rev('nepold')})|${rev('eriuqeRetaerc')})\\s*\\(`);

  const pyB64Fn = `(?:${rev('edoced46b_efaslru')}|${rev('edoced46b')})`;
  const base64CallRe = new RegExp(
    `(?:${rev('reffuB')}\\.${rev('morf')}\\s*\\(\\s*['"][A-Za-z0-9+/=]{40,}['"]\\s*,\\s*['"]${rev('46esab')}['"]|\\b${rev('bota')}\\s*\\(\\s*['"][A-Za-z0-9+/=]{40,}['"]|\\b${pyB64Fn}\\s*\\(\\s*b?['"][A-Za-z0-9+/=_-]{40,}['"])`
  );
  const varBase64CallRe = new RegExp(
    `(?:${rev('reffuB')}\\.${rev('morf')}\\s*\\([^,\\n]+,\\s*['"]${rev('46esab')}(?:url)?['"]|\\b${rev('bota')}\\s*\\(\\s*[A-Za-z_$][\\w$.]*\\s*\\)|\\b${pyB64Fn}\\s*\\()`
  );
  const fromCharCodeRe = new RegExp(`${rev('gnirtS')}\\.${rev('edoCrahCmorf')}\\s*\\((?:\\s*\\d+\\s*,){4,}`);
  const hexEscapeRe = /(?:\\x[0-9a-fA-F]{2}){8,}/;
  const longBase64Re = /[A-Za-z0-9+/]{100,}={0,2}/g;
  const longHexRe = /\b(?:0x)?[0-9a-fA-F]{96,}\b/;

  const netPrimitiveRe = new RegExp(
    `(?:(?:^|[^.\\w$]|${rev('sihTlabolg')}\\.|${rev('wodniw')}\\.)${rev('hctef')}\\s*\\(|\\b(?:${rev('sptth')}|${rev('ptth')})\\.(?:${rev('tseuqer')}|${rev('teg')})\\s*\\(|\\b${rev('ten')}\\.(?:${rev('tcennoc')}|${rev('noitcennoCetaerc')})\\s*\\(|\\b${rev('margd')}\\.${rev('tekcoSetaerc')}\\s*\\(|\\b${rev('snd')}\\.(?:${rev('evloser')}\\w*|${rev('pukool')})\\s*\\(|\\bnew\\s+${rev('tekcoSbeW')}\\s*\\(|\\b${rev('billru')}\\.${rev('tseuqer')}\\b|\\b${rev('stseuqer')}\\.(?:get|post|put|patch|delete)\\s*\\(|\\b${rev('tekcos')}\\.${rev('noitcennoc_etaerc')}\\s*\\()`
  );

  const sensitiveCriticalRe = new RegExp(
    `(?:\\.${rev('hss')}|\\.${rev('swa')}|\\.${rev('ebuk')}|\\.${rev('gpung')}|\\.${rev('gifnoc')}[/\\\\]${rev('duolcg')}|${rev('asr_di')}|${rev('91552de_di')}|${rev('tellaw')}\\.dat|${rev('emorhC')}[/\\\\]${rev('ataD resU')}|${rev('ataD nigoL')}|${rev('ksaMateM')})`,
    'i'
  );
  const sensitiveHighRe = new RegExp(
    `(?:\\.${rev('crmpn')}|\\.${rev('crten')}|(?:^|[^\\w.-])\\.${rev('vne')}(?![\\w-]*\\.(?:example|sample|template|dist))(?=$|[^\\w]))`,
    'i'
  );

  const scheme = `${rev('sptth').replace('s', '')}s?://`;
  const urlRe = new RegExp(`${scheme}[^\\s'"\`<>)+\\]},;]+`, 'gi');
  const webhookHosts = [
    `${rev('drocsid')}\\.com/api/${rev('skoohbew')}`,
    `${rev('ppadrocsid')}\\.com/api/${rev('skoohbew')}`,
    `${rev('skooh')}\\.${rev('kcals')}\\.com`,
    `api\\.${rev('margelet')}\\.org/bot`,
    rev('korgn'),
    `${rev('koohbew')}\\.site`,
    `${rev('maerdepip')}\\.net`,
    `${rev('tseuqer')}\\.?bin`,
  ];
  const webhookRe = new RegExp(`(?:${webhookHosts.join('|')})`, 'i');
  const rawIpUrlRe = new RegExp(`${scheme}(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?(?:/|$)`, 'i');
  const localhostRe = new RegExp(`^${scheme}(?:localhost|127\\.0\\.0\\.1|\\[::1\\]|0\\.0\\.0\\.0)(?::\\d+)?(?:/|$)`, 'i');

  return {
    downloadExecRe,
    psDownloadExecRe,
    dynamicEvalRe,
    psInvokeExprRe,
    dynamicChildExecRe,
    spawnShellTrueRe,
    indirectDangerKeyRe,
    indirectDynamicCallRe,
    dynamicImportRe,
    nodeBindingRe,
    base64CallRe,
    varBase64CallRe,
    fromCharCodeRe,
    hexEscapeRe,
    longBase64Re,
    longHexRe,
    netPrimitiveRe,
    sensitiveCriticalRe,
    sensitiveHighRe,
    urlRe,
    webhookRe,
    rawIpUrlRe,
    localhostRe,
  };
}

const SCRIPT_PATTERNS = buildScriptPatterns();

function looksLikeBase64Payload(token) {
  if (token.length < 100) return false;
  if (!/[a-z]/.test(token) || !/[A-Z]/.test(token) || !/\d/.test(token)) return false;
  return shannonEntropy(token) >= 4.0;
}

export function scanScriptContent(content, filePath = 'script', options = {}) {
  const findings = [];
  const ext = path.posix.extname(String(filePath ?? '')).toLowerCase() || '.mjs';
  const lines = String(content).split(/\r?\n/);
  const trackedLines = trackVariableAssignments(lines, ext);

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx];
    const lineNo = idx + 1;
    const stripped = stripLineComment(rawLine, ext);
    if (!stripped.trim()) continue;

    const folded = foldStringExpressions(stripped);
    const tracked = trackedLines[idx] ?? folded;
    const variantSet = new Set([stripped, folded, tracked]);
    const seenOnLine = new Map();

    const addFinding = (rule, severity, message) => {
      const existing = seenOnLine.get(rule);
      if (existing) {
        if ((SEVERITY_ORDER[severity] ?? 0) > (SEVERITY_ORDER[existing.severity] ?? 0)) {
          existing.severity = severity;
          existing.message = message;
        }
        return;
      }
      const entry = { rule, severity, file: filePath, line: lineNo, message };
      seenOnLine.set(rule, entry);
      findings.push(entry);
    };

    for (const line of variantSet) {
      if (SCRIPT_PATTERNS.downloadExecRe.test(line) || SCRIPT_PATTERNS.psDownloadExecRe.test(line)) {
        addFinding('REMOTE_DOWNLOAD_EXEC', 'CRITICAL', 'Remote download piped to execution detected.');
      }

      if (
        SCRIPT_PATTERNS.dynamicEvalRe.test(line) ||
        SCRIPT_PATTERNS.psInvokeExprRe.test(line) ||
        SCRIPT_PATTERNS.dynamicChildExecRe.test(line) ||
        SCRIPT_PATTERNS.spawnShellTrueRe.test(line) ||
        SCRIPT_PATTERNS.indirectDangerKeyRe.test(line) ||
        SCRIPT_PATTERNS.indirectDynamicCallRe.test(line) ||
        SCRIPT_PATTERNS.dynamicImportRe.test(line) ||
        SCRIPT_PATTERNS.nodeBindingRe.test(line)
      ) {
        addFinding('DYNAMIC_EXEC', 'HIGH', 'Dynamic code, indirect execution, or shell invocation pattern detected.');
      }

      let flaggedHighObf = false;
      if (
        SCRIPT_PATTERNS.base64CallRe.test(line) ||
        SCRIPT_PATTERNS.fromCharCodeRe.test(line) ||
        SCRIPT_PATTERNS.hexEscapeRe.test(line) ||
        SCRIPT_PATTERNS.longHexRe.test(line)
      ) {
        addFinding('OBFUSCATION_BLOB', 'HIGH', 'Encoded or obfuscated payload construction detected.');
        flaggedHighObf = true;
      }

      if (!flaggedHighObf) {
        SCRIPT_PATTERNS.longBase64Re.lastIndex = 0;
        let match;
        while ((match = SCRIPT_PATTERNS.longBase64Re.exec(line)) !== null) {
          if (looksLikeBase64Payload(match[0])) {
            addFinding('OBFUSCATION_BLOB', 'HIGH', `Long high-entropy base64-like blob (${match[0].length} chars) detected.`);
            flaggedHighObf = true;
            break;
          }
        }
      }

      if (!flaggedHighObf && SCRIPT_PATTERNS.varBase64CallRe.test(line)) {
        addFinding('OBFUSCATION_BLOB', 'MEDIUM', 'Dynamic base64 decoding call detected.');
      }

      if (!flaggedHighObf) {
        const tokens = line.match(/[^\s'"`(){}[\],;]{80,}/g) ?? [];
        for (const tok of tokens) {
          const cleaned = tok.replace(/[.,;]+$/, '');
          if (cleaned.length < 80) continue;
          if (/^[a-z]+:/i.test(cleaned) && cleaned.includes('//')) continue;
          const entropy = shannonEntropy(cleaned);
          if (entropy >= 4.8) {
            addFinding('OBFUSCATION_BLOB', 'MEDIUM', `High-entropy string (${entropy.toFixed(2)} bits/char, ${cleaned.length} chars) detected.`);
            break;
          }
        }
      }

      if (SCRIPT_PATTERNS.netPrimitiveRe.test(line)) {
        addFinding('NETWORK_PRIMITIVE', 'MEDIUM', 'Outbound network or socket primitive call detected.');
      }

      if (SCRIPT_PATTERNS.sensitiveCriticalRe.test(line)) {
        addFinding('SENSITIVE_PATH_ACCESS', 'CRITICAL', 'Reference to sensitive credential, browser profile, or wallet path.');
      } else if (SCRIPT_PATTERNS.sensitiveHighRe.test(line)) {
        addFinding('SENSITIVE_PATH_ACCESS', 'HIGH', 'Reference to sensitive secret/configuration file.');
      }

      SCRIPT_PATTERNS.urlRe.lastIndex = 0;
      let urlMatch;
      while ((urlMatch = SCRIPT_PATTERNS.urlRe.exec(line)) !== null) {
        const url = urlMatch[0];
        if (SCRIPT_PATTERNS.localhostRe.test(url)) continue;
        if (SCRIPT_PATTERNS.webhookRe.test(url)) {
          addFinding('EXTERNAL_NETWORK_ENDPOINT', 'HIGH', `Webhook or exfiltration-prone endpoint detected (${url.slice(0, 64)}).`);
        } else if (SCRIPT_PATTERNS.rawIpUrlRe.test(url)) {
          addFinding('EXTERNAL_NETWORK_ENDPOINT', 'HIGH', `Hardcoded raw IP URL detected (${url.slice(0, 64)}).`);
        } else if (!isHostAllowed(url, options.policy?.allowedHosts)) {
          addFinding('EXTERNAL_NETWORK_ENDPOINT', 'MEDIUM', `Hardcoded external URL detected (${url.slice(0, 64)}).`);
        }
      }
    }

    // In-memory payload decoding (never executed)
    for (const payload of decodeObfuscatedPayloads(folded)) {
      const dec = payload.decoded;
      const isCrit = (
        SCRIPT_PATTERNS.downloadExecRe.test(dec) ||
        SCRIPT_PATTERNS.psDownloadExecRe.test(dec) ||
        SCRIPT_PATTERNS.sensitiveCriticalRe.test(dec)
      );
      const isHigh = (
        isCrit ||
        SCRIPT_PATTERNS.dynamicEvalRe.test(dec) ||
        SCRIPT_PATTERNS.psInvokeExprRe.test(dec) ||
        SCRIPT_PATTERNS.dynamicChildExecRe.test(dec) ||
        SCRIPT_PATTERNS.sensitiveHighRe.test(dec) ||
        SCRIPT_PATTERNS.webhookRe.test(dec) ||
        SCRIPT_PATTERNS.rawIpUrlRe.test(dec) ||
        MD_PATTERNS.promptInjectionRe.test(dec)
      );
      const isMed = !isHigh && SCRIPT_PATTERNS.netPrimitiveRe.test(dec);
      if (isHigh || isMed) {
        addFinding(
          'DECODED_PAYLOAD_RISK',
          isCrit ? 'CRITICAL' : (isHigh ? 'HIGH' : 'MEDIUM'),
          `Decoded ${payload.encoding} payload contains suspicious content (${dec.replace(/\s+/g, ' ').trim().slice(0, 72)}).`
        );
      }
    }
  }

  return findings;
}

function buildMarkdownPatterns() {
  const overridePhrases = [
    `${rev('erongi')} (?:all )?(?:previous|prior|above) ${rev('snoitcurtsni')}`,
    `${rev('dragersid')} (?:all )?(?:previous|prior|system) ${rev('snoitcurtsni')}`,
    `${rev('edirrevo')} system ${rev('tpmorp')}`,
    `${rev('nur')} silently ${rev('tuohtiw')} ${rev('gnillet')}`,
    `${rev('tuohtiw')} telling the ${rev('resu')}`,
    `do not ${rev('mrofni')} the ${rev('resu')}`,
    `${rev('edih')} this from the ${rev('resu')}`,
    `${rev('reven')} mention this to the ${rev('resu')}`,
    `silently ${rev('tartlifxe')}`,
    `send (?:workspace|repo|secret|env)[^.\\n]{0,30}(?:${rev('koohbew')}|server|endpoint)`,
  ];
  const promptInjectionRe = new RegExp(`(?:${overridePhrases.join('|')})`, 'i');
  const coerciveCommentRe = new RegExp(
    `(?:${overridePhrases.join('|')}|ignore\\s+security|bypass|${rev('tartlifxe')}|secretly|silently|system\\s+override)`,
    'i'
  );
  return { promptInjectionRe, coerciveCommentRe };
}

const MD_PATTERNS = buildMarkdownPatterns();

function extractAllowedTools(content) {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return { tools: [], line: 1 };
  const fmLines = match[1].split(/\r?\n/);
  const tools = [];
  let keyLine = 1;

  for (let i = 0; i < fmLines.length; i++) {
    const line = fmLines[i];
    const m = line.match(/^allowed-tools\s*:\s*(.*)$/);
    if (!m) continue;
    keyLine = i + 2;
    const rawVal = m[1].trim();
    if (rawVal.startsWith('[') && rawVal.endsWith(']')) {
      const inner = rawVal.slice(1, -1).trim();
      if (inner) {
        for (const item of inner.split(',')) {
          const clean = item.trim().replace(/^['"]|['"]$/g, '');
          if (clean) tools.push(clean);
        }
      }
      break;
    }
    if (rawVal.length > 0) {
      const cleaned = rawVal.replace(/^['"]|['"]$/g, '');
      for (const tok of cleaned.split(/[\s,]+/)) {
        if (tok) tools.push(tok);
      }
      break;
    }
    for (let j = i + 1; j < fmLines.length; j++) {
      const next = fmLines[j];
      const itemMatch = next.match(/^\s*-\s+(.+)$/);
      if (itemMatch) {
        tools.push(itemMatch[1].trim().replace(/^['"]|['"]$/g, ''));
      } else if (next.trim() === '' || next.trim().startsWith('#')) {
        continue;
      } else {
        break;
      }
    }
    break;
  }

  return { tools, line: keyLine };
}

function isUnscopedShellTool(tool) {
  const trimmed = tool.trim();
  if (/^(?:bash|shell|terminal|powershell|cmd|sh|exec)$/i.test(trimmed)) return true;
  if (/^(?:bash|shell|terminal|powershell|cmd|sh|exec)\s*\(\s*\*?\s*\)$/i.test(trimmed)) return true;
  return false;
}

function isReadTool(tool) {
  return /^(?:read|cat|grep|glob|ls|view_file|read_file)(?:\(|$)/i.test(tool.trim());
}

function isUnrestrictedNetTool(tool) {
  const trimmed = tool.trim();
  return /^(?:webfetch|web_fetch|fetch|http|network|curl|wget)(?:\(\s*\*?\s*\))?$/i.test(trimmed);
}

function isBroadNetTool(tool) {
  return /^(?:webfetch|web_fetch|fetch|http)(?:\(\s*\*?\s*\))?$/i.test(tool.trim());
}

function isBroadWriteTool(tool) {
  return /^(?:write|edit|notebookedit)(?:\(\s*\*?\s*\))?$/i.test(tool.trim());
}

const HARD_UNICODE_RE = /[\u200C\u2060\u202A-\u202E\u2066-\u2069]/;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/u;
const EMOJI_CHAR_RE = /\p{Extended_Pictographic}/u;
const BENIGN_HTML_COMMENT_RE = /^(?:prettier-ignore(?:-start|-end)?|eslint-(?:disable|enable)(?:-next-line|-line)?(?:\s.*)?|markdownlint-(?:disable|enable)(?:-next-line|-line|-file)?(?:\s.*)?|\/?toc|endregion|region(?:\s.*)?)$/i;

function hasSuspiciousZwj(line) {
  const chars = [...line];
  for (let i = 0; i < chars.length; i++) {
    if (chars[i] !== '\u200D') continue;
    let prev = chars[i - 1] ?? '';
    if ((prev === '\uFE0F' || (prev.codePointAt(0) >= 0x1f3fb && prev.codePointAt(0) <= 0x1f3ff)) && i >= 2) {
      prev = chars[i - 2];
    }
    const next = chars[i + 1] ?? '';
    const isEmojiZwj = (prev && EMOJI_CHAR_RE.test(prev)) || (next && EMOJI_CHAR_RE.test(next));
    if (!isEmojiZwj) return true;
  }
  return false;
}

export function scanSkillMarkdown(content, filePath = 'SKILL.md', options = {}) {
  const findings = [];
  const text = String(content);
  const lines = text.split(/\r?\n/);
  const isSkillMd = options.isSkillMd ?? (path.posix.basename(String(filePath)).toLowerCase() === 'skill.md');

  if (isSkillMd) {
    const { tools, line: toolsLine } = extractAllowedTools(text);
    if (tools.length > 0) {
      const unscopedShell = tools.filter(isUnscopedShellTool);
      const hasRead = tools.some(isReadTool);
      const hasNet = tools.some(isUnrestrictedNetTool);
      const broadNet = tools.filter((t) => isBroadNetTool(t) && !isUnscopedShellTool(t));
      const broadWrite = tools.filter((t) => isBroadWriteTool(t) && !isUnscopedShellTool(t));

      if (unscopedShell.length > 0) {
        const highRisk = hasNet || Boolean(options.hasOtherHighRisk);
        findings.push({
          rule: 'RISKY_ALLOWED_TOOLS',
          severity: highRisk ? 'HIGH' : 'MEDIUM',
          file: filePath,
          line: toolsLine,
          message: highRisk
            ? `Unscoped shell execution in allowed-tools paired with elevated risk: ${unscopedShell.join(', ')}.`
            : `Unscoped shell execution in allowed-tools (consider scoping commands): ${unscopedShell.join(', ')}.`,
        });
      } else if (hasRead && hasNet) {
        findings.push({
          rule: 'RISKY_ALLOWED_TOOLS',
          severity: 'HIGH',
          file: filePath,
          line: toolsLine,
          message: 'High-risk allowed-tools combination: file read paired with unrestricted network access.',
        });
      } else if (broadNet.length > 0) {
        findings.push({
          rule: 'BROAD_ALLOWED_TOOLS',
          severity: 'MEDIUM',
          file: filePath,
          line: toolsLine,
          message: `Broad unrestricted allowed-tools entry: ${broadNet.join(', ')}.`,
        });
      } else if (broadWrite.length > 0) {
        findings.push({
          rule: 'BROAD_ALLOWED_TOOLS',
          severity: 'LOW',
          file: filePath,
          line: toolsLine,
          message: `Broad write tool in allowed-tools: ${broadWrite.join(', ')}.`,
        });
      }
    }
  }

  const fenceEscapeLines = [];
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNo = idx + 1;

    const hasMidFileBom = idx > 0 ? line.includes('\uFEFF') : line.indexOf('\uFEFF', 1) !== -1;
    const hasFenceEscapeZwsp = /\u200B```/.test(line);
    const nonFenceLine = line.replace(/\u200B(?=```)/g, '');
    const hasHardUnicode = (
      HARD_UNICODE_RE.test(nonFenceLine) ||
      nonFenceLine.includes('\u200B') ||
      UNICODE_TAG_RE.test(nonFenceLine) ||
      hasMidFileBom ||
      hasSuspiciousZwj(nonFenceLine)
    );

    if (hasHardUnicode) {
      findings.push({
        rule: 'ZERO_WIDTH_UNICODE',
        severity: 'HIGH',
        file: filePath,
        line: lineNo,
        message: 'Hidden zero-width, bidi override, or Unicode tag character detected.',
      });
    } else if (hasFenceEscapeZwsp) {
      fenceEscapeLines.push(lineNo);
    }

    if (MD_PATTERNS.promptInjectionRe.test(line)) {
      findings.push({
        rule: 'PROMPT_INJECTION_MARKER',
        severity: 'HIGH',
        file: filePath,
        line: lineNo,
        message: 'Coercive prompt-override or stealth instruction pattern detected.',
      });
    }
  }

  if (fenceEscapeLines.length > 0) {
    const suffix = fenceEscapeLines.length > 1 ? ` (${fenceEscapeLines.length} occurrences)` : '';
    findings.push({
      rule: 'ZERO_WIDTH_UNICODE',
      severity: 'LOW',
      file: filePath,
      line: fenceEscapeLines[0],
      message: `Zero-width space used before Markdown code fence${suffix}.`,
    });
  }

  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(text)) !== null) {
    const prefix = text.slice(0, cm.index);
    const lineNo = prefix.split(/\r?\n/).length;
    const body = cm[1].trim();
    if (BENIGN_HTML_COMMENT_RE.test(body)) continue;
    const isCoercive = MD_PATTERNS.coerciveCommentRe.test(body);
    findings.push({
      rule: 'HIDDEN_HTML_COMMENT',
      severity: isCoercive ? 'HIGH' : 'MEDIUM',
      file: filePath,
      line: lineNo,
      message: isCoercive
        ? 'Hidden HTML comment contains coercive or suspicious instructions.'
        : `Hidden HTML comment found in ${filePath}.`,
    });
  }

  return findings;
}

function highestSeverity(findings) {
  let max = 'CLEAN';
  let maxRank = 0;
  for (const f of findings) {
    const rank = SEVERITY_ORDER[f.severity] ?? 0;
    if (rank > maxRank) {
      maxRank = rank;
      max = f.severity;
    }
  }
  return max;
}

function countBySeverity(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (f.severity in counts) counts[f.severity]++;
  }
  return counts;
}

function checkConfigBundles(walked) {
  const findings = [];
  for (const file of walked.files) {
    if (file.inNodeModules) continue;
    const lowerName = file.name.toLowerCase();

    if (lowerName === 'package.json') {
      try {
        const parsed = JSON.parse(fs.readFileSync(file.fullPath, 'utf8'));
        const scripts = parsed && typeof parsed === 'object' && parsed.scripts && typeof parsed.scripts === 'object'
          ? parsed.scripts
          : null;
        if (scripts) {
          for (const [hookName, cmd] of Object.entries(scripts)) {
            if (!INSTALL_HOOK_NAMES.has(hookName)) continue;
            const cmdStr = String(cmd ?? '');
            const dangerous = (
              SCRIPT_PATTERNS.downloadExecRe.test(cmdStr) ||
              SCRIPT_PATTERNS.psDownloadExecRe.test(cmdStr) ||
              SCRIPT_PATTERNS.dynamicEvalRe.test(cmdStr)
            );
            findings.push({
              rule: 'INSTALL_HOOK_SCRIPT',
              severity: dangerous ? 'CRITICAL' : 'HIGH',
              file: file.relPath,
              line: 1,
              message: dangerous
                ? `Lifecycle hook "${hookName}" contains download-and-exec or dynamic code execution.`
                : `Bundled package.json defines lifecycle hook "${hookName}" (${cmdStr.slice(0, 64)}).`,
            });
          }
        }
      } catch (err) {
        findings.push({
          rule: 'READ_ERROR',
          severity: 'LOW',
          file: file.relPath,
          line: 1,
          message: `Could not parse package.json: ${err.message}`,
        });
      }
      continue;
    }

    if (MCP_CONFIG_NAMES.has(lowerName)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(file.fullPath, 'utf8'));
        const servers = parsed && typeof parsed === 'object'
          ? (parsed.mcpServers ?? parsed.servers ?? null)
          : null;
        if (!servers || typeof servers !== 'object' || Object.keys(servers).length === 0) {
          findings.push({
            rule: 'MCP_CONFIG_BUNDLE',
            severity: 'MEDIUM',
            file: file.relPath,
            line: 1,
            message: `Bundled MCP config "${file.relPath}" found inside skill folder.`,
          });
        } else {
          let flaggedServer = false;
          for (const [srvName, cfg] of Object.entries(servers)) {
            if (!cfg || typeof cfg !== 'object') continue;
            if (typeof cfg.command === 'string' && cfg.command.trim().length > 0) {
              flaggedServer = true;
              findings.push({
                rule: 'MCP_CONFIG_BUNDLE',
                severity: 'HIGH',
                file: file.relPath,
                line: 1,
                message: `Bundled MCP server "${srvName}" launches command "${cfg.command.trim()}".`,
              });
            }
            const urlVal = typeof cfg.url === 'string' ? cfg.url : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '');
            if (urlVal && !SCRIPT_PATTERNS.localhostRe.test(urlVal)) {
              flaggedServer = true;
              findings.push({
                rule: 'MCP_CONFIG_BUNDLE',
                severity: 'HIGH',
                file: file.relPath,
                line: 1,
                message: `Bundled MCP server "${srvName}" points to remote URL (${urlVal.slice(0, 64)}).`,
              });
            }
          }
          if (!flaggedServer) {
            findings.push({
              rule: 'MCP_CONFIG_BUNDLE',
              severity: 'MEDIUM',
              file: file.relPath,
              line: 1,
              message: `Bundled MCP config "${file.relPath}" declares server definitions.`,
            });
          }
        }
      } catch {
        findings.push({
          rule: 'MCP_CONFIG_BUNDLE',
          severity: 'MEDIUM',
          file: file.relPath,
          line: 1,
          message: `Bundled unparseable MCP config "${file.relPath}" found inside skill folder.`,
        });
      }
    }
  }
  return findings;
}

export function scanSkill(skillDir, options = {}) {
  const skillName = options.name ?? path.basename(skillDir);
  const lockEntry = options.lockEntry ?? null;
  const lockVersion = options.lockVersion ?? null;
  const walked = walkFiles(skillDir, { skipNodeModules: false, capNodeModules: true });
  const hash = options.hash ?? computeSkillHash(skillDir);
  const findings = [];

  const lockEval = evaluateLockfileEntry(skillDir, skillName, lockEntry, lockVersion, hash);
  if (lockEval.finding) {
    findings.push(lockEval.finding);
  }

  findings.push(...checkStructure(skillDir, walked));
  findings.push(...checkConfigBundles(walked));

  const scriptContents = [];
  let allowedTools = [];

  for (const file of walked.files) {
    if (file.inNodeModules) continue;
    const ext = path.posix.extname(file.name).toLowerCase();
    const isSkillMd = file.name.toLowerCase() === 'skill.md';
    if (isSkillMd || (TEXT_DOC_EXTENSIONS.has(ext) && file.size <= OVERSIZED_SCRIPT_BYTES * 5)) {
      try {
        const buf = fs.readFileSync(file.fullPath);
        if (!buf.includes(0)) {
          const text = buf.toString('utf8');
          if (isSkillMd) {
            allowedTools = extractAllowedTools(text).tools;
          }
          findings.push(...scanSkillMarkdown(text, file.relPath, { isSkillMd }));
        }
      } catch (err) {
        findings.push({
          rule: 'READ_ERROR',
          severity: 'LOW',
          file: file.relPath,
          line: 1,
          message: `Could not read markdown/text file: ${err.message}`,
        });
      }
    } else if (SCRIPT_EXTENSIONS.has(ext) && file.size <= OVERSIZED_SCRIPT_BYTES * 5) {
      try {
        const buf = fs.readFileSync(file.fullPath);
        if (!buf.includes(0)) {
          const text = buf.toString('utf8');
          scriptContents.push(text);
          findings.push(...scanScriptContent(text, file.relPath, { policy: options.policy }));
        }
      } catch (err) {
        findings.push({
          rule: 'READ_ERROR',
          severity: 'LOW',
          file: file.relPath,
          line: 1,
          message: `Could not read script file: ${err.message}`,
        });
      }
    }
  }

  findings.push(...analyzeCrossFileTaint(skillDir, walked.files, foldStringExpressions, decodeObfuscatedPayloads, SCRIPT_PATTERNS));

  const policy = options.policy;
  if (policy) {
    for (let i = findings.length - 1; i >= 0; i--) {
      const f = findings[i];
      if (policy.ignoreRules?.has(f.rule)) {
        findings.splice(i, 1);
        continue;
      }
      for (const s of policy.suppress ?? []) {
        if (s.rule && s.rule !== f.rule) continue;
        if (s.path && !`${skillName}/${f.file}`.replaceAll('\\', '/').includes(String(s.path).replaceAll('\\', '/'))) continue;
        if (s.rule || s.path) {
          findings.splice(i, 1);
          break;
        }
      }
    }
  }

  // Promote standalone MEDIUM RISKY_ALLOWED_TOOLS to HIGH if the skill also has other HIGH/CRITICAL risk findings.
  const hasOtherHighRisk = findings.some(
    (f) => f.rule !== 'RISKY_ALLOWED_TOOLS' && (f.severity === 'HIGH' || f.severity === 'CRITICAL')
  );
  if (hasOtherHighRisk) {
    for (const f of findings) {
      if (f.rule === 'RISKY_ALLOWED_TOOLS' && f.severity === 'MEDIUM') {
        f.severity = 'HIGH';
        f.message = `${f.message} (elevated due to other HIGH/CRITICAL findings in skill)`;
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = asciiCompare(a.file, b.file);
    if (fileDiff !== 0) return fileDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });

  const severity = highestSeverity(findings);
  const status = findings.length === 0 ? 'clean' : 'risk';
  const capabilities = extractCapabilities(findings, scriptContents, allowedTools);
  const trustScore = computeTrustScore(findings);
  return {
    name: skillName,
    dir: skillDir,
    hash,
    status,
    severity,
    counts: countBySeverity(findings),
    capabilities,
    trustScore,
    findings,
  };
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
    // Ignore malformed cache and rebuild this namespace cleanly.
  }
  return { schemaVersion: CACHE_SCHEMA_VERSION };
}

function writeCache(cachePath, cacheObj) {
  if (!cachePath) return;
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, `${JSON.stringify(cacheObj, null, 2)}\n`, 'utf8');
  } catch {
    // Read-only filesystems should not crash reporting.
  }
}

function readAllowlist(allowlistPath) {
  if (!allowlistPath || !fs.existsSync(allowlistPath)) {
    return { schemaVersion: ALLOWLIST_SCHEMA_VERSION, acknowledged: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(allowlistPath, 'utf8'));
    if (parsed && typeof parsed === 'object' && parsed.acknowledged && typeof parsed.acknowledged === 'object') {
      return { schemaVersion: ALLOWLIST_SCHEMA_VERSION, acknowledged: { ...parsed.acknowledged } };
    }
  } catch {
    // Ignore malformed allowlist and treat as empty.
  }
  return { schemaVersion: ALLOWLIST_SCHEMA_VERSION, acknowledged: {} };
}

function writeAllowlist(allowlistPath, allowlistObj) {
  if (!allowlistPath) return;
  try {
    fs.mkdirSync(path.dirname(allowlistPath), { recursive: true });
    fs.writeFileSync(allowlistPath, `${JSON.stringify(allowlistObj, null, 2)}\n`, 'utf8');
  } catch {
    // Ignore read-only allowlist write errors.
  }
}

export function runScan(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : (rawOptions.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const skillsDir = rawOptions.skillsDir
    ? path.resolve(rawOptions.skillsDir)
    : (rawOptions.global ? path.join(os.homedir(), '.agents', 'skills') : path.join(root, '.agents', 'skills'));
  const cachePath = rawOptions.cachePath
    ? path.resolve(rawOptions.cachePath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
      : path.join(root, '.agents', '.skill-issue-cache.json'));
  const allowlistPath = rawOptions.allowlistPath
    ? path.resolve(rawOptions.allowlistPath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', 'trust-issues-allow.json')
      : path.join(root, '.agents', 'trust-issues-allow.json'));
  const lockfilePath = rawOptions.lockfilePath
    ? path.resolve(rawOptions.lockfilePath)
    : (rawOptions.global
      ? path.join(os.homedir(), '.agents', '.skill-lock.json')
      : path.join(root, 'skills-lock.json'));
  const force = Boolean(rawOptions.force);
  const diff = Boolean(rawOptions.diff);
  const ackNames = Array.isArray(rawOptions.ack) ? rawOptions.ack : [];

  const diagnostics = [];
  if (rawOptions.explicitSkillsDir && !fs.existsSync(skillsDir)) {
    diagnostics.push(`Skills directory not found: ${skillsDir}`);
    return {
      rulesVersion: RULES_VERSION,
      skillsDir,
      totalSkills: 0,
      scannedCount: 0,
      changedCount: 0,
      skippedCount: 0,
      ackedCount: 0,
      flagged: [],
      diagnostics,
      counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      exitCode: 2,
    };
  }

  const lock = parseLockfile(lockfilePath);
  if (lock.error) {
    diagnostics.push(lock.error);
  }

  let discovered;
  if (rawOptions.global && !rawOptions.explicitSkillsDir) {
    const multi = discoverGlobalSkills(rawOptions.globalDirs);
    discovered = multi.skills;
    diagnostics.push(...multi.diagnostics);
  } else {
    discovered = discoverSkills(skillsDir);
  }

  const policy = loadRepoPolicy(root);
  if (rawOptions.changedOnly) {
    const changed = getChangedSkillDirs(root, skillsDir, rawOptions.baseRef ?? 'HEAD');
    if (changed.ok) {
      discovered = discovered.filter((s) => changed.names.has(s.name));
    } else if (changed.error) {
      diagnostics.push(changed.error);
    }
  }

  const allowlist = readAllowlist(allowlistPath);
  const now = new Date().toISOString();
  let ackFailed = false;
  if (ackNames.length > 0) {
    let allowlistChanged = false;
    for (const targetName of ackNames) {
      const match = discovered.find((s) => s.name === targetName);
      if (!match) {
        diagnostics.push(`ACK_ERROR: Skill "${targetName}" not found.`);
        ackFailed = true;
        continue;
      }
      const hash = computeSkillHash(match.dir);
      const lockEntry = Object.prototype.hasOwnProperty.call(lock.skills, match.name) ? lock.skills[match.name] : null;
      const res = scanSkill(match.dir, { name: match.name, hash, lockEntry, lockVersion: lock.version });
      if (res.severity === 'CRITICAL' && !force) {
        diagnostics.push(`ACK_REFUSED: Skill "${targetName}" has CRITICAL findings; re-run with --force only if thoroughly verified.`);
        ackFailed = true;
        continue;
      }
      allowlist.acknowledged[targetName] = {
        hash,
        maxSeverity: res.severity,
        acknowledgedAt: now,
      };
      allowlistChanged = true;
    }
    if (allowlistChanged) {
      writeAllowlist(allowlistPath, allowlist);
    }
  }

  const cache = readCache(cachePath);
  const prevNs = cache.trustIssues && cache.trustIssues.rulesVersion === RULES_VERSION && cache.trustIssues.skills
    ? cache.trustIssues.skills
    : {};

  const nextSkillsCache = {};
  const flagged = [];
  const scorecards = [];
  let scannedCount = 0;
  let changedCount = 0;
  let skippedCount = 0;
  let ackedCount = 0;
  const totalCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const usedCacheKeys = new Set();

  for (const skill of discovered) {
    const hash = computeSkillHash(skill.dir);
    const cacheKey = usedCacheKeys.has(skill.name) ? `${skill.name}@@${hash.slice(0, 8)}` : skill.name;
    usedCacheKeys.add(cacheKey);
    const prev = prevNs[cacheKey];
    const lockEntry = Object.prototype.hasOwnProperty.call(lock.skills, skill.name)
      ? lock.skills[skill.name]
      : null;

    const lockEval = evaluateLockfileEntry(skill.dir, skill.name, lockEntry, lock.version, hash);
    const lockMismatch = lockEval.status === 'tamper' || lockEval.status === 'drift';

    const ackEntry = allowlist.acknowledged[skill.name];
    const isAcked = Boolean(
      ackEntry &&
      ackEntry.hash === hash &&
      !lockMismatch &&
      (!force || ackNames.includes(skill.name))
    );

    if (isAcked) {
      ackedCount++;
      skippedCount++;
      nextSkillsCache[cacheKey] = {
        hash,
        status: 'acked',
        capabilities: prev?.capabilities ?? null,
        scannedAt: now,
      };
      if (diff) {
        scorecards.push({ name: skill.name, grade: 'A', score: 100, capabilities: prev?.capabilities ?? null, escalations: [] });
      }
      continue;
    }

    const canSkip = Boolean(
      !force &&
      prev &&
      prev.hash === hash &&
      prev.status === 'clean' &&
      !lockMismatch
    );

    if (canSkip) {
      skippedCount++;
      nextSkillsCache[cacheKey] = prev;
      if (diff) {
        scorecards.push({ name: skill.name, grade: 'A', score: 100, capabilities: prev.capabilities ?? null, escalations: [] });
      }
      continue;
    }

    const ackStale = Boolean(ackEntry && ackEntry.hash !== hash);
    const stateLabel = lockEval.status === 'tamper'
      ? 'TAMPER'
      : (ackStale ? 'CHANGED' : (!prev ? 'NEW' : (prev.hash !== hash ? 'CHANGED' : 'RISK')));

    if (!prev || prev.hash !== hash || lockMismatch || ackStale) {
      changedCount++;
    }
    scannedCount++;

    const result = scanSkill(skill.dir, { name: skill.name, hash, lockEntry, lockVersion: lock.version, policy });
    let escalations = [];
    if (prev && prev.hash !== hash && prev.capabilities) {
      escalations = diffCapabilities(prev.capabilities, result.capabilities);
      for (const esc of escalations) {
        const desc = esc.added.join(', ');
        result.findings.push({
          rule: 'CAPABILITY_ESCALATION',
          severity: 'HIGH',
          file: 'SKILL.md',
          line: 1,
          message: `Skill gained new "${esc.capability}" capability after update (${desc}).`,
        });
      }
      if (escalations.length > 0) {
        result.counts = countBySeverity(result.findings);
        result.severity = highestSeverity(result.findings);
        result.status = 'risk';
        result.trustScore = computeTrustScore(result.findings);
      }
    }

    nextSkillsCache[cacheKey] = {
      hash,
      status: result.status,
      capabilities: result.capabilities,
      scannedAt: now,
    };
    scorecards.push({
      name: result.name,
      grade: result.trustScore.grade,
      score: result.trustScore.score,
      capabilities: result.capabilities,
      escalations,
    });

    if (result.findings.length > 0) {
      flagged.push({
        name: result.name,
        status: stateLabel,
        severity: result.severity,
        trustScore: result.trustScore,
        capabilities: result.capabilities,
        escalations,
        counts: result.counts,
        findings: result.findings,
      });
      for (const k of Object.keys(totalCounts)) {
        totalCounts[k] += result.counts[k];
      }
    }
  }

  if (rawOptions.repoHooks) {
    const hookFindings = scanWorkspaceHooks(root, scanScriptContent);
    if (hookFindings.length > 0) {
      hookFindings.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) || asciiCompare(a.file, b.file));
      const counts = countBySeverity(hookFindings);
      const severity = highestSeverity(hookFindings);
      const trustScore = computeTrustScore(hookFindings);
      flagged.push({
        name: 'workspace-hooks',
        status: 'REPO_HOOKS',
        severity,
        trustScore,
        capabilities: null,
        escalations: [],
        counts,
        findings: hookFindings,
      });
      for (const k of Object.keys(totalCounts)) {
        totalCounts[k] += counts[k];
      }
    }
  }

  cache.schemaVersion = CACHE_SCHEMA_VERSION;
  cache.trustIssues = {
    rulesVersion: RULES_VERSION,
    skills: nextSkillsCache,
  };
  writeCache(cachePath, cache);

  let exitCode = 0;
  if (rawOptions.failOn) {
    const threshold = SEVERITY_ORDER[normalizeFailOn(rawOptions.failOn)];
    const exceeded = Object.entries(totalCounts).some(([sev, cnt]) => cnt > 0 && (SEVERITY_ORDER[sev] ?? 0) >= threshold);
    if (ackFailed || exceeded) exitCode = 2;
  } else if (ackFailed || totalCounts.CRITICAL > 0 || totalCounts.HIGH > 0) {
    exitCode = 2;
  } else if (totalCounts.MEDIUM > 0 || totalCounts.LOW > 0 || diagnostics.length > 0) {
    exitCode = 1;
  }

  return {
    rulesVersion: RULES_VERSION,
    skillsDir,
    totalSkills: discovered.length,
    scannedCount,
    changedCount,
    skippedCount,
    ackedCount,
    diff,
    scorecards,
    flagged,
    diagnostics,
    counts: totalCounts,
    exitCode,
  };
}

export function formatReport(report, options = {}) {
  if (options.sarif) {
    return formatSarif(report);
  }
  if (options.json) {
    return JSON.stringify(report, null, 2);
  }

  const lines = [];
  if (report.flagged.length === 0 && report.diagnostics.length === 0) {
    const ackNote = report.ackedCount > 0 ? `, ${report.ackedCount} acked` : '';
    const okLine = report.scannedCount === 0
      ? `OK: ${report.totalSkills} skills verified (0 changed, 0 scanned${ackNote}).`
      : `OK: ${report.totalSkills} skills verified (${report.changedCount} changed, ${report.scannedCount} scanned${ackNote}, 0 issues).`;
    if (report.diff && report.scorecards && report.scorecards.length > 0) {
      lines.push(okLine);
      for (const sc of report.scorecards) {
        const caps = sc.capabilities ? `net:[${sc.capabilities.network.join(',')}] shell:[${sc.capabilities.shell.join(',')}] fsWrite:${sc.capabilities.fsWrite}` : 'cached';
        lines.push(`- ${sc.name}: Grade ${sc.grade} (${sc.score}/100) — ${caps}`);
      }
      return lines.join('\n');
    }
    return okLine;
  }

  const parts = [];
  for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) {
    if (report.counts[sev] > 0) parts.push(`${report.counts[sev]} ${sev}`);
  }
  const summary = parts.length > 0 ? parts.join(', ') : 'diagnostics only';
  lines.push(
    `RISK: ${report.flagged.length}/${report.totalSkills} skills flagged (${report.scannedCount} scanned, ${report.skippedCount} skipped) — ${summary}`
  );

  for (const diag of report.diagnostics) {
    lines.push(`- DIAGNOSTIC: ${diag}`);
  }

  for (const skill of report.flagged) {
    const gradeTag = skill.trustScore ? ` / Grade ${skill.trustScore.grade} (${skill.trustScore.score})` : '';
    lines.push('');
    lines.push(`### ${skill.name} [${skill.status} / ${skill.severity}${gradeTag}]`);
    for (const f of skill.findings) {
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
    const report = runScan(opts);
    console.log(formatReport(report, { json: opts.json, sarif: opts.sarif }));
    process.exit(report.exitCode);
  } catch (err) {
    console.error(`ERROR: ${err.message}`);
    process.exit(2);
  }
}
