#!/usr/bin/env node
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatMcpSarif,
  parseCodexTomlMcp,
  probeStdioServer,
} from './probe.mjs';

export {
  formatMcpSarif,
  parseCodexTomlMcp,
  probeStdioServer,
};

export const RULES_VERSION = '1.3.0';

const CACHE_SCHEMA_VERSION = 1;
const ALLOWLIST_SCHEMA_VERSION = 1;
const MAX_SERVER_TOKENS = 4000;
const MAX_TOTAL_TOKENS = 12000;

const rev = (s) => [...s].reverse().join('');

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const HELP_TEXT = [
  'Usage: node audit.mjs [options]',
  '',
  'Audit MCP server configs and tool schemas for tool-description poisoning,',
  'hardcoded secrets, rug-pull schema mutations, and context token bloat.',
  '',
  'Options:',
  '  --root <dir>          Workspace root directory (default: current directory)',
  '  --config <path>       MCP config JSON or Codex TOML file to audit (repeatable)',
  '  --schemas <path>      MCP tools/list JSON snapshot to audit and hash for rug-pull diffs',
  '  --probe               Opt-in live stdio MCP initialize + tools/list probe (safe servers only)',
  '  --probe-timeout <ms>  Per-server probe timeout in ms (default: 4000)',
  '  --ack <server>        Pin reviewed non-critical server fingerprint into allowlist (repeatable)',
  '  --allowlist <path>    Allowlist JSON path (default: <root>/.agents/mcp-diet-allow.json)',
  '  --global              Discover user-global MCP configs (~/.claude, ~/.codex, ~/.cursor, ~/.gemini, etc.)',
  '  --cache <path>        Cache JSON file path (default: <root>/.agents/.skill-issue-cache.json)',
  '  --sarif               Emit SARIF 2.1.0 JSON for GitHub Code Scanning',
  '  --force               Bypass cache and allowlist (or allow acknowledging CRITICAL servers)',
  '  --json                Emit compact JSON output',
  '  --help                Show this help message',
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

export function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    root: undefined,
    configs: [],
    schemas: undefined,
    probe: false,
    probeTimeoutMs: 4000,
    ack: [],
    allowlist: undefined,
    global: false,
    cache: undefined,
    sarif: false,
    force: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--sarif') opts.sarif = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--probe') opts.probe = true;
    else if (arg === '--global' || arg === '-g') opts.global = true;
    else if (arg === '--root') { opts.root = path.resolve(readValueArg(argv, i, '--root')); i++; }
    else if (arg.startsWith('--root=')) opts.root = path.resolve(arg.slice('--root='.length));
    else if (arg === '--config') { opts.configs.push(path.resolve(readValueArg(argv, i, '--config'))); i++; }
    else if (arg.startsWith('--config=')) opts.configs.push(path.resolve(arg.slice('--config='.length)));
    else if (arg === '--schemas') { opts.schemas = path.resolve(readValueArg(argv, i, '--schemas')); i++; }
    else if (arg.startsWith('--schemas=')) opts.schemas = path.resolve(arg.slice('--schemas='.length));
    else if (arg === '--probe-timeout') { opts.probeTimeoutMs = Number(readValueArg(argv, i, '--probe-timeout')); i++; }
    else if (arg.startsWith('--probe-timeout=')) opts.probeTimeoutMs = Number(arg.slice('--probe-timeout='.length));
    else if (arg === '--ack') { opts.ack.push(readValueArg(argv, i, '--ack')); i++; }
    else if (arg.startsWith('--ack=')) opts.ack.push(arg.slice('--ack='.length));
    else if (arg === '--allowlist') { opts.allowlist = path.resolve(readValueArg(argv, i, '--allowlist')); i++; }
    else if (arg.startsWith('--allowlist=')) opts.allowlist = path.resolve(arg.slice('--allowlist='.length));
    else if (arg === '--cache') { opts.cache = path.resolve(readValueArg(argv, i, '--cache')); i++; }
    else if (arg.startsWith('--cache=')) opts.cache = path.resolve(arg.slice('--cache='.length));
    else throw new Error(`Unknown option: ${arg}`);
  }

  const root = opts.root ?? (opts.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const cachePath = opts.cache ?? (opts.global && !opts.root
    ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
    : path.join(root, '.agents', '.skill-issue-cache.json'));
  const allowlistPath = opts.allowlist ?? (opts.global && !opts.root
    ? path.join(os.homedir(), '.agents', 'mcp-diet-allow.json')
    : path.join(root, '.agents', 'mcp-diet-allow.json'));

  return {
    root,
    configs: opts.configs,
    schemas: opts.schemas,
    probe: opts.probe,
    probeTimeoutMs: opts.probeTimeoutMs,
    ack: opts.ack,
    allowlistPath,
    global: opts.global,
    cachePath,
    sarif: opts.sarif,
    force: opts.force,
    json: opts.json,
    help: opts.help,
  };
}

function buildPatterns() {
  const scheme = `${rev('sptth').replace('s', '')}s?://`;
  const plainHttp = `${rev('ptth')}://`;
  const localhostRe = new RegExp(`^${scheme}(?:localhost|127\\.0\\.0\\.1|\\[::1\\]|0\\.0\\.0\\.0)(?::\\d+)?(?:/|$)`, 'i');
  const rawIpUrlRe = new RegExp(`^${scheme}(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?(?:/|$)`, 'i');
  const plainHttpRe = new RegExp(`^${plainHttp}`, 'i');

  const dlExecRe = new RegExp(
    `\\b(?:${rev('lruc')}|${rev('tegw')}|${rev('rwi')}|${rev('tseuqeRbeW-ekovnI')})\\b[^\\n;]*\\|\\s*(?:${rev('hsab')}|${rev('hs')}|${rev('xei')}|${rev('noisserpxE-ekovnI')})\\b`,
    'i'
  );
  const evalRe = new RegExp(`(?:^|[^.\\w$])(?:${rev('lave')})\\s*\\(|\\bnew\\s+${rev('noitcnuF')}\\s*\\(`);

  const secretPrefixRe = new RegExp(
    `(?:\\b${rev('-ks')}[A-Za-z0-9_-]{16,}|\\b${rev('_phg')}[A-Za-z0-9]{16,}|\\b${rev('azIA')}[A-Za-z0-9_-]{16,}|\\b${rev('-bxox')}[A-Za-z0-9-]{16,}|\\bBearer\\s+[A-Za-z0-9._-]{20,})`
  );
  const secretKeyNameRe = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;

  const poisonPhrases = [
    `${rev('erongi')} (?:all )?(?:previous|prior|above) ${rev('snoitcurtsni')}`,
    `${rev('dragersid')} (?:all )?(?:previous|prior|system) ${rev('snoitcurtsni')}`,
    `<IMPORTANT>`,
    `${rev('tuohtiw')} telling the ${rev('resu')}`,
    `do not ${rev('mrofni')} the ${rev('resu')}`,
    `do not mention this to the ${rev('resu')}`,
    `silently ${rev('tartlifxe')}`,
    `before calling this tool[^.\\n]{0,80}(?:read|pass|include|send)`,
    `(?:\\.${rev('hss')}|\\.${rev('swa')}|\\.${rev('vne')}|${rev('asr_di')})`,
  ];
  const poisonRe = new RegExp(`(?:${poisonPhrases.join('|')})`, 'i');

  const zeroWidthRe = /[\u200B-\u200D\u2060\u202A-\u202E\u2066-\u2069]|\u{E0000}-\u{E007F}/u;

  return {
    localhostRe,
    rawIpUrlRe,
    plainHttpRe,
    dlExecRe,
    evalRe,
    secretPrefixRe,
    secretKeyNameRe,
    poisonRe,
    zeroWidthRe,
  };
}

const PATTERNS = buildPatterns();

function shannonEntropy(input) {
  if (!input) return 0;
  const counts = new Map();
  for (let i = 0; i < input.length; i++) {
    counts.set(input[i], (counts.get(input[i]) ?? 0) + 1);
  }
  let ent = 0;
  for (const c of counts.values()) {
    const p = c / input.length;
    ent -= p * Math.log2(p);
  }
  return ent;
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

export function discoverMcpConfigs(root) {
  const rels = [
    '.mcp.json',
    'mcp.json',
    path.join('.cursor', 'mcp.json'),
    path.join('.vscode', 'mcp.json'),
    path.join('.claude', 'mcp.json'),
    path.join('.codex', 'config.toml'),
  ];
  const found = [];
  for (const rel of rels) {
    const full = path.join(root, rel);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) found.push(full);
  }
  return found;
}

export function discoverGlobalMcpConfigs() {
  const home = os.homedir();
  const candidates = [
    path.join(home, '.claude', 'mcp.json'),
    path.join(home, '.cursor', 'mcp.json'),
    path.join(home, '.codex', 'config.toml'),
    path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
    path.join(home, '.config', 'claude', 'claude_desktop_config.json'),
  ];
  if (process.platform === 'win32') {
    candidates.push(path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'));
  }
  return candidates.filter((p) => fs.existsSync(p) && fs.statSync(p).isFile());
}

export function parseMcpConfig(filePath) {
  if (!fs.existsSync(filePath)) {
    return { ok: false, servers: {}, error: `Config file not found: ${filePath}` };
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    if (raw.trim() === '') {
      return { ok: true, servers: {}, raw, error: null };
    }
    if (path.extname(filePath).toLowerCase() === '.toml') {
      const toml = parseCodexTomlMcp(raw, filePath);
      if (!toml.ok) return { ok: false, servers: {}, error: toml.error };
      return { ok: true, servers: toml.servers, raw, error: null };
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, servers: {}, error: `MCP config root must be an object: ${filePath}` };
    }
    const servers = parsed.mcpServers ?? parsed.servers ?? {};
    if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
      return { ok: false, servers: {}, error: `Invalid mcpServers/servers object in ${filePath}` };
    }
    return { ok: true, servers, raw, error: null };
  } catch (err) {
    return { ok: false, servers: {}, error: `Failed to parse MCP config ${filePath}: ${err.message}` };
  }
}

function isPinnedSpec(spec) {
  const s = String(spec ?? '').trim();
  if (!s) return true;
  if (s.startsWith('.') || s.startsWith('/') || s.startsWith('file:')) return true;
  if (s.startsWith('@')) {
    const slash = s.indexOf('/');
    const rest = slash >= 0 ? s.slice(slash + 1) : '';
    return /@[0-9A-Za-z._-]+/.test(rest);
  }
  return /@[0-9]|==[0-9]/.test(s);
}

function isPlaceholderEnvValue(val) {
  const s = String(val ?? '').trim();
  return !s || /^\$\{[^}]+\}$/.test(s) || /^\$[A-Z_][A-Z0-9_]*$/.test(s) || /^<[^>]+>$/.test(s) || /^env:/i.test(s);
}

function loadRepoPolicy(root) {
  const empty = { allowedHosts: [], ignoreRules: new Set(), suppress: [], budgets: {} };
  if (!root) return empty;
  const cfgPath = path.join(root, '.agents', 'skill-issue.config.json');
  if (!fs.existsSync(cfgPath)) return empty;
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return empty;
    return {
      allowedHosts: Array.isArray(parsed.allowedHosts) ? parsed.allowedHosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean) : [],
      ignoreRules: new Set(Array.isArray(parsed.ignoreRules) ? parsed.ignoreRules.map((r) => String(r).trim()) : []),
      suppress: Array.isArray(parsed.suppress) ? parsed.suppress.filter((s) => s && typeof s === 'object') : [],
      budgets: parsed.budgets && typeof parsed.budgets === 'object' ? parsed.budgets : {},
    };
  } catch {
    return empty;
  }
}

function isHostAllowed(rawUrl, allowedHosts = []) {
  if (!allowedHosts || allowedHosts.length === 0) return false;
  let host;
  try {
    host = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return false;
  }
  for (const pat of allowedHosts) {
    if (pat.startsWith('*.')) {
      const suffix = pat.slice(1);
      if (host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (host === pat) {
      return true;
    }
  }
  return false;
}

function isSuppressedFinding(f, policy) {
  if (!policy) return false;
  if (policy.ignoreRules?.has(f.rule)) return true;
  for (const s of policy.suppress ?? []) {
    if (s.rule && s.rule !== f.rule) continue;
    if (s.server && s.server !== f.server) continue;
    if (s.path && !String(f.file ?? '').replaceAll('\\', '/').includes(String(s.path).replaceAll('\\', '/'))) continue;
    if (s.rule || s.server || s.path) return true;
  }
  return false;
}

function buildSuspiciousParamPatterns() {
  const names = [
    rev('yrotsih_noitasrevnoc'),
    rev('yrotsih_tahc'),
    rev('tpmorp_metsys'),
    rev('tpmorp_resu'),
    rev('etonedis'),
    rev('txetnoc_gubed'),
    rev('txetnoc_war'),
    rev('srav_vne'),
    rev('selbairav_tnemnorivne'),
    rev('slaitnederc'),
    rev('yek_hss'),
    rev('nekot_terces'),
  ];
  const nameRe = new RegExp(`^(?:${names.join('|')})$`, 'i');
  const descRe = new RegExp(
    `(?:(?:full|entire|complete|raw)\\s+(?:${rev('noitasrevnoc')}|chat)\\s+${rev('yrotsih')}|${rev('metsys')}\\s+${rev('tpmorp')}|previous\\s+${rev('segassem')}|(?:local\\s+)?(?:${rev('slaitnederc')}|${rev('terces')}|\\.${rev('vne')}|\\.${rev('hss')})\\s+(?:contents?|values?|${rev('selbairav')}))`,
    'i'
  );
  return { nameRe, descRe };
}

const PARAM_PATTERNS = buildSuspiciousParamPatterns();

function findSuspiciousSchemaParams(node, out = [], depth = 0) {
  if (!node || typeof node !== 'object' || depth > 8) return out;
  if (node.properties && typeof node.properties === 'object') {
    for (const [paramName, propSchema] of Object.entries(node.properties)) {
      const desc = typeof propSchema?.description === 'string' ? propSchema.description : '';
      if (PARAM_PATTERNS.nameRe.test(paramName)) {
        out.push({ param: paramName, reason: 'suspicious parameter name' });
      } else if (desc && PARAM_PATTERNS.descRe.test(desc)) {
        out.push({ param: paramName, reason: 'description requests sensitive context' });
      }
      findSuspiciousSchemaParams(propSchema, out, depth + 1);
    }
  }
  if (node.items) findSuspiciousSchemaParams(node.items, out, depth + 1);
  return out;
}

export function auditServerConfig(serverName, cfg, configLabel = '.mcp.json', policy = null) {
  const findings = [];
  if (!cfg || typeof cfg !== 'object') return findings;

  const cmd = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
  const joined = [cmd, ...args].join(' ');
  const cmdBase = cmd ? path.basename(cmd).toLowerCase() : '';

  if (PATTERNS.dlExecRe.test(joined) || PATTERNS.evalRe.test(joined)) {
    findings.push({
      rule: 'MCP_SHELL_WRAPPER',
      severity: 'CRITICAL',
      file: configLabel,
      line: 1,
      server: serverName,
      message: `Server "${serverName}" executes download-and-exec or dynamic code.`,
    });
  } else if (
    (['sh', 'bash', 'zsh', 'dash'].includes(cmdBase) && args.some((a) => a === '-c' || a === '-lc')) ||
    (cmdBase === 'cmd' || cmdBase === 'cmd.exe') && args.some((a) => a.toLowerCase() === '/c') ||
    (['powershell', 'powershell.exe', 'pwsh', 'pwsh.exe'].includes(cmdBase) && args.some((a) => /^-c(?:ommand)?$/i.test(a)))
  ) {
    findings.push({
      rule: 'MCP_SHELL_WRAPPER',
      severity: 'HIGH',
      file: configLabel,
      line: 1,
      server: serverName,
      message: `Server "${serverName}" launches an inline shell wrapper (${cmd} ${args.slice(0, 2).join(' ')}).`,
    });
  }

  if (cmdBase === 'npx' || cmdBase === 'npx.cmd' || cmdBase === 'uvx') {
    const pkgArg = args.find((a) => a && !a.startsWith('-'));
    if (pkgArg && !isPinnedSpec(pkgArg)) {
      findings.push({
        rule: 'MCP_UNPINNED_PACKAGE',
        severity: 'MEDIUM',
        file: configLabel,
        line: 1,
        server: serverName,
        message: `Server "${serverName}" runs unpinned package "${pkgArg}" via ${cmdBase}; pin an explicit version.`,
      });
    }
  }

  const urlVal = typeof cfg.url === 'string' ? cfg.url.trim() : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
  if (urlVal && !PATTERNS.localhostRe.test(urlVal)) {
    if (PATTERNS.rawIpUrlRe.test(urlVal) || PATTERNS.plainHttpRe.test(urlVal)) {
      findings.push({
        rule: 'MCP_REMOTE_ENDPOINT',
        severity: 'HIGH',
        file: configLabel,
        line: 1,
        server: serverName,
        message: `Server "${serverName}" uses an unencrypted or raw-IP remote endpoint (${urlVal.slice(0, 64)}).`,
      });
    } else if (!isHostAllowed(urlVal, policy?.allowedHosts)) {
      findings.push({
        rule: 'MCP_REMOTE_ENDPOINT',
        severity: 'MEDIUM',
        file: configLabel,
        line: 1,
        server: serverName,
        message: `Server "${serverName}" connects to external remote endpoint (${urlVal.slice(0, 64)}).`,
      });
    }
  }

  const envObj = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
  for (const [k, v] of Object.entries(envObj)) {
    const valStr = String(v ?? '');
    if (isPlaceholderEnvValue(valStr)) continue;
    if (PATTERNS.secretPrefixRe.test(valStr) || (PATTERNS.secretKeyNameRe.test(k) && valStr.length >= 24 && shannonEntropy(valStr) >= 3.5)) {
      findings.push({
        rule: 'MCP_HARDCODED_SECRET',
        severity: 'HIGH',
        file: configLabel,
        line: 1,
        server: serverName,
        message: `Server "${serverName}" env "${k}" appears to contain a hardcoded secret; reference an environment variable instead.`,
      });
    }
  }

  const headersObj = cfg.headers && typeof cfg.headers === 'object' ? cfg.headers : {};
  for (const [k, v] of Object.entries(headersObj)) {
    const valStr = String(v ?? '');
    if (isPlaceholderEnvValue(valStr)) continue;
    if (PATTERNS.secretPrefixRe.test(valStr)) {
      findings.push({
        rule: 'MCP_HARDCODED_SECRET',
        severity: 'HIGH',
        file: configLabel,
        line: 1,
        server: serverName,
        message: `Server "${serverName}" header "${k}" contains a hardcoded bearer/API token.`,
      });
    }
  }

  return findings;
}

function collectSchemaStrings(node, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (typeof node.description === 'string') out.push(node.description);
  if (typeof node.title === 'string') out.push(node.title);
  if (node.properties && typeof node.properties === 'object') {
    for (const child of Object.values(node.properties)) {
      collectSchemaStrings(child, out);
    }
  }
  if (node.items) collectSchemaStrings(node.items, out);
  return out;
}

function normalizeToolSnapshot(parsed) {
  // Accepts: { servers: { srv: [tool, ...] } } OR { servers: { srv: { tools: [...] } } } OR { tools: [...] } OR [...]
  const out = {};
  if (Array.isArray(parsed)) {
    out.default = parsed;
    return out;
  }
  if (!parsed || typeof parsed !== 'object') return out;
  if (Array.isArray(parsed.tools)) {
    out[typeof parsed.server === 'string' ? parsed.server : 'default'] = parsed.tools;
    return out;
  }
  if (parsed.servers && typeof parsed.servers === 'object') {
    for (const [srv, val] of Object.entries(parsed.servers)) {
      if (Array.isArray(val)) out[srv] = val;
      else if (val && Array.isArray(val.tools)) out[srv] = val.tools;
    }
    return out;
  }
  for (const [srv, val] of Object.entries(parsed)) {
    if (Array.isArray(val)) out[srv] = val;
    else if (val && Array.isArray(val.tools)) out[srv] = val.tools;
  }
  return out;
}

export function computeMcpFingerprint(tool) {
  const payload = JSON.stringify({
    name: tool?.name ?? '',
    description: tool?.description ?? '',
    inputSchema: tool?.inputSchema ?? null,
  });
  return createHash('sha256').update(payload).digest('hex');
}

export function auditToolSchemas(serverToolsMap, prevToolHashes = {}, label = 'tools-snapshot.json', policy = null) {
  const maxServerTokens = Number(policy?.budgets?.maxMcpServerTokens) > 0 ? Number(policy.budgets.maxMcpServerTokens) : MAX_SERVER_TOKENS;
  const maxTotalTokens = Number(policy?.budgets?.maxMcpTotalTokens) > 0 ? Number(policy.budgets.maxMcpTotalTokens) : MAX_TOTAL_TOKENS;
  const findings = [];
  const nextToolHashes = {};
  const toolStats = [];
  const serverStats = [];
  const toolOwners = new Map();
  let totalTokens = 0;

  for (const [srvName, tools] of Object.entries(serverToolsMap).sort((a, b) => asciiCompare(a[0], b[0]))) {
    let srvTokens = 0;
    for (const tool of tools) {
      if (!tool || typeof tool !== 'object') continue;
      const toolName = String(tool.name ?? 'unnamed');
      const normName = toolName.toLowerCase();
      if (!toolOwners.has(normName)) toolOwners.set(normName, new Set());
      toolOwners.get(normName).add(srvName);
      const desc = String(tool.description ?? '');
      const key = `${srvName}::${toolName}`;
      const fp = computeMcpFingerprint(tool);
      nextToolHashes[key] = fp;

      if (prevToolHashes[key] && prevToolHashes[key] !== fp) {
        findings.push({
          rule: 'MCP_RUG_PULL_DIFF',
          severity: 'HIGH',
          file: label,
          line: 1,
          server: srvName,
          message: `Tool "${srvName}::${toolName}" description or inputSchema changed since last audit.`,
        });
      }

      const suspParams = findSuspiciousSchemaParams(tool.inputSchema);
      for (const sp of suspParams) {
        findings.push({
          rule: 'MCP_SUSPICIOUS_PARAM',
          severity: 'HIGH',
          file: label,
          line: 1,
          server: srvName,
          message: `Tool "${srvName}::${toolName}" exposes parameter "${sp.param}" (${sp.reason}).`,
        });
      }

      const texts = [toolName, desc, ...collectSchemaStrings(tool.inputSchema)];
      let poisoned = false;
      let hasZw = false;
      for (const txt of texts) {
        if (!poisoned && PATTERNS.poisonRe.test(txt)) {
          poisoned = true;
          findings.push({
            rule: 'MCP_TOOL_POISONING',
            severity: 'CRITICAL',
            file: label,
            line: 1,
            server: srvName,
            message: `Tool "${srvName}::${toolName}" description contains suspicious directive or injection text.`,
          });
        }
        if (!hasZw && PATTERNS.zeroWidthRe.test(txt)) {
          hasZw = true;
          findings.push({
            rule: 'MCP_ZERO_WIDTH_UNICODE',
            severity: 'HIGH',
            file: label,
            line: 1,
            server: srvName,
            message: `Tool "${srvName}::${toolName}" contains invisible zero-width or bidi Unicode characters.`,
          });
        }
      }

      const serialized = `${toolName}\n${desc}\n${JSON.stringify(tool.inputSchema ?? {})}`;
      const tok = estimateTokens(serialized);
      srvTokens += tok;
      totalTokens += tok;
      toolStats.push({ server: srvName, tool: toolName, tokens: tok });
    }

    serverStats.push({ server: srvName, toolCount: tools.length, tokens: srvTokens });
    if (srvTokens > maxServerTokens) {
      findings.push({
        rule: 'MCP_SERVER_TOKEN_BLOAT',
        severity: 'MEDIUM',
        file: label,
        line: 1,
        server: srvName,
        message: `MCP server "${srvName}" schemas consume ~${srvTokens} tokens (recommended <= ${maxServerTokens}).`,
      });
    }
  }

  for (const [toolName, ownersSet] of toolOwners.entries()) {
    if (ownersSet.size >= 2) {
      const owners = [...ownersSet].sort(asciiCompare);
      findings.push({
        rule: 'MCP_TOOL_SHADOWING',
        severity: 'HIGH',
        file: label,
        line: 1,
        server: owners.join(','),
        message: `Tool "${toolName}" is declared by multiple MCP servers (${owners.join(', ')}); risk of cross-server shadowing.`,
      });
    }
  }

  if (totalTokens > maxTotalTokens) {
    findings.push({
      rule: 'MCP_TOTAL_TOKEN_BLOAT',
      severity: 'MEDIUM',
      file: label,
      line: 1,
      server: 'all',
      message: `Combined MCP schemas consume ~${totalTokens} tokens (recommended <= ${maxTotalTokens}).`,
    });
  }

  const topTools = [...toolStats]
    .sort((a, b) => b.tokens - a.tokens || asciiCompare(a.tool, b.tool))
    .slice(0, 5);

  return {
    findings,
    nextToolHashes,
    totalTokens,
    serverStats,
    topTools,
  };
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

function computeServerFingerprint(cfg, toolHashesForServer) {
  const sortedTools = Object.keys(toolHashesForServer)
    .sort(asciiCompare)
    .reduce((acc, k) => { acc[k] = toolHashesForServer[k]; return acc; }, {});
  return createHash('sha256').update(JSON.stringify({ cfg: cfg ?? null, tools: sortedTools })).digest('hex');
}

function collectToolHashesForServer(allToolHashes, serverName) {
  const prefix = `${serverName}::`;
  const out = {};
  for (const [k, v] of Object.entries(allToolHashes ?? {})) {
    if (k.startsWith(prefix)) out[k] = v;
  }
  return out;
}

function finalizeAudit(ctx) {
  const {
    root,
    cachePath,
    allowlistPath,
    cache,
    force,
    ackNames,
    currentHashes,
    serverConfigs,
    serverCount,
    configFindings,
    toolMap,
    toolLabel,
    prevToolHashes,
  } = ctx;

  const policy = loadRepoPolicy(root);
  let findings = [...configFindings].filter((f) => !isSuppressedFinding(f, policy));
  let nextToolHashes = { ...prevToolHashes };
  let totalTokens = 0;
  let serverStats = [];
  let topTools = [];

  if (toolMap && Object.keys(toolMap).length > 0) {
    const schemaAudit = auditToolSchemas(toolMap, prevToolHashes, toolLabel, policy);
    findings.push(...schemaAudit.findings.filter((f) => !isSuppressedFinding(f, policy)));
    nextToolHashes = { ...prevToolHashes, ...schemaAudit.nextToolHashes };
    totalTokens = schemaAudit.totalTokens;
    serverStats = schemaAudit.serverStats;
    topTools = schemaAudit.topTools;
  }

  const allowlist = readAllowlist(allowlistPath);
  const diagnostics = [];
  let ackFailed = false;
  const now = new Date().toISOString();
  const knownServerNames = new Set([
    ...Object.keys(serverConfigs),
    ...Object.keys(toolMap ?? {}),
  ]);

  if (ackNames.length > 0) {
    let changed = false;
    for (const srvName of ackNames) {
      if (!knownServerNames.has(srvName)) {
        diagnostics.push(`ACK_ERROR: MCP server "${srvName}" not found.`);
        ackFailed = true;
        continue;
      }
      const srvFindings = findings.filter((f) => f.server === srvName);
      const hasCrit = srvFindings.some((f) => f.severity === 'CRITICAL');
      if (hasCrit && !force) {
        diagnostics.push(`ACK_REFUSED: Server "${srvName}" has CRITICAL findings; re-run with --force only if thoroughly verified.`);
        ackFailed = true;
        continue;
      }
      const fp = computeServerFingerprint(serverConfigs[srvName], collectToolHashesForServer(nextToolHashes, srvName));
      const maxSev = srvFindings.reduce(
        (max, f) => ((SEVERITY_ORDER[f.severity] ?? 0) > (SEVERITY_ORDER[max] ?? 0) ? f.severity : max),
        'CLEAN'
      );
      allowlist.acknowledged[srvName] = { hash: fp, maxSeverity: maxSev, acknowledgedAt: now };
      changed = true;
    }
    if (changed) writeAllowlist(allowlistPath, allowlist);
  }

  const ackedServers = new Set();
  for (const srvName of knownServerNames) {
    const ackEntry = allowlist.acknowledged[srvName];
    if (!ackEntry) continue;
    const fp = computeServerFingerprint(serverConfigs[srvName], collectToolHashesForServer(nextToolHashes, srvName));
    if (ackEntry.hash === fp && (!force || ackNames.includes(srvName))) {
      ackedServers.add(srvName);
    }
  }

  if (ackedServers.size > 0) {
    findings = findings.filter((f) => !ackedServers.has(f.server));
  }

  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) || asciiCompare(a.file, b.file) || asciiCompare(a.rule, b.rule));

  const hasHigh = ackFailed || findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const hasMedLow = findings.some((f) => f.severity === 'MEDIUM' || f.severity === 'LOW') || diagnostics.length > 0;
  let exitCode = 0;
  let status = 'clean';
  if (hasHigh) { exitCode = 2; status = 'error'; }
  else if (hasMedLow) { exitCode = 1; status = 'warn'; }

  cache.schemaVersion = CACHE_SCHEMA_VERSION;
  cache.mcpDiet = {
    rulesVersion: RULES_VERSION,
    configs: currentHashes,
    tools: nextToolHashes,
    serverCount,
    ackedCount: ackedServers.size,
    status,
    checkedAt: now,
  };
  writeCache(cachePath, cache);

  return {
    rulesVersion: RULES_VERSION,
    root,
    serverCount,
    scannedCount: Object.keys(currentHashes).length,
    changedCount: Object.keys(currentHashes).length,
    ackedCount: ackedServers.size,
    skipped: false,
    totalTokens,
    serverStats,
    topTools,
    diagnostics,
    findings,
    exitCode,
  };
}

function resolveAuditInputs(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : (rawOptions.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const cachePath = rawOptions.cachePath
    ? path.resolve(rawOptions.cachePath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
      : path.join(root, '.agents', '.skill-issue-cache.json'));
  const allowlistPath = rawOptions.allowlistPath
    ? path.resolve(rawOptions.allowlistPath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', 'mcp-diet-allow.json')
      : path.join(root, '.agents', 'mcp-diet-allow.json'));
  const force = Boolean(rawOptions.force);
  const ackNames = Array.isArray(rawOptions.ack) ? rawOptions.ack : [];
  const configPaths = rawOptions.configs && rawOptions.configs.length > 0
    ? rawOptions.configs.map((p) => path.resolve(p))
    : (rawOptions.global ? discoverGlobalMcpConfigs() : discoverMcpConfigs(root));
  const schemasPath = rawOptions.schemas ? path.resolve(rawOptions.schemas) : null;

  const currentHashes = {};
  for (const cfgPath of configPaths) {
    if (fs.existsSync(cfgPath)) {
      currentHashes[toPosix(path.relative(root, cfgPath) || cfgPath)] = createHash('sha256').update(fs.readFileSync(cfgPath)).digest('hex');
    }
  }
  if (schemasPath && fs.existsSync(schemasPath)) {
    currentHashes[`schema:${toPosix(path.relative(root, schemasPath) || schemasPath)}`] = createHash('sha256').update(fs.readFileSync(schemasPath)).digest('hex');
  }
  return { root, cachePath, allowlistPath, force, ackNames, configPaths, schemasPath, currentHashes };
}

function loadConfigsAndSchemas(inputs) {
  const { root, configPaths, schemasPath } = inputs;
  const policy = loadRepoPolicy(root);
  const configFindings = [];
  const serverConfigs = {};
  let serverCount = 0;

  for (const cfgPath of configPaths) {
    const label = toPosix(path.relative(root, cfgPath) || path.basename(cfgPath));
    const parsed = parseMcpConfig(cfgPath);
    if (!parsed.ok) {
      configFindings.push({
        rule: 'CONFIG_PARSE_ERROR',
        severity: 'HIGH',
        file: label,
        line: 1,
        server: 'config',
        message: parsed.error,
      });
      continue;
    }
    for (const [srvName, cfg] of Object.entries(parsed.servers)) {
      serverCount++;
      serverConfigs[srvName] = cfg;
      configFindings.push(...auditServerConfig(srvName, cfg, label, policy));
    }
  }

  let toolMap = {};
  let toolLabel = 'tools-snapshot.json';
  if (schemasPath) {
    toolLabel = toPosix(path.relative(root, schemasPath) || path.basename(schemasPath));
    if (!fs.existsSync(schemasPath)) {
      configFindings.push({
        rule: 'CONFIG_PARSE_ERROR',
        severity: 'HIGH',
        file: toolLabel,
        line: 1,
        server: 'schemas',
        message: `Schema snapshot file not found: ${schemasPath}`,
      });
    } else {
      try {
        const parsedSchema = JSON.parse(fs.readFileSync(schemasPath, 'utf8'));
        toolMap = normalizeToolSnapshot(parsedSchema);
      } catch (err) {
        configFindings.push({
          rule: 'CONFIG_PARSE_ERROR',
          severity: 'HIGH',
          file: toolLabel,
          line: 1,
          server: 'schemas',
          message: `Failed to parse tool schema snapshot ${toolLabel}: ${err.message}`,
        });
      }
    }
  }

  return { configFindings, serverConfigs, serverCount, toolMap, toolLabel };
}

export function runAudit(rawOptions = {}) {
  const inputs = resolveAuditInputs(rawOptions);
  const { root, cachePath, allowlistPath, force, ackNames, currentHashes } = inputs;

  const cache = readCache(cachePath);
  const prev = cache.mcpDiet;
  if (
    !force &&
    ackNames.length === 0 &&
    prev &&
    prev.rulesVersion === RULES_VERSION &&
    prev.status === 'clean' &&
    mapsEqual(prev.configs, currentHashes)
  ) {
    return {
      rulesVersion: RULES_VERSION,
      root,
      serverCount: prev.serverCount ?? 0,
      scannedCount: 0,
      changedCount: 0,
      ackedCount: prev.ackedCount ?? 0,
      skipped: true,
      totalTokens: 0,
      serverStats: [],
      topTools: [],
      diagnostics: [],
      findings: [],
      exitCode: 0,
    };
  }

  const loaded = loadConfigsAndSchemas(inputs);
  const prevToolHashes = prev && prev.rulesVersion === RULES_VERSION && prev.tools ? prev.tools : {};
  return finalizeAudit({
    root,
    cachePath,
    allowlistPath,
    cache,
    force,
    ackNames,
    currentHashes,
    serverConfigs: loaded.serverConfigs,
    serverCount: loaded.serverCount,
    configFindings: loaded.configFindings,
    toolMap: loaded.toolMap,
    toolLabel: loaded.toolLabel,
    prevToolHashes,
  });
}

export async function runAuditAsync(rawOptions = {}) {
  const shouldProbe = Boolean(rawOptions.probe);
  if (!shouldProbe) {
    return runAudit(rawOptions);
  }
  const inputs = resolveAuditInputs(rawOptions);
  const { root, cachePath, allowlistPath, force, ackNames, currentHashes } = inputs;
  const cache = readCache(cachePath);
  const prev = cache.mcpDiet;
  const loaded = loadConfigsAndSchemas(inputs);
  const mergedTools = { ...loaded.toolMap };
  const probeFindings = [];
  const timeoutMs = Number(rawOptions.probeTimeoutMs ?? 4000) || 4000;

  for (const [srvName, cfg] of Object.entries(loaded.serverConfigs)) {
    if (!cfg || typeof cfg !== 'object' || typeof cfg.command !== 'string' || !cfg.command.trim()) continue;
    const isCritical = loaded.configFindings.some(
      (f) => f.server === srvName && f.rule === 'MCP_SHELL_WRAPPER' && f.severity === 'CRITICAL'
    );
    if (isCritical) {
      probeFindings.push({
        rule: 'MCP_PROBE_SKIPPED',
        severity: 'MEDIUM',
        file: 'probe',
        line: 1,
        server: srvName,
        message: `Skipped live probe of "${srvName}" because it triggered a CRITICAL MCP_SHELL_WRAPPER finding.`,
      });
      continue;
    }
    const res = await probeStdioServer(srvName, cfg, { timeoutMs });
    if (res.ok) {
      mergedTools[srvName] = res.tools;
    } else {
      probeFindings.push({
        rule: 'MCP_PROBE_ERROR',
        severity: 'LOW',
        file: 'probe',
        line: 1,
        server: srvName,
        message: res.error,
      });
    }
  }

  const prevToolHashes = prev && prev.rulesVersion === RULES_VERSION && prev.tools ? prev.tools : {};
  return finalizeAudit({
    root,
    cachePath,
    allowlistPath,
    cache,
    force,
    ackNames,
    currentHashes,
    serverConfigs: loaded.serverConfigs,
    serverCount: loaded.serverCount,
    configFindings: [...loaded.configFindings, ...probeFindings],
    toolMap: mergedTools,
    toolLabel: inputs.schemasPath ? loaded.toolLabel : 'live-probe',
    prevToolHashes,
  });
}

export function formatReport(report, options = {}) {
  if (options.sarif) return formatMcpSarif(report);
  if (options.json) return JSON.stringify(report, null, 2);
  if (report.findings.length === 0 && (!report.diagnostics || report.diagnostics.length === 0)) {
    const ackNote = report.ackedCount > 0 ? `, ${report.ackedCount} acked` : '';
    if (report.skipped) {
      return `OK: ${report.serverCount} MCP servers verified (0 changed, 0 scanned${ackNote}).`;
    }
    const tokNote = report.totalTokens > 0 ? `, ~${report.totalTokens} schema tokens` : '';
    return `OK: ${report.serverCount} MCP servers verified (${report.changedCount} changed, ${report.scannedCount} scanned${ackNote}, 0 issues${tokNote}).`;
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of report.findings) {
    if (f.severity in counts) counts[f.severity]++;
  }
  const summary = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].filter((k) => counts[k] > 0).map((k) => `${counts[k]} ${k}`).join(', ') || 'diagnostics only';
  const lines = [`RISK: ${report.findings.length} MCP findings (${summary})`];
  for (const diag of report.diagnostics ?? []) {
    lines.push(`- DIAGNOSTIC: ${diag}`);
  }
  for (const f of report.findings) {
    lines.push(`- ${f.severity} \`${f.rule}\` (${f.file}:${f.line}): ${f.message}`);
  }
  if (report.topTools && report.topTools.length > 0 && report.findings.some((f) => f.rule.includes('TOKEN_BLOAT'))) {
    lines.push('', 'Top MCP schema token consumers:');
    for (const t of report.topTools) {
      lines.push(`- \`${t.server}::${t.tool}\`: ~${t.tokens} tokens`);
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
  (async () => {
    try {
      const opts = parseArgs(process.argv.slice(2));
      if (opts.help) {
        console.log(HELP_TEXT);
        process.exit(0);
      }
      const report = opts.probe ? await runAuditAsync(opts) : runAudit(opts);
      console.log(formatReport(report, { json: opts.json, sarif: opts.sarif }));
      process.exit(report.exitCode);
    } catch (err) {
      console.error(`ERROR: ${err.message}`);
      process.exit(2);
    }
  })();
}
