#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  formatReport as formatTrustReport,
  formatSarif as formatTrustSarif,
  parseArgs as parseTrustArgs,
  runScan,
} from '../skills/trust-issues/scripts/scan.mjs';
import {
  formatReport as formatTokenReport,
  parseArgs as parseTokenArgs,
  runLint,
} from '../skills/token-diet/scripts/lint.mjs';
import {
  formatReport as formatRtfmReport,
  parseArgs as parseRtfmArgs,
  runCheck,
} from '../skills/rtfm/scripts/check.mjs';
import {
  auditToolSchemas,
  discoverGlobalMcpConfigs,
  discoverMcpConfigs,
  formatMcpSarif,
  formatReport as formatMcpReport,
  parseArgs as parseMcpArgs,
  parseMcpConfig,
  runAudit,
  runAuditAsync,
} from '../skills/mcp-diet/scripts/audit.mjs';
import {
  formatReport as formatRulesReport,
  formatRulesSarif,
  parseArgs as parseRulesArgs,
  runRulesAudit,
} from '../skills/rules-diet/scripts/lint-rules.mjs';
import { renderHtmlReport } from './html-report.mjs';
import { probeHttpMcpServer } from './http-probe.mjs';

export const CLI_VERSION = '3.1.0';

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const RTFM_MANIFESTS = [
  'package.json',
  'package-lock.json',
  'go.mod',
  'requirements.txt',
  'pyproject.toml',
  'Cargo.toml',
  'Cargo.lock',
];

const HELP_TEXT = [
  `skill-issue v${CLI_VERSION} — Zero-dependency AI Agent Skills, MCP, Rules & API-Drift Toolkit`,
  '',
  'Usage:',
  '  node bin/cli.mjs [check] [options]   Run unified audit across enabled skills',
  '  node bin/cli.mjs trust [args...]     Delegate to trust-issues/scripts/scan.mjs',
  '  node bin/cli.mjs tokens [args...]    Delegate to token-diet/scripts/lint.mjs',
  '  node bin/cli.mjs rtfm [args...]      Delegate to rtfm/scripts/check.mjs',
  '  node bin/cli.mjs mcp [args...]       Delegate to mcp-diet/scripts/audit.mjs (+ --probe-http)',
  '  node bin/cli.mjs rules [args...]     Delegate to rules-diet/scripts/lint-rules.mjs',
  '',
  'Unified `check` options:',
  '  --root <dir>          Workspace root directory (default: current directory)',
  '  --skills-dir <dir>    Skills directory (default: <root>/.agents/skills)',
  '  --global              Scan user-global skills and MCP configs',
  '  --repo-hooks          Include repo auto-exec hook scanning (.claude, .cursor, .vscode, .git/hooks)',
  '  --strict              Enable strict warnings/budgets for token-diet and rules-diet',
  '  --client <name>       token-diet client profile (claude|codex|antigravity|cursor)',
  '  --fail-on <severity>  Exit 2 when any finding meets/exceeds (low|medium|high|critical)',
  '  --probe               Opt-in live stdio MCP initialize + tools/list probe',
  '  --probe-http          Opt-in live Streamable HTTP MCP probe (localhost by default)',
  '  --probe-remote        Allow --probe-http to contact non-localhost URLs',
  '  --probe-timeout <ms>  Per-server probe timeout in ms (default: 4000)',
  '  --no-skills           Skip trust-issues',
  '  --no-tokens           Skip token-diet',
  '  --no-rules            Skip rules-diet',
  '  --no-mcp              Skip mcp-diet',
  '  --no-rtfm             Skip rtfm',
  '  --check-rtfm          Force rtfm even if no manifests are detected',
  '  --cache <path>        Shared cache JSON path',
  '  --summary-file <path> Write Markdown Job Summary (e.g. $GITHUB_STEP_SUMMARY)',
  '  --sarif [file]        Emit merged SARIF 2.1.0 (writes file if path given, else stdout)',
  '  --html [file]         Emit single-file HTML dashboard (writes file if path given, else stdout)',
  '  --json                Emit combined JSON summary',
  '  --force               Bypass SHA-256 caches',
  '  --help                Show this help message',
].join('\n');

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

export function parseCliArgs(argv = process.argv.slice(2)) {
  const first = argv[0];
  let subcommand = 'check';
  let rest = argv;
  if (first && ['check', 'trust', 'tokens', 'rtfm', 'mcp', 'rules'].includes(first)) {
    subcommand = first;
    rest = argv.slice(1);
  }
  if (subcommand !== 'check') {
    return { subcommand, rest, help: rest.includes('--help') || rest.includes('-h') };
  }

  const opts = {
    subcommand: 'check',
    root: undefined,
    skillsDir: undefined,
    global: false,
    repoHooks: false,
    strict: false,
    client: undefined,
    failOn: null,
    probe: false,
    probeHttp: false,
    probeRemote: false,
    probeTimeoutMs: 4000,
    noSkills: false,
    noTokens: false,
    noRules: false,
    noMcp: false,
    noRtfm: false,
    checkRtfm: false,
    cachePath: undefined,
    summaryFile: null,
    sarif: false,
    sarifFile: null,
    html: false,
    htmlFile: null,
    json: false,
    force: false,
    help: false,
  };

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--global' || arg === '-g') opts.global = true;
    else if (arg === '--repo-hooks') opts.repoHooks = true;
    else if (arg === '--strict') opts.strict = true;
    else if (arg === '--probe') opts.probe = true;
    else if (arg === '--probe-http') opts.probeHttp = true;
    else if (arg === '--probe-remote') opts.probeRemote = true;
    else if (arg === '--no-skills') opts.noSkills = true;
    else if (arg === '--no-tokens') opts.noTokens = true;
    else if (arg === '--no-rules') opts.noRules = true;
    else if (arg === '--no-mcp') opts.noMcp = true;
    else if (arg === '--no-rtfm') opts.noRtfm = true;
    else if (arg === '--check-rtfm') opts.checkRtfm = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--root') { opts.root = path.resolve(readValueArg(rest, i, '--root')); i++; }
    else if (arg.startsWith('--root=')) opts.root = path.resolve(arg.slice('--root='.length));
    else if (arg === '--skills-dir') { opts.skillsDir = path.resolve(readValueArg(rest, i, '--skills-dir')); i++; }
    else if (arg.startsWith('--skills-dir=')) opts.skillsDir = path.resolve(arg.slice('--skills-dir='.length));
    else if (arg === '--client') { opts.client = readValueArg(rest, i, '--client'); i++; }
    else if (arg.startsWith('--client=')) opts.client = arg.slice('--client='.length);
    else if (arg === '--fail-on') { opts.failOn = normalizeFailOn(readValueArg(rest, i, '--fail-on')); i++; }
    else if (arg.startsWith('--fail-on=')) opts.failOn = normalizeFailOn(arg.slice('--fail-on='.length));
    else if (arg === '--probe-timeout') { opts.probeTimeoutMs = Number(readValueArg(rest, i, '--probe-timeout')); i++; }
    else if (arg.startsWith('--probe-timeout=')) opts.probeTimeoutMs = Number(arg.slice('--probe-timeout='.length));
    else if (arg === '--cache') { opts.cachePath = path.resolve(readValueArg(rest, i, '--cache')); i++; }
    else if (arg.startsWith('--cache=')) opts.cachePath = path.resolve(arg.slice('--cache='.length));
    else if (arg === '--summary-file') { opts.summaryFile = path.resolve(readValueArg(rest, i, '--summary-file')); i++; }
    else if (arg.startsWith('--summary-file=')) opts.summaryFile = path.resolve(arg.slice('--summary-file='.length));
    else if (arg === '--sarif') {
      opts.sarif = true;
      if (rest[i + 1] && !rest[i + 1].startsWith('-')) {
        opts.sarifFile = path.resolve(rest[++i]);
      }
    } else if (arg.startsWith('--sarif=')) {
      opts.sarif = true;
      opts.sarifFile = path.resolve(arg.slice('--sarif='.length));
    } else if (arg === '--html') {
      opts.html = true;
      if (rest[i + 1] && !rest[i + 1].startsWith('-')) {
        opts.htmlFile = path.resolve(rest[++i]);
      }
    } else if (arg.startsWith('--html=')) {
      opts.html = true;
      opts.htmlFile = path.resolve(arg.slice('--html='.length));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return opts;
}

export function mergeSarifRuns(sarifJsonStrings = []) {
  const runs = [];
  for (const raw of sarifJsonStrings) {
    if (!raw) continue;
    try {
      const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (Array.isArray(parsed?.runs)) runs.push(...parsed.runs);
    } catch {
      // Skip invalid SARIF chunk.
    }
  }
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs,
  }, null, 2);
}

function hasAnyManifest(root) {
  return RTFM_MANIFESTS.some((name) => fs.existsSync(path.join(root, name)));
}

function normalizeFindings(reports) {
  const out = [];
  if (reports.trust) {
    for (const sk of reports.trust.flagged ?? []) {
      for (const f of sk.findings ?? []) {
        out.push({ tool: 'trust-issues', severity: f.severity, rule: f.rule, file: `${sk.name}/${f.file}`, line: f.line ?? 1, message: f.message });
      }
    }
  }
  if (reports.tokens) {
    for (const e of reports.tokens.errors ?? []) {
      out.push({ tool: 'token-diet', severity: 'HIGH', rule: e.rule, file: e.file, line: e.line ?? 1, message: e.message });
    }
    for (const w of reports.tokens.warnings ?? []) {
      out.push({ tool: 'token-diet', severity: 'MEDIUM', rule: w.rule, file: w.file, line: w.line ?? 1, message: w.message });
    }
  }
  if (reports.mcp) {
    for (const f of reports.mcp.findings ?? []) {
      out.push({ tool: 'mcp-diet', severity: f.severity, rule: f.rule, file: f.file, line: f.line ?? 1, message: f.message });
    }
  }
  if (reports.rules) {
    for (const f of reports.rules.findings ?? []) {
      out.push({ tool: 'rules-diet', severity: f.severity, rule: f.rule, file: f.file, line: f.line ?? 1, message: f.message });
    }
  }
  if (reports.rtfm) {
    for (const f of reports.rtfm.findings ?? []) {
      out.push({ tool: 'rtfm', severity: f.severity, rule: f.rule, file: f.file, line: f.line ?? 1, message: f.message });
    }
  }
  out.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));
  return out;
}

async function applyHttpMcpProbing(mcpReport, options) {
  const { root, global, configs, allowRemote, timeoutMs, force } = options;
  const configPaths = Array.isArray(configs) && configs.length > 0
    ? configs.map((p) => path.resolve(p))
    : (global ? discoverGlobalMcpConfigs() : discoverMcpConfigs(root));

  const httpToolMap = {};
  const extraFindings = [];
  for (const cfgPath of configPaths) {
    const parsed = parseMcpConfig(cfgPath);
    if (!parsed.ok) continue;
    for (const [srvName, cfg] of Object.entries(parsed.servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      const urlVal = typeof cfg.url === 'string' ? cfg.url.trim() : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
      if (!urlVal) continue;
      const res = await probeHttpMcpServer(srvName, cfg, { allowRemote, timeoutMs });
      if (res.ok) {
        httpToolMap[srvName] = res.tools;
      } else {
        extraFindings.push({
          rule: res.skipped ? 'MCP_PROBE_SKIPPED' : 'MCP_PROBE_ERROR',
          severity: res.skipped ? 'MEDIUM' : 'LOW',
          file: 'http-probe',
          line: 1,
          server: srvName,
          message: res.error,
        });
      }
    }
  }

  if (Object.keys(httpToolMap).length > 0) {
    const prevTools = force ? {} : (options.prevTools ?? {});
    const schemaRes = auditToolSchemas(httpToolMap, prevTools, 'http-probe');
    extraFindings.push(...schemaRes.findings);
    mcpReport.totalTokens = (mcpReport.totalTokens ?? 0) + schemaRes.totalTokens;
    mcpReport.topTools = [...(mcpReport.topTools ?? []), ...schemaRes.topTools]
      .sort((a, b) => b.tokens - a.tokens)
      .slice(0, 5);
  }

  if (extraFindings.length > 0) {
    mcpReport.findings = [...(mcpReport.findings ?? []), ...extraFindings];
    mcpReport.findings.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));
    const hasHigh = mcpReport.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    const hasMedLow = mcpReport.findings.some((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');
    mcpReport.exitCode = hasHigh ? 2 : (hasMedLow ? 1 : 0);
  }
  return mcpReport;
}

export async function runUnifiedCheck(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : (rawOptions.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const cachePath = rawOptions.cachePath
    ? path.resolve(rawOptions.cachePath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
      : path.join(root, '.agents', '.skill-issue-cache.json'));
  const skillsDir = rawOptions.skillsDir ? path.resolve(rawOptions.skillsDir) : undefined;
  const force = Boolean(rawOptions.force);
  const reports = {};

  if (!rawOptions.noSkills) {
    reports.trust = runScan({
      root,
      skillsDir,
      explicitSkillsDir: Boolean(skillsDir),
      global: Boolean(rawOptions.global),
      repoHooks: Boolean(rawOptions.repoHooks),
      diff: true,
      cachePath,
      force,
    });
  }

  if (!rawOptions.noTokens) {
    reports.tokens = runLint({
      root,
      skillsDir,
      explicitSkillsDir: Boolean(skillsDir),
      global: Boolean(rawOptions.global),
      strict: Boolean(rawOptions.strict),
      client: rawOptions.client,
      cachePath,
      force,
    });
  }

  if (!rawOptions.noRules) {
    reports.rules = runRulesAudit({
      root,
      strict: Boolean(rawOptions.strict),
      cachePath,
      force,
    });
  }

  if (!rawOptions.noMcp) {
    const mcpOpts = {
      root,
      configs: rawOptions.mcpConfigs,
      global: Boolean(rawOptions.global),
      probe: Boolean(rawOptions.probe),
      probeTimeoutMs: rawOptions.probeTimeoutMs ?? 4000,
      cachePath,
      force,
    };
    reports.mcp = rawOptions.probe ? await runAuditAsync(mcpOpts) : runAudit(mcpOpts);
    if (rawOptions.probeHttp) {
      await applyHttpMcpProbing(reports.mcp, {
        root,
        global: Boolean(rawOptions.global),
        configs: rawOptions.mcpConfigs,
        allowRemote: Boolean(rawOptions.probeRemote),
        timeoutMs: rawOptions.probeTimeoutMs ?? 4000,
        force,
      });
    }
  }

  if (!rawOptions.noRtfm && (rawOptions.checkRtfm || hasAnyManifest(root))) {
    reports.rtfm = runCheck({
      root,
      noGoDoc: true,
      cachePath,
      force,
    });
  }

  const findings = normalizeFindings(reports);
  let exitCode = 0;
  if (rawOptions.failOn) {
    const threshold = SEVERITY_ORDER[normalizeFailOn(rawOptions.failOn)];
    if (findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= threshold)) {
      exitCode = 2;
    }
  } else {
    for (const rep of Object.values(reports)) {
      if ((rep?.exitCode ?? 0) > exitCode) exitCode = rep.exitCode;
    }
  }

  const sarif = mergeSarifRuns([
    reports.trust ? formatTrustSarif(reports.trust) : null,
    reports.mcp ? formatMcpSarif(reports.mcp) : null,
    reports.rules ? formatRulesSarif(reports.rules) : null,
  ]);

  return {
    version: CLI_VERSION,
    root,
    generatedAt: new Date().toISOString(),
    reports,
    findings,
    sarif,
    exitCode,
  };
}

function formatUnifiedText(summary) {
  const lines = [];
  const label = summary.exitCode === 0 ? 'OK' : (summary.exitCode === 1 ? 'WARN' : 'RISK');
  lines.push(`${label}: skill-issue v${summary.version} unified check (${summary.findings.length} total findings)`);
  if (summary.reports.trust) lines.push(`- trust-issues: ${formatTrustReport(summary.reports.trust).split('\n')[0]}`);
  if (summary.reports.tokens) lines.push(`- token-diet:   ${formatTokenReport(summary.reports.tokens).split('\n')[0]}`);
  if (summary.reports.mcp) lines.push(`- mcp-diet:     ${formatMcpReport(summary.reports.mcp).split('\n')[0]}`);
  if (summary.reports.rules) lines.push(`- rules-diet:   ${formatRulesReport(summary.reports.rules).split('\n')[0]}`);
  if (summary.reports.rtfm) lines.push(`- rtfm:         ${formatRtfmReport(summary.reports.rtfm).split('\n')[0]}`);
  return lines.join('\n');
}

export function renderStepSummary(summary) {
  const badge = summary.exitCode === 0 ? 'PASS' : (summary.exitCode === 1 ? 'WARN' : 'RISK');
  const trust = summary.reports?.trust ?? null;
  const tokens = summary.reports?.tokens ?? null;
  const mcp = summary.reports?.mcp ?? null;
  const rules = summary.reports?.rules ?? null;
  const rtfm = summary.reports?.rtfm ?? null;

  const lines = [
    `## skill-issue v${summary.version} Audit — **${badge}**`,
    '',
    '| Check | Status | Details |',
    '|---|---|---|',
  ];
  if (trust) {
    lines.push(`| \`trust-issues\` | ${trust.exitCode === 0 ? 'PASS' : (trust.exitCode === 1 ? 'WARN' : 'RISK')} | ${trust.totalSkills} skills, ${trust.flagged?.length ?? 0} flagged |`);
  }
  if (tokens) {
    const pct = tokens.tokenTax?.ceilingPercent ?? 0;
    lines.push(`| \`token-diet\` | ${tokens.exitCode === 0 ? 'PASS' : (tokens.exitCode === 1 ? 'WARN' : 'RISK')} | ~${tokens.tokenTax?.totalMetadataTokens ?? 0} tok (${pct}% ceiling), ${tokens.errors?.length ?? 0} errors, ${tokens.warnings?.length ?? 0} warnings |`);
  }
  if (mcp) {
    lines.push(`| \`mcp-diet\` | ${mcp.exitCode === 0 ? 'PASS' : (mcp.exitCode === 1 ? 'WARN' : 'RISK')} | ${mcp.serverCount ?? 0} servers, ${mcp.findings?.length ?? 0} findings |`);
  }
  if (rules) {
    lines.push(`| \`rules-diet\` | ${rules.exitCode === 0 ? 'PASS' : (rules.exitCode === 1 ? 'WARN' : 'RISK')} | ${rules.fileCount ?? 0} files, ~${rules.totalTokens ?? 0} tok, ${rules.findings?.length ?? 0} findings |`);
  }
  if (rtfm) {
    lines.push(`| \`rtfm\` | ${rtfm.exitCode === 0 ? 'PASS' : (rtfm.exitCode === 1 ? 'WARN' : 'RISK')} | ${rtfm.manifestCount ?? 0} manifests, ${rtfm.findings?.length ?? 0} drift findings |`);
  }

  const scorecards = trust?.scorecards ?? [];
  if (scorecards.length > 0) {
    lines.push('', '### Skills Trust Scorecard', '', '| Skill | Grade | Score |', '|---|---|---|');
    for (const sc of scorecards) {
      lines.push(`| \`${sc.name}\` | **${sc.grade}** | ${sc.score}/100 |`);
    }
  }

  const allFindings = Array.isArray(summary.findings) ? summary.findings : [];
  if (allFindings.length > 0) {
    const shown = allFindings.slice(0, 25);
    lines.push('', `### Top Findings (${shown.length}/${allFindings.length})`, '', '| Severity | Tool | Rule | Location | Message |', '|---|---|---|---|---|');
    for (const f of shown) {
      const loc = `${f.file ?? ''}${f.line ? `:${f.line}` : ''}`;
      const msg = String(f.message ?? '').replaceAll('|', '\\|').replace(/\r?\n/g, ' ');
      lines.push(`| **${f.severity}** | \`${f.tool}\` | \`${f.rule}\` | \`${loc}\` | ${msg} |`);
    }
  }

  return `${lines.join('\n')}\n`;
}

async function runSubcommand(subcommand, rest) {
  if (subcommand === 'trust') {
    const opts = parseTrustArgs(rest);
    const report = runScan(opts);
    console.log(formatTrustReport(report, { json: opts.json, sarif: opts.sarif }));
    return report.exitCode;
  }
  if (subcommand === 'tokens') {
    const opts = parseTokenArgs(rest);
    const report = runLint(opts);
    console.log(formatTokenReport(report, { json: opts.json, verbose: opts.verbose, planDiet: opts.planDiet }));
    return report.exitCode;
  }
  if (subcommand === 'rtfm') {
    const opts = parseRtfmArgs(rest);
    const report = runCheck(opts);
    console.log(formatRtfmReport(report, { json: opts.json }));
    return report.exitCode;
  }
  if (subcommand === 'rules') {
    const opts = parseRulesArgs(rest);
    const report = runRulesAudit(opts);
    console.log(formatRulesReport(report, { json: opts.json, sarif: opts.sarif }));
    return report.exitCode;
  }
  if (subcommand === 'mcp') {
    const probeHttp = rest.includes('--probe-http');
    const probeRemote = rest.includes('--probe-remote');
    const filtered = rest.filter((a) => a !== '--probe-http' && a !== '--probe-remote');
    const opts = parseMcpArgs(filtered);
    const report = opts.probe ? await runAuditAsync(opts) : runAudit(opts);
    if (probeHttp) {
      await applyHttpMcpProbing(report, {
        root: opts.root,
        global: opts.global,
        configs: opts.configs,
        allowRemote: probeRemote,
        timeoutMs: opts.probeTimeoutMs,
        force: opts.force,
      });
    }
    console.log(formatMcpReport(report, { json: opts.json, sarif: opts.sarif }));
    return report.exitCode;
  }
  return 2;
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
      const opts = parseCliArgs(process.argv.slice(2));
      if (opts.help) {
        console.log(HELP_TEXT);
        process.exit(0);
      }
      if (opts.subcommand !== 'check') {
        const code = await runSubcommand(opts.subcommand, opts.rest);
        process.exit(code);
      }

      const summary = await runUnifiedCheck(opts);
      const html = opts.html ? renderHtmlReport(summary) : null;

      if (opts.sarifFile) {
        fs.mkdirSync(path.dirname(opts.sarifFile), { recursive: true });
        fs.writeFileSync(opts.sarifFile, `${summary.sarif}\n`, 'utf8');
      }
      if (opts.htmlFile && html !== null) {
        fs.mkdirSync(path.dirname(opts.htmlFile), { recursive: true });
        fs.writeFileSync(opts.htmlFile, html, 'utf8');
      }
      if (opts.summaryFile) {
        fs.mkdirSync(path.dirname(opts.summaryFile), { recursive: true });
        fs.appendFileSync(opts.summaryFile, renderStepSummary(summary), 'utf8');
      }

      if (opts.sarif && !opts.sarifFile) {
        console.log(summary.sarif);
      } else if (opts.html && !opts.htmlFile && html !== null) {
        console.log(html);
      } else if (opts.json) {
        console.log(JSON.stringify({
          version: summary.version,
          root: summary.root,
          generatedAt: summary.generatedAt,
          exitCode: summary.exitCode,
          findings: summary.findings,
          reports: summary.reports,
        }, null, 2));
      } else {
        console.log(formatUnifiedText(summary));
      }

      process.exit(summary.exitCode);
    } catch (err) {
      console.error(`ERROR: ${err.message}`);
      process.exit(2);
    }
  })();
}
