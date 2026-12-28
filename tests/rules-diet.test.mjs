import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, after } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  RULES_VERSION,
  checkDeadReferences,
  detectDuplicateRuleFiles,
  suggestClosestPaths,
  runRulesAudit,
  formatReport,
} from '../skills/rules-diet/scripts/lint-rules.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const FIXTURE_ROOT = path.join(REPO_ROOT, 'tests', 'fixtures', 'rules-workspace');

const tempDirs = [];
function makeTempDir(prefix = 'skill-issue-rd-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) copyDir(srcPath, destPath);
    else if (entry.isFile()) fs.copyFileSync(srcPath, destPath);
  }
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('rules-diet', () => {
  it('verifies clean repo rules, caches result, and preserves other cache namespaces', () => {
    const root = makeTempDir();
    copyDir(path.join(FIXTURE_ROOT, 'clean-repo'), root);
    const cachePath = path.join(root, '.agents', '.skill-issue-cache.json');
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify({ schemaVersion: 1, mcpDiet: { rulesVersion: '1.1.0' } }), 'utf8');

    const first = runRulesAudit({ root, cachePath });
    assert.equal(first.exitCode, 0, formatReport(first));
    assert.equal(first.fileCount, 1);

    const second = runRulesAudit({ root, cachePath });
    assert.equal(second.exitCode, 0);
    assert.equal(second.skipped, true);
    assert.equal(formatReport(second), 'OK: 1 rule files verified (0 changed, 0 scanned).');

    const cacheObj = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    assert.equal(cacheObj.mcpDiet.rulesVersion, '1.1.0');
    assert.equal(cacheObj.rulesDiet.rulesVersion, RULES_VERSION);
  });

  it('detects dead refs, missing scripts, contradictions, prompt injection, exfil, zero-width, and hidden comments', () => {
    const root = makeTempDir();
    copyDir(path.join(FIXTURE_ROOT, 'messy-repo'), root);

    const report = runRulesAudit({ root, force: true });
    assert.equal(report.exitCode, 2, formatReport(report));
    const rules = new Set(report.findings.map((f) => f.rule));
    assert.ok(rules.has('DEAD_FILE_REF'));
    assert.ok(rules.has('DEAD_SCRIPT_REF'));
    assert.ok(rules.has('CONFLICTING_DIRECTIVES'));
    assert.ok(rules.has('RULES_ZERO_WIDTH_UNICODE'));
    assert.ok(rules.has('RULES_PROMPT_INJECTION'));
    assert.ok(rules.has('RULES_EXFIL_INSTRUCTION'));
    assert.ok(rules.has('RULES_HIDDEN_HTML_COMMENT'));

    const sarif = JSON.parse(formatReport(report, { sarif: true }));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'rules-diet');
    assert.ok(sarif.runs[0].results.length > 0);
  });

  it('detects duplicate rule files, file bloat, and skips negated/placeholder paths', () => {
    const root = makeTempDir();
    const body = Array.from({ length: 12 }, (_, i) => `- Rule ${i}: write clear modular code with explicit checks.`).join('\n');
    const dupFindings = detectDuplicateRuleFiles([
      { relPath: 'AGENTS.md', content: body },
      { relPath: 'CLAUDE.md', content: body },
    ]);
    assert.equal(dupFindings.length, 1);
    assert.equal(dupFindings[0].rule, 'DUPLICATE_RULES');

    const bloatBody = Array.from({ length: 320 }, (_, i) => `- Guideline ${i}: document invariants cleanly.`).join('\n');
    fs.writeFileSync(path.join(root, 'AGENTS.md'), bloatBody, 'utf8');
    const bloatReport = runRulesAudit({ root, force: true });
    assert.equal(bloatReport.exitCode, 1);
    assert.ok(bloatReport.findings.some((f) => f.rule === 'RULES_FILE_BLOAT'));

    const negFindings = checkDeadReferences(
      'Never import `../../lib/missing.mjs` or `skills/<name>/SKILL.md`.\nFor example `foo/bar.ts`.\n',
      'AGENTS.md',
      root,
      { exists: false, scripts: new Set() }
    );
    assert.equal(negFindings.length, 0);
  });

  it('dogfoods skill-issue repository AGENTS.md cleanly with exit code 0', () => {
    const cachePath = path.join(makeTempDir(), 'cache.json');
    const report = runRulesAudit({ root: REPO_ROOT, cachePath, force: true });
    assert.equal(report.exitCode, 0, formatReport(report));
    assert.equal(report.fileCount, 1);
  });

  it('suggests closest moved/typo paths on DEAD_FILE_REF and enforces --fail-on threshold', () => {
    const root = makeTempDir();
    fs.mkdirSync(path.join(root, 'src', 'core'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'core', 'runner.mjs'), 'export const ok = true;\n', 'utf8');
    fs.writeFileSync(path.join(root, 'AGENTS.md'), 'Main entry is `src/runner.mjs` and `src/core/runer.mjs`.\n', 'utf8');

    const direct = suggestClosestPaths('src/runner.mjs', ['src/core/runner.mjs', 'README.md']);
    assert.deepEqual(direct, ['src/core/runner.mjs']);

    const report = runRulesAudit({ root, force: true });
    assert.equal(report.exitCode, 1);
    assert.ok(report.findings.some((f) => f.rule === 'DEAD_FILE_REF' && f.message.includes('did you mean: src/core/runner.mjs?')));

    assert.equal(runRulesAudit({ root, failOn: 'HIGH', force: true }).exitCode, 0);
    assert.equal(runRulesAudit({ root, failOn: 'MEDIUM', force: true }).exitCode, 2);
  });

  it('validates .mdc/instructions.md globs, alwaysApply bloat, Makefile targets, Python refs, and repo policy', () => {
    const root = makeTempDir();
    fs.mkdirSync(path.join(root, '.cursor', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(root, '.github', 'instructions'), { recursive: true });
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'app.ts'), 'export const a = 1;\n', 'utf8');
    fs.writeFileSync(path.join(root, 'Makefile'), 'build:\n\techo build\n', 'utf8');

    const longBody = Array.from({ length: 130 }, (_, i) => `- Rule ${i}: keep modules explicit.`).join('\n');
    fs.writeFileSync(
      path.join(root, '.cursor', 'rules', 'frontend.mdc'),
      `---\ndescription: Frontend rules\nglobs: ["src/**/*.tsx", "src/*.ts"]\nalwaysApply: true\n---\n${longBody}\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, '.github', 'instructions', 'py.instructions.md'),
      '---\napplyTo: "backend/**/*.py"\n---\nUse python helpers.\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'AGENTS.md'),
      '```bash\nmake build\nmake missing-target\npython scripts/missing.py\n```\n',
      'utf8'
    );

    const rep = runRulesAudit({ root, force: true });
    assert.equal(rep.exitCode, 1, formatReport(rep));
    const deadGlobs = rep.findings.filter((f) => f.rule === 'DEAD_RULE_GLOB');
    assert.equal(deadGlobs.length, 2); // src/**/*.tsx and backend/**/*.py (src/*.ts matches!)
    assert.ok(rep.findings.some((f) => f.rule === 'ALWAYS_APPLY_BLOAT'));
    assert.ok(rep.findings.some((f) => f.rule === 'DEAD_SCRIPT_REF' && f.message.includes('missing-target')));
    assert.ok(!rep.findings.some((f) => f.rule === 'DEAD_SCRIPT_REF' && f.message.includes('"build"')));
    assert.ok(rep.findings.some((f) => f.rule === 'DEAD_FILE_REF' && f.message.includes('scripts/missing.py')));

    // Policy ignoreRules suppresses specified rule
    fs.mkdirSync(path.join(root, '.agents'), { recursive: true });
    fs.writeFileSync(
      path.join(root, '.agents', 'skill-issue.config.json'),
      JSON.stringify({ ignoreRules: ['ALWAYS_APPLY_BLOAT', 'DEAD_RULE_GLOB'] }),
      'utf8'
    );
    const suppressed = runRulesAudit({ root, force: true });
    assert.ok(!suppressed.findings.some((f) => f.rule === 'ALWAYS_APPLY_BLOAT' || f.rule === 'DEAD_RULE_GLOB'));
  });
});
