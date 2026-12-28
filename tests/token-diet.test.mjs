import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, after } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  parseFrontmatter,
  estimateTokens,
  tokenizeForTrigger,
  computePairwiseCollisions,
  scorePromptAgainstSkills,
  planSkillDiet,
  runEvalSuite,
  runLint,
  formatReport,
} from '../skills/token-diet/scripts/lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const FIXTURES_DIR = path.join(REPO_ROOT, 'tests', 'fixtures');

const tempDirs = [];
function makeTempDir(prefix = 'skill-issue-td-') {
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

describe('token-diet', () => {
  it('validates a clean skill and hits cache on the second run', () => {
    const root = makeTempDir();
    copyDir(path.join(FIXTURES_DIR, 'clean-skill'), path.join(root, '.agents', 'skills', 'clean-skill'));

    const first = runLint({ root });
    assert.equal(first.exitCode, 0);
    assert.equal(first.errors.length, 0);
    assert.equal(first.warnings.length, 0);
    assert.equal(first.skipped, false);

    const second = runLint({ root });
    assert.equal(second.exitCode, 0);
    assert.equal(second.skipped, true);
    assert.equal(second.scannedCount, 0);
    assert.equal(formatReport(second), 'OK: 1 skills verified (0 changed, 0 scanned).');
  });

  it('reports line-numbered YAML diagnostics on malformed frontmatter without throwing', () => {
    const root = makeTempDir();
    copyDir(path.join(FIXTURES_DIR, 'broken-yaml-skill'), path.join(root, '.agents', 'skills', 'broken-yaml-skill'));

    const report = runLint({ root });
    assert.equal(report.exitCode, 2);
    assert.ok(report.errors.some((e) => e.rule === 'YAML_SYNTAX' && e.line >= 2));

    const parsed = parseFrontmatter('name: missing-delim\ndescription: oops\n');
    assert.equal(parsed.ok, false);
    assert.match(parsed.diagnostics[0].message, /opening YAML/i);
  });

  it('flags folder/name mismatches as errors', () => {
    const root = makeTempDir();
    const skillDir = path.join(root, '.agents', 'skills', 'folder-a');
    fs.mkdirSync(skillDir, { recursive: true });
    fs.writeFileSync(
      path.join(skillDir, 'SKILL.md'),
      [
        '---',
        'name: folder-b',
        'description: Formats SQL queries cleanly. Use ONLY when reformatting SQL scripts. Do NOT use when auditing security.',
        '---',
        '',
        '# SQL Formatter',
      ].join('\n'),
      'utf8'
    );

    const report = runLint({ root });
    assert.equal(report.exitCode, 2);
    assert.ok(report.errors.some((e) => e.rule === 'NAME_MISMATCH'));
  });

  it('flags bloated body, missing boundaries, and colliding descriptions', () => {
    const root = makeTempDir();
    copyDir(path.join(FIXTURES_DIR, 'bloated-skill'), path.join(root, '.agents', 'skills', 'bloated-skill'));
    copyDir(path.join(FIXTURES_DIR, 'colliding-skill'), path.join(root, '.agents', 'skills', 'colliding-skill'));

    const report = runLint({ root });
    assert.equal(report.exitCode, 1);
    const rules = new Set(report.warnings.map((w) => w.rule));
    assert.ok(rules.has('BODY_TOO_LONG'));
    assert.ok(rules.has('MISSING_POSITIVE_BOUNDARY'));
    assert.ok(!rules.has('MISSING_NEGATIVE_BOUNDARY'));
    assert.equal(report.missingNegativeBoundaryCount, 2);
    assert.ok(rules.has('TRIGGER_COLLISION'));
    assert.ok(report.collisions.length === 1);
    assert.ok(report.collisions[0].similarity >= 0.35);
    assert.ok(report.collisions[0].sharedTerms.includes('debug'));

    const strictReport = runLint({ root, strict: true, force: true });
    assert.ok(strictReport.warnings.some((w) => w.rule === 'MISSING_NEGATIVE_BOUNDARY'));

    const singleReport = runLint({
      root,
      targetPath: path.join(root, '.agents', 'skills', 'bloated-skill', 'SKILL.md'),
    });
    assert.ok(singleReport.warnings.some((w) => w.rule === 'MISSING_NEGATIVE_BOUNDARY'));
  });

  it('warns when combined startup metadata exceeds token budget', () => {
    const root = makeTempDir();
    const skillsDir = path.join(root, '.agents', 'skills');
    const filler = 'domain specific workflow instruction pattern '.repeat(12); // ~540 chars
    for (let i = 1; i <= 20; i++) {
      const name = `budget-skill-${i}`;
      const dir = path.join(skillsDir, name);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'SKILL.md'),
        [
          '---',
          `name: ${name}`,
          `description: Unique capability alpha${i} beta${i} ${filler} Use ONLY when running alpha${i} tasks. Do NOT use when running unrelated work.`,
          '---',
          '',
          `# ${name}`,
        ].join('\n'),
        'utf8'
      );
    }

    assert.ok(estimateTokens('hello world') >= 2);
    const report = runLint({ root });
    assert.equal(report.exitCode, 1);
    assert.ok(report.warnings.some((w) => w.rule === 'STARTUP_TOKEN_BUDGET'));
  });

  it('dry-run --test-prompt ranks matching skill first and suppresses negated skills', () => {
    const report = runLint({
      root: REPO_ROOT,
      skillsDir: path.join(REPO_ROOT, 'skills'),
      testPrompt: 'security audit my installed skills and verify lockfile hashes',
      force: true,
    });
    assert.equal(report.errors.length, 0);
    assert.ok(report.promptResults.length === 5);
    assert.equal(report.promptResults[0].name, 'trust-issues');
    assert.equal(report.promptResults[0].verdict, 'LIKELY_TRIGGER');

    const suppressed = scorePromptAgainstSkills('lint SKILL.md frontmatter and token budget', [
      {
        name: 'trust-issues',
        description: 'Audits skills for tampering. Use ONLY when auditing security. Do NOT use when linting SKILL.md frontmatter or token budgets.',
      },
      {
        name: 'token-diet',
        description: 'Validates SKILL.md frontmatter and token budgets. Use ONLY when linting SKILL.md frontmatter or token budgets. Do NOT use when auditing security.',
      },
    ]);
    assert.equal(suppressed[0].name, 'token-diet');
    assert.equal(suppressed[0].verdict, 'LIKELY_TRIGGER');
    const trustRes = suppressed.find((r) => r.name === 'trust-issues');
    assert.equal(trustRes.verdict, 'SUPPRESSED');
  });

  it('handles multiline YAML blocks and preserves zero collisions across skill-issue itself', () => {
    const parsed = parseFrontmatter([
      '---',
      'name: multi-line',
      'description: >',
      '  First line of description.',
      '  Second line continues here.',
      'metadata:',
      '  owner: platform',
      '---',
      'Body text',
    ].join('\n'));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.data.description, 'First line of description. Second line continues here.');
    assert.equal(parsed.data.metadata.owner, 'platform');

    const selfReport = runLint({
      root: makeTempDir(),
      skillsDir: path.join(REPO_ROOT, 'skills'),
      strict: true,
      force: true,
    });
    assert.equal(selfReport.exitCode, 0, formatReport(selfReport));
    assert.equal(selfReport.collisions.length, 0);
  });

  it('supports plain multiline YAML, compatibility limit, broader triggers, CJK punctuation, and shadowing overlap', () => {
    const plainMulti = parseFrontmatter([
      '---',
      'name: plain-wrap',
      'description: First plain line wrapped',
      '  onto a second indented line.',
      '---',
      'Body',
    ].join('\n'));
    assert.equal(plainMulti.ok, true);
    assert.equal(plainMulti.data.description, 'First plain line wrapped onto a second indented line.');

    const compatRoot = makeTempDir();
    const compatDir = path.join(compatRoot, '.agents', 'skills', 'compat-skill');
    fs.mkdirSync(compatDir, { recursive: true });
    fs.writeFileSync(
      path.join(compatDir, 'SKILL.md'),
      [
        '---',
        'name: compat-skill',
        'description: "Handles database migration verification. Triggers on: schema diff, migration rollback."',
        `compatibility: ${'x'.repeat(505)}`,
        '---',
        '# Compat',
      ].join('\n'),
      'utf8'
    );
    const compatReport = runLint({ root: compatRoot });
    assert.equal(compatReport.exitCode, 2);
    assert.ok(compatReport.errors.some((e) => e.rule === 'COMPATIBILITY_TOO_LONG'));
    assert.ok(!compatReport.warnings.some((w) => w.rule === 'MISSING_POSITIVE_BOUNDARY'));

    const cjk = tokenizeForTrigger('Rust代码审查，性能优化、内存安全：零成本抽象');
    assert.ok(cjk.unigramSet.has('性能优化'));
    assert.ok(cjk.unigramSet.has('内存安全'));
    assert.ok(cjk.unigramSet.has('零成本抽象'));

    const shadow = computePairwiseCollisions([
      {
        name: 'short-skill',
        description: 'Audits kubernetes manifest security policies.',
      },
      {
        name: 'mega-skill',
        description: 'Comprehensive platform toolkit that audits kubernetes manifest security policies alongside terraform drift, helm chart linting, container image signing, ingress routing checks, network observability, deployment rollbacks, cluster upgrades, autoscaling tuning, and cost reporting workflows.',
      },
    ]);
    assert.equal(shadow.length, 1);
    assert.equal(shadow[0].kind, 'shadowing');
    assert.ok(shadow[0].containment >= 0.75);
  });

  it('reports top 5 startup token offenders on budget warnings and --verbose, plus duplicate names across global dirs', () => {
    const root = makeTempDir();
    const skillsDir = path.join(root, '.agents', 'skills');
    for (let i = 1; i <= 20; i++) {
      const name = `heavy-skill-${i}`;
      const dir = path.join(skillsDir, name);
      fs.mkdirSync(dir, { recursive: true });
      const uniq = `scope${i}a scope${i}b scope${i}c scope${i}d scope${i}e `.repeat(13); // ~650 chars
      const extra = i === 20 ? ' EXTRA'.repeat(30) : (i === 19 ? ' EXTRA'.repeat(15) : '');
      fs.writeFileSync(
        path.join(dir, 'SKILL.md'),
        `---\nname: ${name}\ndescription: "Skill ${i} ${uniq}${extra} Use ONLY when running heavy${i}. Do NOT use when doing other tasks."\n---\n# ${name}\n`,
        'utf8'
      );
    }

    const report = runLint({ root });
    assert.equal(report.exitCode, 1);
    assert.equal(report.tokenTax.topOffenders.length, 5);
    assert.equal(report.tokenTax.topOffenders[0].name, 'heavy-skill-20');
    assert.equal(report.tokenTax.topOffenders[1].name, 'heavy-skill-19');
    assert.ok(report.tokenTax.ceilingPercent > 0);
    const md = formatReport(report);
    assert.match(md, /Top startup metadata consumers:/);
    assert.match(md, /heavy-skill-20/);
    assert.match(md, /% of 15000-char ceiling/);

    const verboseClean = runLint({
      root: makeTempDir(),
      skillsDir: path.join(REPO_ROOT, 'skills'),
      verbose: true,
      force: true,
    });
    assert.equal(verboseClean.exitCode, 0);
    assert.match(formatReport(verboseClean), /Top startup metadata consumers:/);

    const gBase = makeTempDir();
    const dirA = path.join(gBase, 'a');
    const dirB = path.join(gBase, 'b');
    copyDir(path.join(FIXTURES_DIR, 'clean-skill'), path.join(dirA, 'clean-skill'));
    copyDir(path.join(FIXTURES_DIR, 'clean-skill'), path.join(dirB, 'clean-skill'));
    const dupReport = runLint({ root: makeTempDir(), global: true, globalDirs: [dirA, dirB, dirA] });
    assert.ok(dupReport.warnings.some((w) => w.rule === 'DUPLICATE_SKILL_NAME'));
    assert.equal(dupReport.totalSkills, 2);
  });

  it('generates --plan-diet blueprints, runs --eval-suite regressions, enforces --client ceilings, and uses TF-IDF', () => {
    // 1. --plan-diet blueprint on a multi-section bloated skill
    const dietRoot = makeTempDir();
    const dietSkill = path.join(dietRoot, '.agents', 'skills', 'huge-guide');
    fs.mkdirSync(dietSkill, { recursive: true });
    const bigSection = (title, n) => `## ${title}\n${Array.from({ length: n }, (_, i) => `- Detail ${i}: verbose documentation row for ${title}.`).join('\n')}\n`;
    fs.writeFileSync(
      path.join(dietSkill, 'SKILL.md'),
      [
        '---',
        'name: huge-guide',
        'description: Explains giant workflows. Use ONLY when consulting huge guides. Do NOT use when auditing security.',
        '---',
        '',
        '# Huge Guide',
        '## Workflow',
        '1. Read the summary.',
        bigSection('API Reference', 260),
        bigSection('Examples', 260),
      ].join('\n'),
      'utf8'
    );
    const dietReport = runLint({ root: dietRoot, planDiet: true, force: true });
    assert.equal(dietReport.dietPlans.length, 1);
    assert.ok(dietReport.dietPlans[0].moves.length >= 1);
    assert.ok(dietReport.dietPlans[0].percentSaved > 50);
    assert.match(formatReport(dietReport), /references\/api-reference\.md/);
    assert.ok(planSkillDiet({ body: '# Hi\n', bodyStartLine: 1 }, 'SKILL.md', estimateTokens).moves.length === 0);

    // 2. --eval-suite pass & fail (all 5 skills)
    const suiteFile = path.join(dietRoot, 'eval.json');
    fs.writeFileSync(suiteFile, JSON.stringify([
      { prompt: 'security audit my installed skills and lockfile hash', expect: 'trust-issues', forbid: ['token-diet'] },
      { prompt: 'lint SKILL.md YAML frontmatter token budget', expect: 'token-diet' },
      { prompt: 'check package.json dependency drift TypeScript exports', expect: 'rtfm' },
      { prompt: 'audit MCP server config and tool schema poisoning', expect: 'mcp-diet' },
      { prompt: 'verify AGENTS.md and CLAUDE.md repository rule files for stale references', expect: 'rules-diet' },
    ]), 'utf8');
    const passSuite = runLint({ root: makeTempDir(), skillsDir: path.join(REPO_ROOT, 'skills'), evalSuite: suiteFile, force: true });
    assert.equal(passSuite.exitCode, 0, formatReport(passSuite));
    assert.equal(passSuite.evalResults.passed, 5);

    const failSuiteFile = path.join(dietRoot, 'eval-fail.json');
    fs.writeFileSync(failSuiteFile, JSON.stringify([
      { prompt: 'security audit my installed skills', expect: 'rtfm' },
    ]), 'utf8');
    const failSuite = runLint({ root: makeTempDir(), skillsDir: path.join(REPO_ROOT, 'skills'), evalSuite: failSuiteFile, force: true });
    assert.equal(failSuite.exitCode, 2);
    assert.equal(failSuite.evalResults.failed, 1);

    // 3. --client cursor tighter 12,000-char ceiling
    const clientRoot = makeTempDir();
    const csDir = path.join(clientRoot, '.agents', 'skills');
    for (let i = 1; i <= 20; i++) {
      const d = path.join(csDir, `cursor-skill-${i}`);
      fs.mkdirSync(d, { recursive: true });
      const uniq = `cscope${i}a cscope${i}b cscope${i}c cscope${i}d `.repeat(18);
      fs.writeFileSync(path.join(d, 'SKILL.md'), `---\nname: cursor-skill-${i}\ndescription: "C${i} ${uniq} Use ONLY when c${i}. Do NOT use otherwise."\n---\n# C${i}\n`, 'utf8');
    }
    const cursorRep = runLint({ root: clientRoot, client: 'cursor', force: true });
    assert.equal(cursorRep.tokenTax.client, 'cursor');
    assert.equal(cursorRep.tokenTax.ceilingChars, 12000);
    assert.ok(cursorRep.tokenTax.truncatedSkills.length > 0);

    // 4. TF-IDF down-weights shared ecosystem keyword across 6 distinct skills
    const ecoSkills = [
      { name: 'rust-async', description: 'Rust ecosystem async tokio futures channels streams runtime patterns.' },
      { name: 'rust-cli', description: 'Rust ecosystem clap terminal argument subcommand parser tui colors.' },
      { name: 'rust-web', description: 'Rust ecosystem axum tower hyper middleware router websocket handlers.' },
      { name: 'rust-embed', description: 'Rust ecosystem microcontroller cortex gpio spi uart firmware baremetal.' },
      { name: 'rust-crypto', description: 'Rust ecosystem encryption hashing cipher signing tls certificates.' },
      { name: 'rust-sql', description: 'Rust ecosystem postgres sqlite migration query pool transactions.' },
    ];
    assert.equal(computePairwiseCollisions(ecoSkills).length, 0);
  });

  it('discovers nested namespace skills one level deep (e.g., .system/<skill>)', () => {
    const root = makeTempDir();
    const nested = path.join(root, '.agents', 'skills', '.system', 'nested-tool');
    fs.mkdirSync(nested, { recursive: true });
    fs.writeFileSync(
      path.join(nested, 'SKILL.md'),
      [
        '---',
        'name: nested-tool',
        'description: Formats YAML files cleanly. Use ONLY when formatting YAML configs. Do NOT use when auditing security.',
        '---',
        '# Nested Tool',
      ].join('\n'),
      'utf8'
    );

    const report = runLint({ root, strict: true, force: true });
    assert.equal(report.exitCode, 0, formatReport(report));
    assert.equal(report.totalSkills, 1);
  });

  it('tracks runner-up margin and fragileCount in runEvalSuite and honors policy client budget', () => {
    const closeSkills = [
      { name: 'alpha-tool', description: 'Formats markdown tables cleanly. Use ONLY when formatting markdown tables.' },
      { name: 'beta-tool', description: 'Formats markdown lists cleanly. Use ONLY when formatting markdown lists.' },
    ];
    const res = runEvalSuite(
      [{ prompt: 'format markdown tables and lists', expect: 'alpha-tool' }],
      closeSkills,
      scorePromptAgainstSkills,
      { minMargin: 0.5 }
    );
    assert.equal(res.passed, 1);
    assert.equal(res.fragileCount, 1);
    assert.equal(res.results[0].fragile, true);
    assert.equal(res.results[0].runnerUp, 'beta-tool');
    const wide = runEvalSuite(
      [{ prompt: 'format markdown tables and lists', expect: 'alpha-tool' }],
      closeSkills,
      scorePromptAgainstSkills,
      { minMargin: 0.25 }
    );
    assert.equal(wide.fragileCount, 0);

    const root = makeTempDir();
    fs.mkdirSync(path.join(root, '.agents', 'skills', 'clean-one'), { recursive: true });
    fs.writeFileSync(
      path.join(root, '.agents', 'skills', 'clean-one', 'SKILL.md'),
      '---\nname: clean-one\ndescription: Audits SQL schemas. Use ONLY when auditing SQL schemas. Do NOT use otherwise.\n---\n# SQL\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, '.agents', 'skill-issue.config.json'),
      JSON.stringify({ budgets: { client: 'cursor' } }),
      'utf8'
    );
    const rep = runLint({ root, force: true });
    assert.equal(rep.tokenTax.client, 'cursor');
  });
});
