import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, after } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  extractDtsExports,
  extractExportsDetailed,
  parseGoMod,
  parseRequirementsTxt,
  parsePyprojectToml,
  parsePythonImports,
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
  suggestExports,
  discoverPythonVenv,
  inspectPythonVenv,
  runCheck,
  formatReport,
} from '../skills/rtfm/scripts/check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DRIFTED_FIXTURE = path.join(REPO_ROOT, 'tests', 'fixtures', 'drifted-project');

const tempDirs = [];
function makeTempDir(prefix = 'skill-issue-rtfm-') {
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

function materializeDriftedProject() {
  const root = makeTempDir();
  copyDir(DRIFTED_FIXTURE, root);
  // Materialize node_modules and .venv strictly inside the temp dir (never in repo)
  fs.renameSync(path.join(root, 'mock_modules'), path.join(root, 'node_modules'));
  fs.renameSync(path.join(root, 'mock_venv'), path.join(root, '.venv'));
  return root;
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('rtfm', () => {
  it('hashes manifests, skips unchanged clean runs, and rescans on manifest change', () => {
    const root = materializeDriftedProject();

    const first = runCheck({ root, noGoDoc: true });
    assert.equal(first.exitCode, 0);
    assert.equal(first.manifestCount, 6);
    assert.equal(first.skipped, false);
    const acme = first.realitySheet.node.find((p) => p.name === 'acme-sdk');
    assert.equal(acme.installed, '2.1.0');
    assert.ok(acme.symbols.includes('createClient'));
    assert.ok(acme.symbols.includes('helperA'));
    assert.ok(acme.symbols.includes('renamedB'));
    assert.ok(!acme.symbols.includes('legacyConnect'));

    const second = runCheck({ root, noGoDoc: true });
    assert.equal(second.exitCode, 0);
    assert.equal(second.skipped, true);
    assert.equal(formatReport(second), 'OK: 6 manifests verified (0 changed, 0 scanned).');

    const pkgPath = path.join(root, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    pkg.dependencies['acme-sdk'] = '^2.1.0';
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2), 'utf8');

    const third = runCheck({ root, noGoDoc: true });
    assert.equal(third.skipped, false);
    assert.equal(third.exitCode, 0);
  });

  it('extracts .d.ts re-exports and flags missing symbols and subpaths in drifted source files', () => {
    const root = materializeDriftedProject();
    const dtsExports = extractDtsExports(path.join(root, 'node_modules', 'acme-sdk', 'index.d.ts'));
    assert.ok(dtsExports.has('createClient'));
    assert.ok(dtsExports.has('ClientOptions'));
    assert.ok(dtsExports.has('SDK_VERSION'));
    assert.ok(dtsExports.has('helperA'));
    assert.ok(dtsExports.has('renamedB'));
    assert.ok(!dtsExports.has('helperB'));

    const report = runCheck({
      root,
      files: [path.join(root, 'src', 'app.ts')],
      noGoDoc: true,
    });
    assert.equal(report.exitCode, 2);
    assert.ok(report.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.line === 1 && f.message.includes('legacyConnect')));
    assert.ok(report.findings.some((f) => f.rule === 'MISSING_SUBPATH_EXPORT' && f.line === 2 && f.message.includes('./subpath')));
    assert.ok(!report.findings.some((f) => f.message.includes('Symbol "createClient"')));
    assert.ok(!report.findings.some((f) => f.message.includes('Symbol "formatDate"')));
  });

  it('parses go.mod direct and indirect dependencies with --no-go-doc', () => {
    const parsed = parseGoMod(path.join(DRIFTED_FIXTURE, 'go.mod'));
    assert.equal(parsed.exists, true);
    assert.equal(parsed.module, 'example.com/demo');
    assert.equal(parsed.goVersion, '1.22');
    assert.equal(parsed.requires.length, 2);
    assert.deepEqual(parsed.requires[0], { module: 'github.com/gin-gonic/gin', version: 'v1.10.0', indirect: false });
    assert.deepEqual(parsed.requires[1], { module: 'golang.org/x/sync', version: 'v0.8.0', indirect: true });
  });

  it('parses Python manifests and inspects both Windows and POSIX venv layouts', () => {
    const reqs = parseRequirementsTxt(path.join(DRIFTED_FIXTURE, 'requirements.txt'));
    assert.equal(reqs.length, 2);
    assert.equal(reqs[0].name, 'fastapi');
    assert.equal(reqs[0].constraint, '==0.115.0');

    const pyproj = parsePyprojectToml(path.join(DRIFTED_FIXTURE, 'pyproject.toml'));
    assert.equal(pyproj.length, 2);
    assert.equal(pyproj[0].name, 'httpx');
    assert.equal(pyproj[1].name, 'uvicorn');

    const winRoot = materializeDriftedProject();
    const winVenv = discoverPythonVenv(winRoot);
    assert.ok(winVenv);
    const winPkgs = inspectPythonVenv(winVenv.sitePackages);
    assert.equal(winPkgs.get('fastapi').version, '0.115.2');
    assert.deepEqual(winPkgs.get('fastapi').exports, ['FastAPI']);

    const posixRoot = makeTempDir();
    const posixSite = path.join(posixRoot, '.venv', 'lib', 'python3.12', 'site-packages');
    fs.mkdirSync(path.join(posixSite, 'httpx-0.27.2.dist-info'), { recursive: true });
    fs.writeFileSync(
      path.join(posixSite, 'httpx-0.27.2.dist-info', 'METADATA'),
      'Name: httpx\nVersion: 0.27.2\n',
      'utf8'
    );
    const posixVenv = discoverPythonVenv(posixRoot);
    assert.ok(posixVenv);
    const posixPkgs = inspectPythonVenv(posixVenv.sitePackages);
    assert.equal(posixPkgs.get('httpx').version, '0.27.2');
  });

  it('detects outdated versions and broken imports in SKILL.md via --check-skills', () => {
    const root = materializeDriftedProject();
    const report = runCheck({
      root,
      checkSkills: true,
      skillsDir: path.join(root, 'mock_skills'),
      noGoDoc: true,
    });
    assert.equal(report.exitCode, 2);
    assert.ok(report.findings.some((f) => f.rule === 'SKILL_VERSION_DRIFT' && f.message.includes('acme-sdk')));
    assert.ok(report.findings.some((f) => f.rule === 'SKILL_API_DRIFT' && f.message.includes('legacyConnect')));
  });

  it('handles malformed package.json and missing manifests gracefully', () => {
    const root = makeTempDir();
    fs.writeFileSync(path.join(root, 'package.json'), '{ broken json', 'utf8');
    const bad = runCheck({ root, noGoDoc: true });
    assert.equal(bad.exitCode, 2);
    assert.ok(bad.findings.some((f) => f.rule === 'MANIFEST_PARSE_ERROR'));

    const emptyRoot = makeTempDir();
    const empty = runCheck({ root: emptyRoot, noGoDoc: true });
    assert.equal(empty.exitCode, 0);
    assert.equal(empty.manifestCount, 0);
  });

  it('ignores path aliases and resolves hoisted node_modules plus @types packages', () => {
    const monorepoRoot = makeTempDir();
    const appDir = path.join(monorepoRoot, 'apps', 'web');
    fs.mkdirSync(path.join(appDir, 'src'), { recursive: true });

    // Hoisted JS-only package + @types package in monorepo root
    const hoistPkg = path.join(monorepoRoot, 'node_modules', 'plain-lib');
    const typesPkg = path.join(monorepoRoot, 'node_modules', '@types', 'plain-lib');
    fs.mkdirSync(hoistPkg, { recursive: true });
    fs.mkdirSync(typesPkg, { recursive: true });
    fs.writeFileSync(path.join(hoistPkg, 'package.json'), JSON.stringify({ name: 'plain-lib', version: '3.0.0', main: 'index.js' }), 'utf8');
    fs.writeFileSync(path.join(hoistPkg, 'index.js'), 'module.exports = { greet: () => "hi" };\n', 'utf8');
    fs.writeFileSync(path.join(typesPkg, 'package.json'), JSON.stringify({ name: '@types/plain-lib', version: '3.0.0', types: 'index.d.ts' }), 'utf8');
    fs.writeFileSync(path.join(typesPkg, 'index.d.ts'), 'export declare function greet(): string;\n', 'utf8');

    fs.writeFileSync(path.join(appDir, 'package.json'), JSON.stringify({
      name: 'web',
      dependencies: { 'plain-lib': '^3.0.0' },
      imports: { '#internal/*': './src/internal/*.js' },
    }), 'utf8');
    fs.writeFileSync(path.join(appDir, 'tsconfig.json'), JSON.stringify({
      compilerOptions: {
        paths: { '@custom/*': ['src/custom/*'] },
      },
    }), 'utf8');
    const srcFile = path.join(appDir, 'src', 'main.ts');
    fs.writeFileSync(srcFile, [
      "import { helper } from '@/lib/helper';",
      "import { util } from '~/utils';",
      "import { secret } from '#internal/secret';",
      "import { custom } from '@custom/mod';",
      "import { greet } from 'plain-lib';",
      'export const out = { helper, util, secret, custom, greet };',
    ].join('\n'), 'utf8');

    const report = runCheck({ root: appDir, files: [srcFile], noGoDoc: true });
    assert.equal(report.exitCode, 0, formatReport(report));
    assert.equal(report.findings.length, 0);
  });

  it('tracks complete vs incomplete .d.ts exports and handles export = Namespace', () => {
    const root = makeTempDir();
    const nm = path.join(root, 'node_modules');

    const incDir = path.join(nm, 'reexp-lib');
    fs.mkdirSync(incDir, { recursive: true });
    fs.writeFileSync(path.join(incDir, 'package.json'), JSON.stringify({ name: 'reexp-lib', version: '1.0.0', types: 'index.d.ts' }), 'utf8');
    fs.writeFileSync(path.join(incDir, 'index.d.ts'), "export declare function known(): void;\nexport * from 'missing-upstream';\n", 'utf8');

    const nsDir = path.join(nm, 'ns-lib');
    fs.mkdirSync(nsDir, { recursive: true });
    fs.writeFileSync(path.join(nsDir, 'package.json'), JSON.stringify({ name: 'ns-lib', version: '1.0.0', types: 'index.d.ts' }), 'utf8');
    fs.writeFileSync(path.join(nsDir, 'index.d.ts'), 'declare namespace NsLib {\n  export function alpha(): void;\n  export const beta: number;\n}\nexport = NsLib;\n', 'utf8');

    const incMeta = extractExportsDetailed(path.join(incDir, 'index.d.ts'), { root });
    assert.equal(incMeta.complete, false);
    assert.ok(incMeta.symbols.has('known'));

    const nsMeta = extractExportsDetailed(path.join(nsDir, 'index.d.ts'), { root });
    assert.equal(nsMeta.complete, true);
    assert.ok(nsMeta.symbols.has('alpha'));
    assert.ok(nsMeta.symbols.has('beta'));

    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ dependencies: { 'reexp-lib': '^1.0.0', 'ns-lib': '^1.0.0' } }), 'utf8');
    const srcFile = path.join(root, 'index.ts');
    fs.writeFileSync(srcFile, [
      "import { dynamicFromUpstream } from 'reexp-lib';",
      "import { alpha, missingNsSym } from 'ns-lib';",
      'export { dynamicFromUpstream, alpha, missingNsSym };',
    ].join('\n'), 'utf8');

    const report = runCheck({ root, files: [srcFile], noGoDoc: true });
    assert.equal(report.exitCode, 2);
    assert.ok(!report.findings.some((f) => f.message.includes('dynamicFromUpstream')));
    assert.ok(report.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('missingNsSym')));
  });

  it('flags declared major version mismatch, skips migration lines in skills, and checks Python imports', () => {
    const root = materializeDriftedProject();
    const pkgPath = path.join(root, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    pkg.dependencies['acme-sdk'] = '^1.0.0';
    pkg.dependencies['missing-dep'] = '^1.0.0';
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2), 'utf8');

    const manifestReport = runCheck({ root, noGoDoc: true });
    assert.equal(manifestReport.exitCode, 1, formatReport(manifestReport));
    assert.ok(manifestReport.findings.some((f) => f.rule === 'VERSION_MISMATCH' && f.message.includes('acme-sdk')));
    assert.ok(manifestReport.findings.some((f) => f.rule === 'UNINSTALLED_DEPENDENCY' && f.message.includes('missing-dep')));

    const migSkills = path.join(root, 'mig_skills', 'upgrade-guide');
    fs.mkdirSync(migSkills, { recursive: true });
    fs.writeFileSync(
      path.join(migSkills, 'SKILL.md'),
      '---\nname: upgrade-guide\ndescription: Migration guide.\n---\n# Upgrade\nMigrating from acme-sdk@1.x to acme-sdk@2.x.\n',
      'utf8'
    );
    const migReport = runCheck({ root, checkSkills: true, skillsDir: path.join(root, 'mig_skills'), noGoDoc: true });
    assert.ok(!migReport.findings.some((f) => f.rule === 'SKILL_VERSION_DRIFT'));

    const pyFile = path.join(root, 'app.py');
    fs.writeFileSync(
      pyFile,
      [
        'import os',
        'from fastapi import FastAPI, MissingSymbol',
        'import nonexistent_pkg',
      ].join('\n'),
      'utf8'
    );
    const pyImps = parsePythonImports(fs.readFileSync(pyFile, 'utf8'));
    assert.equal(pyImps.length, 2);

    const pyReport = runCheck({ root, files: [pyFile], noGoDoc: true });
    assert.equal(pyReport.exitCode, 2);
    assert.ok(pyReport.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('MissingSymbol')));
    assert.ok(pyReport.findings.some((f) => f.rule === 'UNINSTALLED_IMPORT' && f.message.includes('nonexistent_pkg')));
    assert.ok(!pyReport.findings.some((f) => f.message.includes('Symbol "FastAPI"')));
  });

  it('suggests closest/available exports on MISSING_EXPORT and supports Rust Cargo.toml/Cargo.lock/.rs checks', () => {
    const root = materializeDriftedProject();

    assert.deepEqual(
      suggestExports('creatClient', ['createClient', 'ClientOptions', 'helperA']),
      ['createClient']
    );

    const tsReport = runCheck({ root, files: [path.join(root, 'src', 'app.ts')], noGoDoc: true });
    const missingLegacy = tsReport.findings.find((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('legacyConnect'));
    assert.ok(missingLegacy);
    assert.match(missingLegacy.message, /available: .*createClient/);

    const cargo = parseCargoToml(path.join(DRIFTED_FIXTURE, 'Cargo.toml'));
    assert.equal(cargo.packageName, 'drifted-demo');
    assert.equal(cargo.edition, '2021');
    assert.equal(cargo.dependencies.length, 2);

    const locked = parseCargoLock(path.join(DRIFTED_FIXTURE, 'Cargo.lock'));
    assert.deepEqual(locked.get('tokio'), ['1.41.1']);

    const rsImps = parseRustImports(fs.readFileSync(path.join(DRIFTED_FIXTURE, 'src', 'main.rs'), 'utf8'));
    assert.deepEqual(rsImps.map((i) => i.crate), ['serde', 'tokio', 'reqwest']);

    const rsReport = runCheck({ root, files: [path.join(root, 'src', 'main.rs')], noGoDoc: true });
    assert.equal(rsReport.exitCode, 2);
    assert.ok(rsReport.findings.some((f) => f.rule === 'UNINSTALLED_IMPORT' && f.message.includes('reqwest')));
    assert.ok(!rsReport.findings.some((f) => f.message.includes('serde') || f.message.includes('tokio')));

    // Cargo.toml vs Cargo.lock mismatch
    const rustMismatchRoot = makeTempDir();
    fs.writeFileSync(path.join(rustMismatchRoot, 'Cargo.toml'), '[package]\nname = "mm"\nversion = "0.1.0"\n[dependencies]\ntokio = "2.0"\n', 'utf8');
    fs.writeFileSync(path.join(rustMismatchRoot, 'Cargo.lock'), '[[package]]\nname = "tokio"\nversion = "1.41.1"\n', 'utf8');
    const mm = inspectRustWorkspace(rustMismatchRoot);
    assert.ok(mm.findings.some((f) => f.rule === 'VERSION_MISMATCH' && f.message.includes('tokio')));

    // --check-skills catches outdated Rust crate version
    const skillDir = path.join(root, 'rust_skills', 'async-guide');
    fs.mkdirSync(skillDir, { recursive: true });
    fs.writeFileSync(
      path.join(skillDir, 'SKILL.md'),
      '---\nname: async-guide\ndescription: Async notes.\n---\n# Async\nUse tokio@0.2 for runtime setup.\n',
      'utf8'
    );
    const skillDrift = runCheck({ root, checkSkills: true, skillsDir: path.join(root, 'rust_skills'), noGoDoc: true });
    assert.ok(skillDrift.findings.some((f) => f.rule === 'SKILL_VERSION_DRIFT' && f.message.includes('tokio')));
  });

  it('supports --lookup live signatures, monorepo workspaces, CJS_REQUIRE_ESM, and TYPE_IMPORT_IN_JS', () => {
    const root = materializeDriftedProject();

    // Node/TS --lookup with related interface extraction
    const nodeSig = lookupSignature(root, 'acme-sdk', 'createClient');
    assert.equal(nodeSig.found, true);
    assert.match(nodeSig.signatures[0], /createClient\(options: ClientOptions\): Client/);
    assert.ok(nodeSig.relatedTypes.some((t) => t.includes('interface ClientOptions')));

    // Python --lookup from .venv
    const pySig = lookupSignature(root, 'fastapi', 'FastAPI');
    assert.equal(pySig.found, true);
    assert.match(pySig.signatures[0], /class FastAPI/);

    // Rust --lookup from mocked cargo registry
    const cargoReg = makeTempDir();
    const tokioSrc = path.join(cargoReg, 'index-1', 'tokio-1.41.1', 'src');
    fs.mkdirSync(tokioSrc, { recursive: true });
    fs.writeFileSync(path.join(tokioSrc, 'lib.rs'), 'pub fn spawn<F>(future: F) -> JoinHandle<F::Output> {}\n', 'utf8');
    const rsSig = lookupSignature(root, 'tokio', 'spawn', { cargoRegistryDir: cargoReg });
    assert.equal(rsSig.found, true);
    assert.match(rsSig.signatures[0], /pub fn spawn/);

    // Monorepo workspace discovery (npm + pnpm + Cargo)
    const mono = makeTempDir();
    fs.mkdirSync(path.join(mono, 'packages', 'core'), { recursive: true });
    fs.writeFileSync(path.join(mono, 'package.json'), JSON.stringify({ name: 'root', workspaces: ['packages/*'] }), 'utf8');
    fs.writeFileSync(path.join(mono, 'packages', 'core', 'package.json'), JSON.stringify({ name: '@mono/core', version: '1.0.0' }), 'utf8');
    fs.mkdirSync(path.join(mono, 'crates', 'engine'), { recursive: true });
    fs.writeFileSync(path.join(mono, 'Cargo.toml'), '[workspace]\nmembers = ["crates/*"]\n', 'utf8');
    fs.writeFileSync(path.join(mono, 'crates', 'engine', 'Cargo.toml'), '[package]\nname = "engine"\nversion = "0.1.0"\n', 'utf8');
    const ws = discoverWorkspaces(mono);
    assert.ok(ws.some((w) => w.ecosystem === 'node' && w.name === '@mono/core'));
    assert.ok(ws.some((w) => w.ecosystem === 'rust' && w.name === 'engine'));

    // CJS_REQUIRE_ESM + TYPE_IMPORT_IN_JS
    const esmDir = path.join(root, 'node_modules', 'esm-only');
    fs.mkdirSync(esmDir, { recursive: true });
    fs.writeFileSync(path.join(esmDir, 'package.json'), JSON.stringify({ name: 'esm-only', version: '1.0.0', type: 'module', exports: './index.js' }), 'utf8');
    fs.writeFileSync(path.join(esmDir, 'index.js'), 'export const hello = 1;\n', 'utf8');
    const badJs = path.join(root, 'bad.js');
    fs.writeFileSync(badJs, "const esm = require('esm-only');\nimport { ClientOptions } from 'acme-sdk';\n", 'utf8');
    const badReport = runCheck({ root, files: [badJs], noGoDoc: true });
    assert.equal(badReport.exitCode, 2);
    assert.ok(badReport.findings.some((f) => f.rule === 'CJS_REQUIRE_ESM'));
    assert.ok(badReport.findings.some((f) => f.rule === 'TYPE_IMPORT_IN_JS'));
  });

  it('handles NodeNext .js->.d.ts barrels, ambient declare module, typesVersions, pnpm store, and export= namespaces', () => {
    const root = makeTempDir();

    // 1. NodeNext .d.ts barrel re-exporting via .js + type kind propagation
    const barrelDir = path.join(root, 'node_modules', 'nodenext-pkg');
    fs.mkdirSync(barrelDir, { recursive: true });
    fs.writeFileSync(path.join(barrelDir, 'package.json'), JSON.stringify({ name: 'nodenext-pkg', version: '1.0.0', types: './index.d.ts' }), 'utf8');
    fs.writeFileSync(path.join(barrelDir, 'index.d.ts'), "export * from './mid.js';\nexport { LeafConfig } from './leaf.js';\n", 'utf8');
    fs.writeFileSync(path.join(barrelDir, 'mid.d.ts'), "export * from './leaf.js';\n", 'utf8');
    fs.writeFileSync(path.join(barrelDir, 'leaf.d.ts'), 'export declare function runLeaf(cfg: LeafConfig): void;\nexport interface LeafConfig { mode: string; }\n', 'utf8');

    const jsConsumer = path.join(root, 'consumer.js');
    fs.writeFileSync(jsConsumer, "import { runLeaf, LeafConfig } from 'nodenext-pkg';\nexport { runLeaf, LeafConfig };\n", 'utf8');
    const barrelRep = runCheck({ root, files: [jsConsumer], noGoDoc: true });
    assert.ok(!barrelRep.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('runLeaf')));
    assert.ok(barrelRep.findings.some((f) => f.rule === 'TYPE_IMPORT_IN_JS' && f.message.includes('LeafConfig')));
    const leafSig = lookupSignature(root, 'nodenext-pkg', 'runLeaf');
    assert.equal(leafSig.found, true);
    assert.match(leafSig.signatures[0], /runLeaf\(cfg: LeafConfig\): void/);

    // 2. Ambient declare module + subpath
    const ambDir = path.join(root, 'node_modules', 'ambient-lib');
    fs.mkdirSync(ambDir, { recursive: true });
    fs.writeFileSync(path.join(ambDir, 'package.json'), JSON.stringify({ name: 'ambient-lib', version: '2.0.0', types: './index.d.ts', exports: { '.': './index.js' } }), 'utf8');
    fs.writeFileSync(
      path.join(ambDir, 'index.d.ts'),
      [
        "declare module 'ambient-lib' {",
        '  export function makeAmb(): string;',
        '}',
        "declare module 'ambient-lib/extra' {",
        '  export function extraHelper(): number;',
        '}',
      ].join('\n'),
      'utf8'
    );
    const ambConsumer = path.join(root, 'amb.ts');
    fs.writeFileSync(ambConsumer, "import { makeAmb } from 'ambient-lib';\nimport { extraHelper } from 'ambient-lib/extra';\nexport { makeAmb, extraHelper };\n", 'utf8');
    const ambRep = runCheck({ root, files: [ambConsumer], noGoDoc: true });
    assert.equal(ambRep.exitCode, 0, formatReport(ambRep));
    const ambSig = lookupSignature(root, 'ambient-lib', 'makeAmb');
    assert.equal(ambSig.found, true);
    assert.match(ambSig.signatures[0], /makeAmb\(\): string/);

    // 3. typesVersions fallback
    const tvDir = path.join(root, 'node_modules', 'tv-pkg');
    fs.mkdirSync(path.join(tvDir, 'types'), { recursive: true });
    fs.writeFileSync(
      path.join(tvDir, 'package.json'),
      JSON.stringify({ name: 'tv-pkg', version: '1.0.0', typesVersions: { '*': { '*': ['types/main.d.ts'] } } }),
      'utf8'
    );
    fs.writeFileSync(path.join(tvDir, 'types', 'main.d.ts'), 'export declare const tvOk: boolean;\n', 'utf8');
    const tvConsumer = path.join(root, 'tv.ts');
    fs.writeFileSync(tvConsumer, "import { tvOk, tvNope } from 'tv-pkg';\nexport { tvOk, tvNope };\n", 'utf8');
    const tvRep = runCheck({ root, files: [tvConsumer], noGoDoc: true });
    assert.ok(!tvRep.findings.some((f) => f.message.includes('Symbol "tvOk"')));
    assert.ok(tvRep.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('tvNope')));

    // 4. pnpm hidden store (.pnpm/node_modules)
    const pnpmPkg = path.join(root, 'node_modules', '.pnpm', 'node_modules', 'pnpm-lib');
    fs.mkdirSync(pnpmPkg, { recursive: true });
    fs.writeFileSync(path.join(pnpmPkg, 'package.json'), JSON.stringify({ name: 'pnpm-lib', version: '3.0.0', types: './index.d.ts' }), 'utf8');
    fs.writeFileSync(path.join(pnpmPkg, 'index.d.ts'), 'export declare function fromPnpm(): void;\n', 'utf8');
    const pnpmConsumer = path.join(root, 'pnpm.ts');
    fs.writeFileSync(pnpmConsumer, "import { fromPnpm } from 'pnpm-lib';\nexport { fromPnpm };\n", 'utf8');
    const pnpmRep = runCheck({ root, files: [pnpmConsumer], noGoDoc: true });
    assert.equal(pnpmRep.exitCode, 0, formatReport(pnpmRep));

    // 5. export = Widget + declare namespace Widget
    const widgetDir = path.join(root, 'node_modules', 'widget-lib');
    fs.mkdirSync(widgetDir, { recursive: true });
    fs.writeFileSync(path.join(widgetDir, 'package.json'), JSON.stringify({ name: 'widget-lib', version: '1.0.0', types: './index.d.ts' }), 'utf8');
    fs.writeFileSync(
      path.join(widgetDir, 'index.d.ts'),
      'declare function Widget(): void;\ndeclare namespace Widget {\n  export function create(): void;\n  export interface Opts { a: number; }\n}\nexport = Widget;\n',
      'utf8'
    );
    const widgetConsumer = path.join(root, 'widget.ts');
    fs.writeFileSync(widgetConsumer, "import Widget, { create, missingFn } from 'widget-lib';\nexport { Widget, create, missingFn };\n", 'utf8');
    const widgetRep = runCheck({ root, files: [widgetConsumer], noGoDoc: true });
    assert.ok(!widgetRep.findings.some((f) => f.message.includes('Symbol "create"')));
    assert.ok(widgetRep.findings.some((f) => f.rule === 'MISSING_EXPORT' && f.message.includes('missingFn')));
  });

  it('supports lockfile-only mode for package-lock.json, pnpm-lock.yaml, yarn.lock, and uv.lock without node_modules or .venv', () => {
    const root = makeTempDir();
    fs.writeFileSync(
      path.join(root, 'package.json'),
      JSON.stringify({ name: 'lock-demo', dependencies: { 'acme-sdk': '^1.0.0', '@scope/pkg': '^2.0.0' } }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          'node_modules/acme-sdk': { version: '2.4.0' },
        },
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'pnpm-lock.yaml'),
      [
        "lockfileVersion: '9.0'",
        'packages:',
        "  'acme-sdk@2.4.0':",
        "  '@scope/pkg@2.1.3(peer@1.0.0)':",
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'yarn.lock'),
      [
        '"yarn-lib@^1.0.0":',
        '  version "1.9.2"',
        '"@berry/lib@npm:^3.0.0":',
        '  version: 3.2.1',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'pyproject.toml'),
      '[project]\nname = "py-lock"\ndependencies = ["fastapi==0.100.0"]\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(root, 'uv.lock'),
      '[[package]]\nname = "fastapi"\nversion = "1.2.0"\n',
      'utf8'
    );

    assert.equal(parsePackageLock(path.join(root, 'package-lock.json')).get('acme-sdk'), '2.4.0');
    assert.equal(parsePnpmLock(path.join(root, 'pnpm-lock.yaml')).get('@scope/pkg'), '2.1.3');
    assert.equal(parseYarnLock(path.join(root, 'yarn.lock')).get('yarn-lib'), '1.9.2');
    assert.equal(parseYarnLock(path.join(root, 'yarn.lock')).get('@berry/lib'), '3.2.1');
    assert.equal(parseUvLock(path.join(root, 'uv.lock')).get('fastapi'), '1.2.0');

    const rep = runCheck({ root, noGoDoc: true, force: true });
    assert.equal(rep.exitCode, 1, formatReport(rep));
    assert.ok(rep.findings.some((f) => f.rule === 'VERSION_MISMATCH' && f.message.includes('acme-sdk') && f.message.includes('lockfile')));
    assert.ok(rep.findings.some((f) => f.rule === 'VERSION_MISMATCH' && f.message.includes('fastapi') && f.message.includes('uv.lock')));
  });
});
