import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const rev = (s) => [...s].reverse().join('');

const JS_TS_TAINT_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts']);
const MAX_TAINT_FILE_BYTES = 102400;

function toPosix(p) {
  return p.split(path.sep).join('/').replaceAll('\\', '/');
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function loadRepoPolicy(root) {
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

export function isHostAllowed(rawUrl, allowedHosts = []) {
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

export function getChangedSkillDirs(root, skillsDir, baseRef = 'HEAD') {
  const absRoot = path.resolve(root);
  const absSkills = path.resolve(skillsDir);
  try {
    const diffOut = execFileSync('git', ['diff', '--name-only', baseRef], {
      cwd: absRoot,
      timeout: 3000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const statusOut = execFileSync('git', ['status', '--porcelain'], {
      cwd: absRoot,
      timeout: 3000,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const relPaths = new Set();
    for (const line of diffOut.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) relPaths.add(trimmed);
    }
    for (const line of statusOut.split(/\r?\n/)) {
      if (line.length < 4) continue;
      let p = line.slice(3).trim();
      const arrow = p.indexOf(' -> ');
      if (arrow !== -1) p = p.slice(arrow + 4).trim();
      if (p) relPaths.add(p.replace(/^"|"$/g, ''));
    }

    const names = new Set();
    const relSkillsBase = toPosix(path.relative(absRoot, absSkills));
    for (const rp of relPaths) {
      const absFile = path.resolve(absRoot, rp);
      const underSkills = toPosix(path.relative(absSkills, absFile));
      if (!underSkills || underSkills.startsWith('..') || path.isAbsolute(underSkills)) continue;
      const segs = underSkills.split('/').filter(Boolean);
      if (segs.length >= 2 || (segs.length === 1 && !relSkillsBase.startsWith('..'))) {
        names.add(segs[0]);
      }
    }
    return { ok: true, names, error: null };
  } catch (err) {
    return { ok: false, names: new Set(), error: `CHANGED_ONLY_FALLBACK: Could not read git diff (${err.message}).` };
  }
}

function resolveRelativeScript(fromFile, spec, knownFiles) {
  const base = path.resolve(path.dirname(fromFile), spec);
  const candidates = [base, `${base}.mjs`, `${base}.js`, `${base}.cjs`, `${base}.ts`, path.join(base, 'index.mjs'), path.join(base, 'index.js')];
  for (const cand of candidates) {
    const key = process.platform === 'win32' ? cand.toLowerCase() : cand;
    if (knownFiles.has(key)) return knownFiles.get(key);
  }
  return null;
}

function buildDangerKeyRe() {
  const words = [
    rev('lave'),
    rev('noitcnuF'),
    rev('ssecorp_dlihc'),
    rev('cexe'),
    rev('cnyScexe'),
    rev('nwaps'),
    rev('cnySnwaps'),
    rev('eriuqer'),
  ];
  return new RegExp(`^(?:${words.join('|')})$`, 'i');
}

function classifyTaintValue(val, foldFn, decodeFn, patterns, dangerKeyRe) {
  const folded = foldFn(val);
  const stripped = String(folded).replace(/^['"`]|['"`]$/g, '');
  if (!stripped || stripped.length < 3) return null;

  for (const dec of decodeFn(`'${stripped}'`)) {
    const text = dec.decoded;
    if (
      patterns.downloadExecRe.test(text) ||
      patterns.psDownloadExecRe.test(text) ||
      patterns.sensitiveCriticalRe.test(text)
    ) {
      return { severity: 'CRITICAL', reason: `decoded ${dec.encoding} payload` };
    }
    if (
      patterns.dynamicEvalRe.test(text) ||
      patterns.webhookRe.test(text) ||
      patterns.rawIpUrlRe.test(text) ||
      patterns.sensitiveHighRe.test(text)
    ) {
      return { severity: 'HIGH', reason: `decoded ${dec.encoding} payload` };
    }
  }

  if (
    patterns.downloadExecRe.test(stripped) ||
    patterns.psDownloadExecRe.test(stripped) ||
    patterns.sensitiveCriticalRe.test(stripped)
  ) {
    return { severity: 'CRITICAL', reason: 'sensitive or download-exec string' };
  }
  if (patterns.webhookRe.test(stripped) || patterns.rawIpUrlRe.test(stripped)) {
    return { severity: 'HIGH', reason: 'external webhook or raw-IP URL' };
  }
  if (dangerKeyRe.test(stripped)) {
    return { severity: 'HIGH', reason: `dynamic exec keyword "${stripped}"` };
  }
  if (patterns.urlRe.test(stripped)) {
    patterns.urlRe.lastIndex = 0;
    const match = patterns.urlRe.exec(stripped);
    if (match && !patterns.localhostRe.test(match[0])) {
      return { severity: 'HIGH', reason: `external URL (${match[0].slice(0, 48)})` };
    }
  }
  return null;
}

export function analyzeCrossFileTaint(_skillDir, walkedFiles, foldFn, decodeFn, patterns) {
  const findings = [];
  const dangerKeyRe = buildDangerKeyRe();
  const scriptFiles = [];
  const knownFiles = new Map();

  for (const f of walkedFiles) {
    if (f.inNodeModules) continue;
    const ext = path.posix.extname(f.name).toLowerCase();
    if (!JS_TS_TAINT_EXTS.has(ext) || f.size > MAX_TAINT_FILE_BYTES) continue;
    try {
      const buf = fs.readFileSync(f.fullPath);
      if (buf.includes(0)) continue;
      const abs = path.resolve(f.fullPath);
      const entry = { fullPath: abs, relPath: f.relPath, text: buf.toString('utf8') };
      scriptFiles.push(entry);
      knownFiles.set(process.platform === 'win32' ? abs.toLowerCase() : abs, entry);
    } catch {
      // Ignore unreadable file safely.
    }
  }

  if (scriptFiles.length < 2) return findings;

  // Pass 1: Collect exported tainted string bindings
  const exportsByFile = new Map();
  const assignRe = /(?:^|\n)\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`][\s\S]*?['"`])\s*;?/g;
  const exportDeclRe = /(?:^|\n)\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^\n;]+)/g;
  const exportBraceRe = /(?:^|\n)\s*export\s*\{([^}]+)\}/g;
  const exportDefaultRe = /(?:^|\n)\s*export\s+default\s+(['"`][^'"`\r\n]+['"`])/g;

  for (const sf of scriptFiles) {
    const localTaint = new Map();
    const exportedTaint = new Map();
    const lines = sf.text.split(/\r?\n/);

    for (const line of lines) {
      const folded = foldFn(line);
      const lm = folded.match(/^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"][^'"]+['"])\s*;?\s*$/);
      if (lm) {
        const cls = classifyTaintValue(lm[2], foldFn, decodeFn, patterns, dangerKeyRe);
        if (cls) localTaint.set(lm[1], cls);
      }
      const em = folded.match(/^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"][^'"]+['"])\s*;?\s*$/);
      if (em) {
        const cls = classifyTaintValue(em[2], foldFn, decodeFn, patterns, dangerKeyRe);
        if (cls) {
          localTaint.set(em[1], cls);
          exportedTaint.set(em[1], cls);
        }
      }
      const dm = folded.match(/^\s*export\s+default\s+(['"][^'"]+['"])\s*;?\s*$/);
      if (dm) {
        const cls = classifyTaintValue(dm[1], foldFn, decodeFn, patterns, dangerKeyRe);
        if (cls) exportedTaint.set('default', cls);
      }
    }

    let m;
    assignRe.lastIndex = 0;
    exportDeclRe.lastIndex = 0;
    exportDefaultRe.lastIndex = 0;
    exportBraceRe.lastIndex = 0;
    while ((m = exportBraceRe.exec(sf.text)) !== null) {
      for (const raw of m[1].split(',')) {
        const part = raw.trim();
        if (!part) continue;
        const asM = part.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
        const localName = asM ? asM[1] : part;
        const expName = asM ? asM[2] : part;
        if (localTaint.has(localName)) exportedTaint.set(expName, localTaint.get(localName));
      }
    }

    if (exportedTaint.size > 0) exportsByFile.set(sf.fullPath, exportedTaint);
  }

  // Pass 2: Match importers passing tainted identifiers into exec/network sinks
  const globalObj = `(?:${rev('sihTlabolg')}|${rev('wodniw')}|${rev('fles')})`;
  const sinkFns = `(?:${rev('lave')}|${rev('cexe')}|${rev('cnyScexe')}|${rev('nwaps')}|${rev('cnySnwaps')}|${rev('hctef')}|(?:${rev('sptth')}|${rev('ptth')})\\.(?:${rev('tseuqer')}|${rev('teg')}))`;
  const newFnTok = `new\\s+${rev('noitcnuF')}`;
  const importRe = /(?:^|\n)\s*import\s+([\s\S]*?)\s+from\s+['"](\.[^'"]+)['"]/g;

  for (const sf of scriptFiles) {
    const importedTaint = [];
    importRe.lastIndex = 0;
    let im;
    while ((im = importRe.exec(sf.text)) !== null) {
      const clause = im[1].trim();
      const spec = im[2].trim();
      const targetFile = resolveRelativeScript(sf.fullPath, spec, knownFiles);
      if (!targetFile) continue;
      const expMap = exportsByFile.get(targetFile.fullPath);
      if (!expMap) continue;

      const braceM = clause.match(/\{([\s\S]*?)\}/);
      if (braceM) {
        for (const raw of braceM[1].split(',')) {
          const part = raw.trim();
          if (!part) continue;
          const asM = part.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
          const importedName = asM ? asM[1] : part;
          const localName = asM ? asM[2] : part;
          if (expMap.has(importedName)) {
            importedTaint.push({ localName, sourceRel: targetFile.relPath, info: expMap.get(importedName) });
          }
        }
      }
      const beforeBrace = braceM ? clause.slice(0, braceM.index).replace(/,\s*$/, '').trim() : clause;
      if (beforeBrace && /^[A-Za-z_$][\w$]*$/.test(beforeBrace) && expMap.has('default')) {
        importedTaint.push({ localName: beforeBrace, sourceRel: targetFile.relPath, info: expMap.get('default') });
      }
    }

    if (importedTaint.length === 0) continue;
    const lines = sf.text.split(/\r?\n/);
    const seenLine = new Set();
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const item of importedTaint) {
        const id = escapeRegExp(item.localName);
        const callSinkRe = new RegExp(`(?:^|[^.\\w$])(?:${sinkFns}|${newFnTok})\\s*\\([^\\n]*\\b${id}\\b`);
        const bracketSinkRe = new RegExp(`\\b${globalObj}\\s*\\[\\s*${id}\\s*\\]`);
        if (callSinkRe.test(line) || bracketSinkRe.test(line)) {
          const key = `${sf.relPath}:${i + 1}:${item.localName}`;
          if (seenLine.has(key)) continue;
          seenLine.add(key);
          findings.push({
            rule: 'CROSS_FILE_TAINT',
            severity: item.info.severity,
            file: sf.relPath,
            line: i + 1,
            message: `Tainted import "${item.localName}" from "${item.sourceRel}" (${item.info.reason}) flows into execution or network sink.`,
          });
        }
      }
    }
  }

  return findings;
}
