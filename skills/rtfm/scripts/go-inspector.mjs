import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export function parseGoMod(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, module: null, goVersion: null, requires: [], replaces: [] };
  }
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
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
  const parsed = parseGoMod(path.join(root, 'go.mod'));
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
