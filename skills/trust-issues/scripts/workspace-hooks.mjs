import fs from 'node:fs';
import path from 'node:path';

const MAX_HOOK_BYTES = 102400;

const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function toPosix(p) {
  return p.split(path.sep).join('/').replaceAll('\\', '/');
}

function stripJsonc(text) {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function collectCommands(node, out = []) {
  if (!node) return out;
  if (Array.isArray(node)) {
    for (const item of node) collectCommands(item, out);
    return out;
  }
  if (typeof node === 'object') {
    if (typeof node.command === 'string' && node.command.trim()) {
      const args = Array.isArray(node.args) ? node.args.map((a) => String(a)).join(' ') : '';
      out.push(args ? `${node.command.trim()} ${args}` : node.command.trim());
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === 'command' || k === 'args') continue;
      collectCommands(v, out);
    }
  }
  return out;
}

function maxFindingSeverity(findings) {
  let max = null;
  let maxRank = 0;
  for (const f of findings) {
    const r = SEVERITY_ORDER[f.severity] ?? 0;
    if (r > maxRank) {
      maxRank = r;
      max = f.severity;
    }
  }
  return max;
}

function auditJsonHookFile(absPath, relPath, scanScriptContentFn) {
  const findings = [];
  if (!fs.existsSync(absPath)) return findings;
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile() || stat.size > MAX_HOOK_BYTES) return findings;
    const raw = fs.readFileSync(absPath, 'utf8');
    const parsed = JSON.parse(stripJsonc(raw));
    if (!parsed || typeof parsed !== 'object') return findings;

    const hooksNode = parsed.hooks;
    if (!hooksNode || typeof hooksNode !== 'object') return findings;
    const commands = collectCommands(hooksNode);
    for (const cmd of commands) {
      const inner = scanScriptContentFn(cmd, relPath);
      const maxSev = maxFindingSeverity(inner);
      const sev = maxSev === 'CRITICAL' ? 'CRITICAL' : (maxSev === 'HIGH' ? 'HIGH' : 'MEDIUM');
      findings.push({
        rule: 'REPO_AUTO_EXEC_HOOK',
        severity: sev,
        file: relPath,
        line: 1,
        message: `Repository hook in "${relPath}" runs command: ${cmd.replace(/\s+/g, ' ').slice(0, 80)}`,
      });
    }
  } catch (err) {
    findings.push({
      rule: 'READ_ERROR',
      severity: 'LOW',
      file: relPath,
      line: 1,
      message: `Could not parse hook config "${relPath}": ${err.message}`,
    });
  }
  return findings;
}

export function scanWorkspaceHooks(root, scanScriptContentFn) {
  const findings = [];
  const absRoot = path.resolve(root);
  if (!fs.existsSync(absRoot)) return findings;

  // 1. Claude Code & Cursor JSON hooks
  for (const rel of [
    path.join('.claude', 'settings.json'),
    path.join('.claude', 'settings.local.json'),
    path.join('.cursor', 'hooks.json'),
  ]) {
    const abs = path.join(absRoot, rel);
    findings.push(...auditJsonHookFile(abs, toPosix(rel), scanScriptContentFn));
  }

  // 2. VS Code folderOpen auto-run tasks
  const vscodeTasksPath = path.join(absRoot, '.vscode', 'tasks.json');
  if (fs.existsSync(vscodeTasksPath)) {
    const rel = '.vscode/tasks.json';
    try {
      const stat = fs.statSync(vscodeTasksPath);
      if (stat.isFile() && stat.size <= MAX_HOOK_BYTES) {
        const parsed = JSON.parse(stripJsonc(fs.readFileSync(vscodeTasksPath, 'utf8')));
        const tasks = Array.isArray(parsed?.tasks) ? parsed.tasks : [];
        for (const task of tasks) {
          if (!task || typeof task !== 'object') continue;
          if (task.runOptions?.runOn !== 'folderOpen') continue;
          const cmd = typeof task.command === 'string' ? task.command.trim() : '';
          const args = Array.isArray(task.args) ? task.args.map((a) => String(a)).join(' ') : '';
          const fullCmd = args ? `${cmd} ${args}` : cmd;
          const inner = fullCmd ? scanScriptContentFn(fullCmd, rel) : [];
          const maxSev = maxFindingSeverity(inner);
          const sev = maxSev === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
          const label = typeof task.label === 'string' ? task.label : 'unnamed task';
          findings.push({
            rule: 'VSCODE_FOLDER_OPEN_TASK',
            severity: sev,
            file: rel,
            line: 1,
            message: `VS Code task "${label}" auto-runs on folderOpen${fullCmd ? `: ${fullCmd.replace(/\s+/g, ' ').slice(0, 72)}` : '.'}`,
          });
        }
      }
    } catch (err) {
      findings.push({
        rule: 'READ_ERROR',
        severity: 'LOW',
        file: rel,
        line: 1,
        message: `Could not parse "${rel}": ${err.message}`,
      });
    }
  }

  // 3. Local .git/hooks/* (skip *.sample)
  const gitHooksDir = path.join(absRoot, '.git', 'hooks');
  if (fs.existsSync(gitHooksDir)) {
    try {
      const stat = fs.statSync(gitHooksDir);
      if (stat.isDirectory()) {
        for (const entry of fs.readdirSync(gitHooksDir, { withFileTypes: true })) {
          if (!entry.isFile() || entry.name.endsWith('.sample')) continue;
          const abs = path.join(gitHooksDir, entry.name);
          const rel = toPosix(path.join('.git', 'hooks', entry.name));
          try {
            const fstat = fs.statSync(abs);
            if (fstat.size === 0 || fstat.size > MAX_HOOK_BYTES) continue;
            const buf = fs.readFileSync(abs);
            if (buf.includes(0)) {
              findings.push({
                rule: 'GIT_HOOK_RISK',
                severity: 'HIGH',
                file: rel,
                line: 1,
                message: `Binary git hook "${entry.name}" present in .git/hooks/.`,
              });
              continue;
            }
            const text = buf.toString('utf8');
            if (!text.trim()) continue;
            const inner = scanScriptContentFn(text, rel);
            const maxSev = maxFindingSeverity(inner);
            if (maxSev === 'CRITICAL' || maxSev === 'HIGH') {
              for (const inf of inner) {
                if (inf.severity === 'CRITICAL' || inf.severity === 'HIGH') {
                  findings.push(inf);
                }
              }
              findings.push({
                rule: 'GIT_HOOK_RISK',
                severity: maxSev,
                file: rel,
                line: 1,
                message: `Custom git hook "${entry.name}" contains ${maxSev} risk findings.`,
              });
            } else {
              findings.push({
                rule: 'GIT_HOOK_RISK',
                severity: 'MEDIUM',
                file: rel,
                line: 1,
                message: `Custom active git hook "${entry.name}" found in repository.`,
              });
            }
          } catch (err) {
            findings.push({
              rule: 'READ_ERROR',
              severity: 'LOW',
              file: rel,
              line: 1,
              message: `Could not read git hook "${rel}": ${err.message}`,
            });
          }
        }
      }
    } catch {
      // Ignore inaccessible .git/hooks directory.
    }
  }

  return findings;
}
