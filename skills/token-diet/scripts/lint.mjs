#!/usr/bin/env node
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CLIENT_PROFILES,
  computeTfIdfCollisions,
  planSkillDiet,
  runEvalSuite,
} from './analyzer.mjs';

export { CLIENT_PROFILES, planSkillDiet, runEvalSuite };

export const RULES_VERSION = '2.2.0';

const CACHE_SCHEMA_VERSION = 1;
const NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_NAME_CHARS = 64;
const MAX_DESCRIPTION_CHARS = 1024;
const MAX_COMPATIBILITY_CHARS = 500;
const MIN_DESCRIPTION_CHARS = 40;
const MIN_DESCRIPTION_WORDS = 6;
const MAX_BODY_LINES = 500;
const MAX_BODY_TOKENS = 4000;
const MAX_STARTUP_CHARS = 12000;
const MAX_STARTUP_TOKENS = 3000;
const CLIENT_STARTUP_CEILING_CHARS = 15000;
const COLLISION_THRESHOLD = 0.35;
const SHADOW_CONTAINMENT_THRESHOLD = 0.75;
const SHADOW_MIN_TERMS = 4;

const STOPWORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'to', 'of', 'for', 'in', 'on', 'with', 'when',
  'use', 'only', 'do', 'not', 'dont', 'never', 'avoid', 'asked', 'user', 'help',
  'helps', 'from', 'this', 'that', 'these', 'those', 'is', 'are', 'be', 'by',
  'at', 'as', 'it', 'its', 'into', 'your', 'their', 'any', 'all', 'if', 'can',
  'will', 'should', 'must', 'using', 'across', 'over', 'after', 'before',
  'during', 'without', 'instead', 'also', 'more', 'such', 'than', 'then',
  'very', 'just', 'about', 'like', 'how', 'what', 'which', 'who', 'where',
  'while', 'whether', 'other', 'need', 'needs', 'make', 'run', 'runs', 'check',
  'checks', 'task', 'tasks', 'work', 'works', 'developer', 'developers',
]);

const HELP_TEXT = [
  'Usage: node lint.mjs [options]',
  '',
  'Validate SKILL.md frontmatter, estimate startup token tax, detect trigger collisions,',
  'and dry-run prompt matching.',
  '',
  'Options:',
  '  --root <dir>             Workspace root directory (default: current directory)',
  '  --skills-dir <dir>       Skills directory to lint (default: <root>/.agents/skills)',
  '  --global                 Lint global agent skill dirs (~/.agents, ~/.claude, ~/.codex, ~/.cursor)',
  '  --strict                 Emit per-skill warnings for missing negative boundaries',
  '  --verbose                Always show top 5 startup metadata consumers',
  '  --path <file-or-dir>     Lint a single SKILL.md file or skill directory',
  '  --test-prompt <prompt>   Dry-run trigger scoring against installed skills',
  '  --eval-suite <path>      Run prompt regression JSON suite against installed skills',
  '  --min-margin <num>       Minimum top-1 vs runner-up score margin before flagging fragile (default: 0.15)',
  '  --plan-diet              Generate section-by-section references/ split plans for bloated skills',
  '  --client <name>          Client ceiling profile: claude | codex | antigravity | cursor',
  '  --cache <path>           Cache JSON file path (default: <root>/.agents/.skill-issue-cache.json)',
  '  --force                  Bypass cache and re-lint all skills',
  '  --json                   Emit compact JSON output',
  '  --help                   Show this help message',
].join('\n');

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
    strict: false,
    verbose: false,
    planDiet: false,
    evalSuite: undefined,
    minMargin: 0.15,
    client: undefined,
    targetPath: undefined,
    testPrompt: undefined,
    cache: undefined,
    force: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--global' || arg === '-g') {
      opts.global = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--verbose' || arg === '-v') {
      opts.verbose = true;
    } else if (arg === '--plan-diet') {
      opts.planDiet = true;
    } else if (arg === '--eval-suite') {
      opts.evalSuite = path.resolve(readValueArg(argv, i, '--eval-suite'));
      i++;
    } else if (arg.startsWith('--eval-suite=')) {
      opts.evalSuite = path.resolve(arg.slice('--eval-suite='.length));
    } else if (arg === '--min-margin') {
      opts.minMargin = Number(readValueArg(argv, i, '--min-margin'));
      i++;
    } else if (arg.startsWith('--min-margin=')) {
      opts.minMargin = Number(arg.slice('--min-margin='.length));
    } else if (arg === '--client') {
      opts.client = readValueArg(argv, i, '--client').toLowerCase();
      i++;
    } else if (arg.startsWith('--client=')) {
      opts.client = arg.slice('--client='.length).toLowerCase();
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
    } else if (arg === '--path') {
      opts.targetPath = path.resolve(readValueArg(argv, i, '--path'));
      i++;
    } else if (arg.startsWith('--path=')) {
      opts.targetPath = path.resolve(arg.slice('--path='.length));
    } else if (arg === '--test-prompt') {
      opts.testPrompt = readValueArg(argv, i, '--test-prompt');
      i++;
    } else if (arg.startsWith('--test-prompt=')) {
      opts.testPrompt = arg.slice('--test-prompt='.length);
    } else if (arg === '--cache') {
      opts.cache = path.resolve(readValueArg(argv, i, '--cache'));
      i++;
    } else if (arg.startsWith('--cache=')) {
      opts.cache = path.resolve(arg.slice('--cache='.length));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  const root = opts.root ?? (opts.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const skillsDir = opts.skillsDir ?? (opts.global ? path.join(os.homedir(), '.agents', 'skills') : path.join(root, '.agents', 'skills'));
  const cachePath = opts.cache ?? (opts.global && !opts.root
    ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
    : path.join(root, '.agents', '.skill-issue-cache.json'));

  return {
    root,
    skillsDir,
    explicitSkillsDir: Boolean(opts.skillsDir),
    global: opts.global,
    strict: opts.strict,
    verbose: opts.verbose,
    planDiet: opts.planDiet,
    evalSuite: opts.evalSuite,
    minMargin: opts.minMargin,
    client: opts.client,
    targetPath: opts.targetPath,
    testPrompt: opts.testPrompt,
    cachePath,
    force: opts.force,
    json: opts.json,
    help: opts.help,
  };
}

function stripInlineComment(value) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '\\' && inDouble) {
      i++;
      continue;
    }
    if (ch === '\'' && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(value[i - 1]))) {
      return value.slice(0, i).trimEnd();
    }
  }
  return value;
}

function parseQuotedScalar(raw, lineNo, diagnostics) {
  const quote = raw[0];
  let out = '';
  let closed = false;
  let endIdx = raw.length;

  for (let i = 1; i < raw.length; i++) {
    const ch = raw[i];
    if (quote === '"') {
      if (ch === '\\' && i + 1 < raw.length) {
        const next = raw[i + 1];
        if (next === 'n') out += '\n';
        else if (next === 't') out += '\t';
        else if (next === 'r') out += '\r';
        else out += next;
        i++;
        continue;
      }
      if (ch === '"') {
        closed = true;
        endIdx = i + 1;
        break;
      }
    } else {
      if (ch === '\'' && raw[i + 1] === '\'') {
        out += '\'';
        i++;
        continue;
      }
      if (ch === '\'') {
        closed = true;
        endIdx = i + 1;
        break;
      }
    }
    out += ch;
  }

  if (!closed) {
    diagnostics.push({ line: lineNo, message: `Unclosed ${quote === '"' ? 'double' : 'single'} quote in YAML value.` });
    return out;
  }
  const trailing = raw.slice(endIdx).trim();
  if (trailing.length > 0 && !trailing.startsWith('#')) {
    diagnostics.push({ line: lineNo, message: `Unexpected trailing characters after closing quote: "${trailing}".` });
  }
  return out;
}

function parseInlineArray(raw, lineNo, diagnostics) {
  if (!raw.endsWith(']')) {
    diagnostics.push({ line: lineNo, message: 'Unclosed YAML flow sequence (missing "]").' });
    return [];
  }
  const inner = raw.slice(1, -1).trim();
  if (!inner) return [];
  const items = [];
  let buf = '';
  let quote = null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      buf += ch;
      if (ch === quote && inner[i - 1] !== '\\') quote = null;
    } else if (ch === '\'' || ch === '"') {
      quote = ch;
      buf += ch;
    } else if (ch === ',') {
      const val = buf.trim();
      if (val) {
        items.push((val.startsWith('"') || val.startsWith('\'')) ? parseQuotedScalar(val, lineNo, diagnostics) : val);
      }
      buf = '';
    } else {
      buf += ch;
    }
  }
  const last = buf.trim();
  if (last) {
    items.push((last.startsWith('"') || last.startsWith('\'')) ? parseQuotedScalar(last, lineNo, diagnostics) : last);
  }
  if (quote) {
    diagnostics.push({ line: lineNo, message: 'Unclosed quote inside YAML flow sequence.' });
  }
  return items;
}

function parseScalarValue(raw, lineNo, diagnostics) {
  const cleaned = stripInlineComment(raw).trim();
  if (cleaned === '') return '';
  if (cleaned.startsWith('"') || cleaned.startsWith('\'')) {
    return parseQuotedScalar(cleaned, lineNo, diagnostics);
  }
  if (cleaned.startsWith('[')) {
    return parseInlineArray(cleaned, lineNo, diagnostics);
  }
  if (/:\s/.test(cleaned) || cleaned.endsWith(':')) {
    diagnostics.push({
      line: lineNo,
      message: 'Unquoted scalar contains ": " which breaks strict YAML; wrap the value in quotes or use a block scalar (| / >).',
    });
  }
  if (cleaned === 'true') return true;
  if (cleaned === 'false') return false;
  if (cleaned === 'null' || cleaned === '~') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(cleaned)) return Number(cleaned);
  return cleaned;
}

export function parseFrontmatter(rawContent) {
  const content = String(rawContent ?? '');
  const stripped = content.startsWith('\uFEFF') ? content.slice(1) : content;
  const lines = stripped.split(/\r?\n/);
  const diagnostics = [];

  if (lines.length === 0 || lines[0].trim() !== '---') {
    return {
      ok: false,
      data: {},
      rawFrontmatter: '',
      body: stripped,
      bodyStartLine: 1,
      bodyLineCount: stripped.length === 0 ? 0 : lines.length,
      diagnostics: [{ line: 1, message: 'Missing opening YAML frontmatter delimiter ("---").' }],
    };
  }

  let endIdx = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '---') {
      endIdx = i;
      break;
    }
  }

  if (endIdx === -1) {
    return {
      ok: false,
      data: {},
      rawFrontmatter: lines.slice(1).join('\n'),
      body: '',
      bodyStartLine: lines.length + 1,
      bodyLineCount: 0,
      diagnostics: [{ line: 1, message: 'Unclosed YAML frontmatter (missing closing "---").' }],
    };
  }

  const fmLines = lines.slice(1, endIdx);
  const bodyLines = lines.slice(endIdx + 1);
  const data = {};

  let i = 0;
  while (i < fmLines.length) {
    const rawLine = fmLines[i];
    const lineNo = i + 2;
    if (rawLine.trim() === '' || rawLine.trim().startsWith('#')) {
      i++;
      continue;
    }
    if (/^\t/.test(rawLine) || /^ +\t/.test(rawLine)) {
      diagnostics.push({ line: lineNo, message: 'Tab character used for YAML indentation; use spaces instead.' });
      i++;
      continue;
    }

    const indent = rawLine.match(/^ */)[0].length;
    if (indent > 0) {
      diagnostics.push({ line: lineNo, message: `Unexpected leading indentation at top level (${indent} spaces).` });
      i++;
      continue;
    }

    const kvMatch = rawLine.match(/^([A-Za-z0-9_-]+)\s*:(?:\s(.*))?$/);
    if (!kvMatch) {
      diagnostics.push({ line: lineNo, message: `Invalid YAML line: "${rawLine.trim()}".` });
      i++;
      continue;
    }

    const key = kvMatch[1];
    const afterColon = kvMatch[2] ?? '';
    const trimmedVal = stripInlineComment(afterColon).trim();

    if (trimmedVal === '|' || trimmedVal === '|-' || trimmedVal === '>' || trimmedVal === '>-') {
      const style = trimmedVal[0];
      const blockLines = [];
      let blockIndent = null;
      i++;
      while (i < fmLines.length) {
        const nextLine = fmLines[i];
        const nextNo = i + 2;
        if (nextLine.trim() === '') {
          blockLines.push('');
          i++;
          continue;
        }
        if (/^\t/.test(nextLine)) {
          diagnostics.push({ line: nextNo, message: 'Tab character used inside YAML block scalar.' });
          i++;
          continue;
        }
        const nextIndent = nextLine.match(/^ */)[0].length;
        if (nextIndent === 0) break;
        if (blockIndent === null) blockIndent = nextIndent;
        blockLines.push(nextLine.slice(Math.min(blockIndent, nextIndent)));
        i++;
      }
      while (blockLines.length > 0 && blockLines[blockLines.length - 1] === '') {
        blockLines.pop();
      }
      data[key] = style === '>'
        ? blockLines.map((l) => (l === '' ? '\n' : l)).join(' ').replace(/ \n /g, '\n\n').trim()
        : blockLines.join('\n');
      continue;
    }

    if (trimmedVal === '') {
      // Nested list or nested map
      const collectedList = [];
      const collectedMap = {};
      let mode = null;
      i++;
      while (i < fmLines.length) {
        const nextLine = fmLines[i];
        const nextNo = i + 2;
        if (nextLine.trim() === '' || nextLine.trim().startsWith('#')) {
          i++;
          continue;
        }
        if (/^\t/.test(nextLine)) {
          diagnostics.push({ line: nextNo, message: 'Tab character used for YAML indentation; use spaces instead.' });
          i++;
          continue;
        }
        const nextIndent = nextLine.match(/^ */)[0].length;
        if (nextIndent === 0) break;
        const trimmedNext = nextLine.trim();
        const listMatch = trimmedNext.match(/^-\s*(.*)$/);
        if (listMatch) {
          if (mode === 'map') {
            diagnostics.push({ line: nextNo, message: `Mixed YAML list item inside mapping "${key}".` });
          } else {
            mode = 'list';
            collectedList.push(parseScalarValue(listMatch[1], nextNo, diagnostics));
          }
          i++;
          continue;
        }
        const subKv = trimmedNext.match(/^([A-Za-z0-9_.-]+)\s*:(?:\s(.*))?$/);
        if (subKv) {
          if (mode === 'list') {
            diagnostics.push({ line: nextNo, message: `Mixed YAML mapping entry inside list "${key}".` });
          } else {
            mode = 'map';
            collectedMap[subKv[1]] = parseScalarValue(subKv[2] ?? '', nextNo, diagnostics);
          }
          i++;
          continue;
        }
        diagnostics.push({ line: nextNo, message: `Invalid indented YAML line under "${key}": "${trimmedNext}".` });
        i++;
      }
      data[key] = mode === 'list' ? collectedList : (mode === 'map' ? collectedMap : '');
      continue;
    }

    const scalarVal = parseScalarValue(afterColon, lineNo, diagnostics);
    const isPlainString = (
      typeof scalarVal === 'string' &&
      !trimmedVal.startsWith('"') &&
      !trimmedVal.startsWith('\'') &&
      !trimmedVal.startsWith('[') &&
      !diagnostics.some((d) => d.line === lineNo)
    );
    if (isPlainString) {
      const foldedParts = [scalarVal];
      let j = i + 1;
      while (j < fmLines.length) {
        const nextLine = fmLines[j];
        const nextNo = j + 2;
        if (nextLine.trim() === '' || nextLine.trim().startsWith('#')) {
          break;
        }
        if (/^\t/.test(nextLine) || /^ +\t/.test(nextLine)) {
          diagnostics.push({ line: nextNo, message: 'Tab character used for YAML indentation; use spaces instead.' });
          j++;
          continue;
        }
        const nextIndent = nextLine.match(/^ */)[0].length;
        if (nextIndent === 0) break;
        const cont = stripInlineComment(nextLine).trim();
        if (cont) foldedParts.push(cont);
        j++;
      }
      data[key] = foldedParts.join(' ');
      i = j;
      continue;
    }

    data[key] = scalarVal;
    i++;
  }

  return {
    ok: diagnostics.length === 0,
    data,
    rawFrontmatter: fmLines.join('\n'),
    body: bodyLines.join('\n'),
    bodyStartLine: endIdx + 2,
    bodyLineCount: bodyLines.length,
    diagnostics,
  };
}

export function estimateTokens(text) {
  const s = String(text ?? '');
  if (!s) return 0;
  let asciiCount = 0;
  let nonAsciiCount = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) < 128) asciiCount++;
    else nonAsciiCount++;
  }
  return Math.ceil(asciiCount / 4 + nonAsciiCount * 1.0);
}

const NEGATIVE_BOUNDARY_RE = /\b(?:do\s+not|don't|never)\s+use\s+(?:when|for)\b|\bnot\s+(?:intended\s+)?for\b/i;
const POSITIVE_BOUNDARY_RE = /\b(?:use\s+(?:only\s+)?(?:when|for)|should\s+be\s+used\s+when|triggers?(?:\s+on)?(?:\s*:|\s+when\b)|keywords?\s*:|activate\s+when\b)/i;

export function splitDescriptionClauses(description) {
  const text = String(description ?? '').trim();
  if (!text) {
    return {
      positive: '',
      negative: '',
      hasPositiveBoundary: false,
      hasNegativeBoundary: false,
    };
  }

  const sentences = text.split(/(?<=[.!?])\s+|\n+/);
  const positiveParts = [];
  const negativeParts = [];

  for (const sentence of sentences) {
    const trimmed = sentence.trim();
    if (!trimmed) continue;
    if (NEGATIVE_BOUNDARY_RE.test(trimmed)) {
      negativeParts.push(trimmed);
    } else {
      positiveParts.push(trimmed);
    }
  }

  return {
    positive: positiveParts.join(' '),
    negative: negativeParts.join(' '),
    hasPositiveBoundary: POSITIVE_BOUNDARY_RE.test(text),
    hasNegativeBoundary: NEGATIVE_BOUNDARY_RE.test(text),
  };
}

function lightStem(word) {
  if (word.length >= 6 && word.endsWith('ies')) return `${word.slice(0, -3)}y`;
  if (word.length >= 6 && word.endsWith('ing')) return word.slice(0, -3);
  if (word.length >= 5 && word.endsWith('ed')) return word.slice(0, -2);
  if (word.length >= 5 && word.endsWith('es') && /(?:ch|sh|x|z|s)es$/.test(word)) return word.slice(0, -2);
  if (word.length >= 4 && word.endsWith('s') && !word.endsWith('ss')) return word.slice(0, -1);
  return word;
}

export function tokenizeForTrigger(text, options = {}) {
  const useStem = Boolean(options.stem);
  const raw = String(text ?? '')
    .toLowerCase()
    .replace(/[\p{P}\p{S}]/gu, ' ');
  const rawTokens = raw.split(/\s+/).filter(Boolean);
  const unigrams = [];
  const unigramSet = new Set();

  for (const tok of rawTokens) {
    if (tok.length < 2) continue;
    if (STOPWORDS.has(tok)) continue;
    const normalized = useStem ? lightStem(tok) : tok;
    if (normalized.length < 2 || STOPWORDS.has(normalized)) continue;
    unigrams.push(normalized);
    unigramSet.add(normalized);
  }

  const bigrams = [];
  const bigramSet = new Set();
  for (let i = 0; i < unigrams.length - 1; i++) {
    const bg = `${unigrams[i]} ${unigrams[i + 1]}`;
    bigrams.push(bg);
    bigramSet.add(bg);
  }

  const allSet = new Set();
  for (const u of unigramSet) allSet.add(u);
  for (const b of bigramSet) allSet.add(b);

  return {
    unigrams,
    bigrams,
    unigramSet,
    bigramSet,
    allSet,
  };
}

function jaccardSimilarity(setA, setB) {
  if (setA.size === 0 || setB.size === 0) return { score: 0, shared: [] };
  const shared = [];
  for (const item of setA) {
    if (setB.has(item)) shared.push(item);
  }
  const unionSize = setA.size + setB.size - shared.length;
  shared.sort(asciiCompare);
  return {
    score: unionSize === 0 ? 0 : shared.length / unionSize,
    shared,
  };
}

export function validateSkillSpec(skill, options = {}) {
  const requireNegativeBoundary = Boolean(options.requireNegativeBoundary);
  const issues = [];
  const parsed = skill.parsed ?? parseFrontmatter(skill.raw ?? '');
  const folderName = skill.folderName ?? null;
  const displayPath = skill.relPath ?? 'SKILL.md';

  for (const diag of parsed.diagnostics) {
    issues.push({
      level: 'ERROR',
      rule: 'YAML_SYNTAX',
      file: displayPath,
      line: diag.line,
      message: diag.message,
    });
  }

  const rawName = parsed.data.name;
  const name = typeof rawName === 'string' ? rawName.trim() : '';
  if (!name) {
    issues.push({
      level: 'ERROR',
      rule: 'MISSING_NAME',
      file: displayPath,
      line: 1,
      message: 'Frontmatter must define a non-empty "name" field.',
    });
  } else {
    if (!NAME_RE.test(name) || name.length > MAX_NAME_CHARS) {
      issues.push({
        level: 'ERROR',
        rule: 'INVALID_NAME',
        file: displayPath,
        line: 1,
        message: `Skill name "${name}" must be lowercase letters/digits/hyphens and at most ${MAX_NAME_CHARS} chars.`,
      });
    }
    if (folderName && name !== folderName) {
      issues.push({
        level: 'ERROR',
        rule: 'NAME_MISMATCH',
        file: displayPath,
        line: 1,
        message: `Frontmatter name "${name}" does not match folder name "${folderName}".`,
      });
    }
  }

  const rawDesc = parsed.data.description;
  const description = typeof rawDesc === 'string' ? rawDesc.trim() : '';
  const clauses = splitDescriptionClauses(description);

  if (!description) {
    if (!parsed.diagnostics.some((d) => /quote/i.test(d.message))) {
      issues.push({
        level: 'ERROR',
        rule: 'MISSING_DESCRIPTION',
        file: displayPath,
        line: 1,
        message: 'Frontmatter must define a non-empty "description" field.',
      });
    }
  } else {
    if (description.length > MAX_DESCRIPTION_CHARS) {
      issues.push({
        level: 'ERROR',
        rule: 'DESCRIPTION_TOO_LONG',
        file: displayPath,
        line: 1,
        message: `Description is ${description.length} chars (max ${MAX_DESCRIPTION_CHARS}).`,
      });
    }
    const descTokens = tokenizeForTrigger(description);
    if (description.length < MIN_DESCRIPTION_CHARS || descTokens.unigramSet.size < MIN_DESCRIPTION_WORDS) {
      issues.push({
        level: 'WARN',
        rule: 'VAGUE_DESCRIPTION',
        file: displayPath,
        line: 1,
        message: `Description is short or vague (${description.length} chars, ${descTokens.unigramSet.size} content terms).`,
      });
    }
    if (!clauses.hasPositiveBoundary) {
      issues.push({
        level: 'WARN',
        rule: 'MISSING_POSITIVE_BOUNDARY',
        file: displayPath,
        line: 1,
        message: 'Description lacks an explicit positive trigger clause (e.g. "Use ONLY when...").',
      });
    }
    if (requireNegativeBoundary && !clauses.hasNegativeBoundary) {
      issues.push({
        level: 'WARN',
        rule: 'MISSING_NEGATIVE_BOUNDARY',
        file: displayPath,
        line: 1,
        message: 'Description lacks an explicit negative boundary clause (e.g. "Do NOT use when...").',
      });
    }
  }

  const rawCompat = parsed.data.compatibility;
  if (typeof rawCompat === 'string' && rawCompat.trim().length > MAX_COMPATIBILITY_CHARS) {
    issues.push({
      level: 'ERROR',
      rule: 'COMPATIBILITY_TOO_LONG',
      file: displayPath,
      line: 1,
      message: `Compatibility field is ${rawCompat.trim().length} chars (max ${MAX_COMPATIBILITY_CHARS}).`,
    });
  }

  const bodyLines = parsed.bodyLineCount;
  const bodyTokens = estimateTokens(parsed.body);
  if (bodyLines > MAX_BODY_LINES) {
    issues.push({
      level: 'WARN',
      rule: 'BODY_TOO_LONG',
      file: displayPath,
      line: parsed.bodyStartLine,
      message: `SKILL.md body is ${bodyLines} lines (recommended <= ${MAX_BODY_LINES}); offload details to references/.`,
    });
  }
  if (bodyTokens > MAX_BODY_TOKENS) {
    issues.push({
      level: 'WARN',
      rule: 'BODY_TOKEN_BLOAT',
      file: displayPath,
      line: parsed.bodyStartLine,
      message: `SKILL.md body is ~${bodyTokens} tokens (recommended <= ${MAX_BODY_TOKENS}); trim or split into references/.`,
    });
  }

  const metadataText = `${name}\n${description}`;
  const metadataChars = name.length + description.length;
  const metadataTokens = estimateTokens(metadataText);

  return {
    name: name || folderName || path.basename(displayPath),
    folderName,
    relPath: displayPath,
    description,
    clauses,
    hasNegativeBoundary: clauses.hasNegativeBoundary,
    metadataChars,
    metadataTokens,
    bodyLines,
    bodyTokens,
    issues,
  };
}

export function computePairwiseCollisions(skills, threshold = COLLISION_THRESHOLD) {
  return computeTfIdfCollisions(
    skills,
    { splitDescriptionClauses, tokenizeForTrigger },
    {
      threshold,
      shadowThreshold: SHADOW_CONTAINMENT_THRESHOLD,
      shadowMinTerms: SHADOW_MIN_TERMS,
    }
  );
}

export function scorePromptAgainstSkills(prompt, skills) {
  const promptText = String(prompt ?? '').trim();
  const promptLower = promptText.toLowerCase();
  const promptTok = tokenizeForTrigger(promptText, { stem: true });
  const results = [];

  for (const skill of skills) {
    const clauses = skill.clauses ?? splitDescriptionClauses(skill.description ?? '');
    const posTok = tokenizeForTrigger(clauses.positive || skill.description || '', { stem: true });
    const negTok = tokenizeForTrigger(clauses.negative || '', { stem: true });
    const nameTok = tokenizeForTrigger(skill.name ?? '', { stem: true });

    const skillNameLower = String(skill.name ?? '').toLowerCase();
    const exactNameHit = Boolean(skillNameLower && promptLower.includes(skillNameLower));

    const nameMatches = [];
    for (const t of nameTok.unigramSet) {
      if (promptTok.unigramSet.has(t)) nameMatches.push(t);
    }

    const positiveMatches = [];
    for (const t of promptTok.unigramSet) {
      if (posTok.unigramSet.has(t)) positiveMatches.push(t);
    }
    const positiveBigramMatches = [];
    for (const b of promptTok.bigramSet) {
      if (posTok.bigramSet.has(b)) positiveBigramMatches.push(b);
    }

    const negativeMatches = [];
    for (const t of promptTok.unigramSet) {
      if (negTok.unigramSet.has(t)) negativeMatches.push(t);
    }
    const negativeBigramMatches = [];
    for (const b of promptTok.bigramSet) {
      if (negTok.bigramSet.has(b)) negativeBigramMatches.push(b);
    }

    const denom = Math.max(1, promptTok.unigramSet.size);
    const posCoverage = (positiveMatches.length + positiveBigramMatches.length * 1.5) / denom;
    const negPenalty = (negativeMatches.length * 0.6 + negativeBigramMatches.length * 1.2) / denom;
    const nameBonus = exactNameHit ? 0.6 : (nameMatches.length * 0.2);
    const rawScore = posCoverage + nameBonus - negPenalty;
    const score = Number(Math.max(0, rawScore).toFixed(3));

    const suppressed = negativeMatches.length > 0 && !exactNameHit && (negPenalty >= posCoverage * 0.8 || score <= 0.1);
    let verdict = 'NO_MATCH';
    if (suppressed) {
      verdict = 'SUPPRESSED';
    } else if (exactNameHit || score >= 0.35) {
      verdict = 'LIKELY_TRIGGER';
    } else if (score > 0) {
      verdict = 'WEAK_MATCH';
    }

    positiveMatches.sort(asciiCompare);
    negativeMatches.sort(asciiCompare);
    nameMatches.sort(asciiCompare);

    results.push({
      name: skill.name,
      score,
      verdict,
      exactNameHit,
      nameMatches,
      positiveMatches: [...positiveMatches, ...positiveBigramMatches],
      negativeMatches: [...negativeMatches, ...negativeBigramMatches],
    });
  }

  const verdictRank = {
    LIKELY_TRIGGER: 3,
    WEAK_MATCH: 2,
    NO_MATCH: 1,
    SUPPRESSED: 0,
  };
  results.sort((a, b) => (
    b.score - a.score ||
    (verdictRank[b.verdict] ?? 0) - (verdictRank[a.verdict] ?? 0) ||
    asciiCompare(a.name, b.name)
  ));
  return results;
}

export function computeCombinedSkillsHash(entries) {
  const sorted = [...entries].sort((a, b) => asciiCompare(a.folderName ?? a.relPath, b.folderName ?? b.relPath));
  const hash = createHash('sha256');
  for (const entry of sorted) {
    hash.update(`${entry.folderName ?? entry.relPath}\0`);
    hash.update(`${entry.rawFrontmatter ?? ''}\0`);
    hash.update(`${entry.bodyLineCount ?? 0}:${entry.bodyCharCount ?? 0}\0`);
  }
  return hash.digest('hex');
}

function discoverSkillFiles(skillsDir) {
  if (!fs.existsSync(skillsDir)) return [];
  let entries;
  try {
    entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const found = [];
  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const dir = path.join(skillsDir, entry.name);
    let isDir = entry.isDirectory();
    if (!isDir && entry.isSymbolicLink()) {
      try {
        isDir = fs.statSync(dir).isDirectory();
      } catch {
        isDir = false;
      }
    }
    if (!isDir) continue;
    const skillFile = path.join(dir, 'SKILL.md');
    if (fs.existsSync(skillFile)) {
      found.push({ folderName: entry.name, filePath: skillFile, relPath: `${entry.name}/SKILL.md` });
    } else {
      try {
        for (const child of fs.readdirSync(dir, { withFileTypes: true })) {
          if (child.name === '.git' || child.name === 'node_modules') continue;
          const childDir = path.join(dir, child.name);
          let childIsDir = child.isDirectory();
          if (!childIsDir && child.isSymbolicLink()) {
            try { childIsDir = fs.statSync(childDir).isDirectory(); } catch { childIsDir = false; }
          }
          if (!childIsDir) continue;
          const childSkillFile = path.join(childDir, 'SKILL.md');
          if (fs.existsSync(childSkillFile)) {
            found.push({
              folderName: child.name,
              filePath: childSkillFile,
              relPath: `${entry.name}/${child.name}/SKILL.md`,
            });
          }
        }
      } catch {
        // Ignore unreadable nested directory.
      }
    }
  }
  found.sort((a, b) => asciiCompare(a.folderName, b.folderName) || asciiCompare(a.relPath, b.relPath));
  return found;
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

export function discoverGlobalSkillFiles(dirs = getDefaultGlobalSkillDirs()) {
  const seenRealDirs = new Set();
  const found = [];
  for (const dir of dirs) {
    for (const item of discoverSkillFiles(dir)) {
      const skillDir = path.dirname(item.filePath);
      let realDir;
      try {
        realDir = fs.realpathSync(skillDir);
      } catch {
        realDir = path.resolve(skillDir);
      }
      const normReal = process.platform === 'win32' ? realDir.toLowerCase() : realDir;
      if (seenRealDirs.has(normReal)) continue;
      seenRealDirs.add(normReal);
      found.push({ ...item, sourceDir: skillDir });
    }
  }
  found.sort((a, b) => asciiCompare(a.folderName, b.folderName) || asciiCompare(a.filePath, b.filePath));
  return found;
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
    // Ignore corrupt cache cleanly.
  }
  return { schemaVersion: CACHE_SCHEMA_VERSION };
}

function writeCache(cachePath, cacheObj) {
  if (!cachePath) return;
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, `${JSON.stringify(cacheObj, null, 2)}\n`, 'utf8');
  } catch {
    // Ignore read-only cache path failures.
  }
}

function loadRepoPolicy(root) {
  const empty = { ignoreRules: new Set(), budgets: {} };
  if (!root) return empty;
  const cfgPath = path.join(root, '.agents', 'skill-issue.config.json');
  if (!fs.existsSync(cfgPath)) return empty;
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return empty;
    return {
      ignoreRules: new Set(Array.isArray(parsed.ignoreRules) ? parsed.ignoreRules.map((r) => String(r).trim()) : []),
      budgets: parsed.budgets && typeof parsed.budgets === 'object' ? parsed.budgets : {},
    };
  } catch {
    return empty;
  }
}

export function runLint(rawOptions = {}) {
  const root = rawOptions.root ? path.resolve(rawOptions.root) : (rawOptions.global ? path.join(os.homedir(), '.agents') : process.cwd());
  const policy = loadRepoPolicy(root);
  const skillsDir = rawOptions.skillsDir
    ? path.resolve(rawOptions.skillsDir)
    : (rawOptions.global ? path.join(os.homedir(), '.agents', 'skills') : path.join(root, '.agents', 'skills'));
  const cachePath = rawOptions.cachePath
    ? path.resolve(rawOptions.cachePath)
    : (rawOptions.global && !rawOptions.root
      ? path.join(os.homedir(), '.agents', '.skill-issue-cache.json')
      : path.join(root, '.agents', '.skill-issue-cache.json'));
  const force = Boolean(rawOptions.force);
  const strict = Boolean(rawOptions.strict);
  const verbose = Boolean(rawOptions.verbose);
  const planDiet = Boolean(rawOptions.planDiet);
  const evalSuitePath = rawOptions.evalSuite ? path.resolve(rawOptions.evalSuite) : undefined;
  const clientName = rawOptions.client ?? policy.budgets?.client ?? 'claude';
  const profile = CLIENT_PROFILES[clientName] ?? CLIENT_PROFILES.claude;
  const minMargin = Number.isFinite(Number(rawOptions.minMargin)) ? Number(rawOptions.minMargin) : 0.15;
  const warnChars = profile.warnChars;
  const ceilingChars = profile.ceilingChars;
  const warnTokens = profile.warnTokens;
  const testPrompt = rawOptions.testPrompt;
  const targetPath = rawOptions.targetPath ? path.resolve(rawOptions.targetPath) : undefined;
  const requireNegativeBoundary = strict || Boolean(targetPath);

  let skillFiles = [];
  if (targetPath) {
    if (!fs.existsSync(targetPath)) {
      return {
        rulesVersion: RULES_VERSION,
        totalSkills: 0,
        scannedCount: 0,
        skipped: false,
        errors: [{ level: 'ERROR', rule: 'PATH_NOT_FOUND', file: targetPath, line: 1, message: `Target path not found: ${targetPath}` }],
        warnings: [],
        collisions: [],
        tokenTax: { totalMetadataChars: 0, totalMetadataTokens: 0, maxStartupChars: MAX_STARTUP_CHARS, maxStartupTokens: MAX_STARTUP_TOKENS, ceilingPercent: 0, topOffenders: [], skills: [] },
        promptResults: null,
        exitCode: 2,
      };
    }
    const stat = fs.statSync(targetPath);
    if (stat.isDirectory()) {
      const md = path.join(targetPath, 'SKILL.md');
      if (!fs.existsSync(md)) {
        return {
          rulesVersion: RULES_VERSION,
          totalSkills: 0,
          scannedCount: 0,
          skipped: false,
          errors: [{ level: 'ERROR', rule: 'MISSING_SKILL_MD', file: targetPath, line: 1, message: `No SKILL.md found in ${targetPath}` }],
          warnings: [],
          collisions: [],
          tokenTax: { totalMetadataChars: 0, totalMetadataTokens: 0, maxStartupChars: MAX_STARTUP_CHARS, maxStartupTokens: MAX_STARTUP_TOKENS, ceilingPercent: 0, topOffenders: [], skills: [] },
          promptResults: null,
          exitCode: 2,
        };
      }
      skillFiles = [{ folderName: path.basename(targetPath), filePath: md, relPath: `${path.basename(targetPath)}/SKILL.md`, sourceDir: targetPath }];
    } else {
      const parentName = path.basename(path.dirname(targetPath));
      skillFiles = [{ folderName: parentName, filePath: targetPath, relPath: path.basename(targetPath), sourceDir: path.dirname(targetPath) }];
    }
  } else {
    if (rawOptions.explicitSkillsDir && !fs.existsSync(skillsDir)) {
      return {
        rulesVersion: RULES_VERSION,
        totalSkills: 0,
        scannedCount: 0,
        skipped: false,
        errors: [{ level: 'ERROR', rule: 'PATH_NOT_FOUND', file: skillsDir, line: 1, message: `Skills directory not found: ${skillsDir}` }],
        warnings: [],
        collisions: [],
        tokenTax: { totalMetadataChars: 0, totalMetadataTokens: 0, maxStartupChars: MAX_STARTUP_CHARS, maxStartupTokens: MAX_STARTUP_TOKENS, ceilingPercent: 0, topOffenders: [], skills: [] },
        promptResults: null,
        exitCode: 2,
      };
    }
    skillFiles = rawOptions.global && !rawOptions.explicitSkillsDir
      ? discoverGlobalSkillFiles(rawOptions.globalDirs)
      : discoverSkillFiles(skillsDir).map((item) => ({ ...item, sourceDir: path.dirname(item.filePath) }));
  }

  const parsedEntries = [];
  for (const item of skillFiles) {
    let raw = '';
    try {
      raw = fs.readFileSync(item.filePath, 'utf8');
    } catch (err) {
      parsedEntries.push({
        folderName: item.folderName,
        relPath: item.relPath,
        raw: '',
        parsed: {
          ok: false,
          data: {},
          rawFrontmatter: '',
          body: '',
          bodyStartLine: 1,
          bodyLineCount: 0,
          diagnostics: [{ line: 1, message: `Could not read file: ${err.message}` }],
        },
        rawFrontmatter: '',
        bodyLineCount: 0,
        bodyCharCount: 0,
      });
      continue;
    }
    const parsed = parseFrontmatter(raw);
    parsedEntries.push({
      folderName: item.folderName,
      relPath: item.relPath,
      raw,
      parsed,
      rawFrontmatter: parsed.rawFrontmatter,
      bodyLineCount: parsed.bodyLineCount,
      bodyCharCount: parsed.body.length,
      sourceDir: item.sourceDir,
    });
  }

  const combinedHash = computeCombinedSkillsHash(parsedEntries);
  const canUseCache = !targetPath && !testPrompt && !verbose && !planDiet && !evalSuitePath && profile.name === 'claude';
  const cache = canUseCache ? readCache(cachePath) : null;
  const prev = cache && cache.tokenDiet ? cache.tokenDiet : null;

  if (
    canUseCache &&
    !force &&
    prev &&
    prev.rulesVersion === RULES_VERSION &&
    Boolean(prev.strict) === strict &&
    prev.combinedFrontmatterHash === combinedHash &&
    prev.status === 'clean'
  ) {
    return {
      rulesVersion: RULES_VERSION,
      totalSkills: parsedEntries.length,
      scannedCount: 0,
      changedCount: 0,
      skipped: true,
      verbose: false,
      missingNegativeBoundaryCount: 0,
      errors: [],
      warnings: [],
      collisions: [],
      tokenTax: { totalMetadataChars: 0, totalMetadataTokens: 0, maxStartupChars: MAX_STARTUP_CHARS, maxStartupTokens: MAX_STARTUP_TOKENS, ceilingPercent: 0, topOffenders: [], skills: [] },
      promptResults: null,
      exitCode: 0,
    };
  }

  const validated = parsedEntries.map((entry) => ({
    ...validateSkillSpec(entry, { requireNegativeBoundary }),
    sourceDir: entry.sourceDir,
  }));
  const missingNegativeBoundaryCount = validated.filter((s) => s.description && !s.hasNegativeBoundary).length;
  const errors = [];
  const warnings = [];
  let totalMetadataChars = 0;
  let totalMetadataTokens = 0;

  const seenSkillNames = new Map();
  for (const s of validated) {
    totalMetadataChars += s.metadataChars;
    totalMetadataTokens += s.metadataTokens;
    if (seenSkillNames.has(s.name)) {
      warnings.push({
        level: 'WARN',
        rule: 'DUPLICATE_SKILL_NAME',
        file: s.relPath,
        line: 1,
        message: `Duplicate skill name "${s.name}" found in both "${seenSkillNames.get(s.name)}" and "${s.sourceDir}".`,
      });
    } else {
      seenSkillNames.set(s.name, s.sourceDir);
    }
    for (const issue of s.issues) {
      if (issue.level === 'ERROR') errors.push(issue);
      else warnings.push(issue);
    }
  }

  const skillStats = validated.map((s) => ({
    name: s.name,
    metadataChars: s.metadataChars,
    metadataTokens: s.metadataTokens,
    bodyLines: s.bodyLines,
    bodyTokens: s.bodyTokens,
  }));
  const topOffenders = [...skillStats]
    .sort((a, b) => b.metadataTokens - a.metadataTokens || b.metadataChars - a.metadataChars || asciiCompare(a.name, b.name))
    .slice(0, 5);
  const ceilingPercent = Math.round((totalMetadataChars / ceilingChars) * 100);

  let runningChars = 0;
  const truncatedSkills = [];
  for (const s of validated) {
    runningChars += s.metadataChars;
    if (runningChars > ceilingChars) {
      truncatedSkills.push(s.name);
    }
  }

  if (totalMetadataChars >= warnChars || totalMetadataTokens >= warnTokens) {
    warnings.push({
      level: 'WARN',
      rule: 'STARTUP_TOKEN_BUDGET',
      file: skillsDir,
      line: 1,
      message: `[${profile.name}] Combined startup metadata is ${totalMetadataChars} chars (~${totalMetadataTokens} tokens, ${ceilingPercent}% of ${ceilingChars}-char ceiling), approaching truncation threshold (${warnChars} chars / ${warnTokens} tokens).`,
    });
  }

  const collisions = validated.length >= 2 ? computePairwiseCollisions(validated) : [];
  for (const col of collisions) {
    const label = col.kind === 'shadowing'
      ? `Shadowing overlap (containment ${col.containment}, jaccard ${col.similarity})`
      : (col.kind === 'tfidf' ? `High TF-IDF trigger overlap (${col.similarity})` : `High trigger overlap (${col.similarity})`);
    warnings.push({
      level: 'WARN',
      rule: 'TRIGGER_COLLISION',
      file: `${col.skillA} <-> ${col.skillB}`,
      line: 1,
      message: `${label} — shared terms: ${col.sharedTerms.join(', ')}.`,
    });
  }

  const dietPlans = [];
  if (planDiet) {
    for (let idx = 0; idx < parsedEntries.length; idx++) {
      const s = validated[idx];
      if (targetPath || s.bodyLines > MAX_BODY_LINES || s.bodyTokens > MAX_BODY_TOKENS) {
        dietPlans.push(planSkillDiet(parsedEntries[idx].parsed, s.relPath, estimateTokens, {
          maxLines: MAX_BODY_LINES,
          maxTokens: MAX_BODY_TOKENS,
        }));
      }
    }
  }

  let evalResults = null;
  if (evalSuitePath) {
    try {
      const rawSuite = JSON.parse(fs.readFileSync(evalSuitePath, 'utf8'));
      const cases = Array.isArray(rawSuite) ? rawSuite : (rawSuite && Array.isArray(rawSuite.cases) ? rawSuite.cases : []);
      evalResults = runEvalSuite(cases, validated, scorePromptAgainstSkills, { minMargin });
    } catch (err) {
      errors.push({
        level: 'ERROR',
        rule: 'EVAL_SUITE_ERROR',
        file: evalSuitePath,
        line: 1,
        message: `Failed to load eval suite: ${err.message}`,
      });
    }
  }

  const promptResults = testPrompt ? scorePromptAgainstSkills(testPrompt, validated) : null;

  const filteredErrors = errors.filter((e) => !policy.ignoreRules.has(e.rule));
  const filteredWarnings = warnings.filter((w) => !policy.ignoreRules.has(w.rule));

  let status = 'clean';
  let exitCode = 0;
  if (filteredErrors.length > 0 || (evalResults && evalResults.failed > 0)) {
    status = 'error';
    exitCode = 2;
  } else if (filteredWarnings.length > 0) {
    status = 'warn';
    exitCode = 1;
  }

  if (canUseCache && cache) {
    cache.schemaVersion = CACHE_SCHEMA_VERSION;
    cache.tokenDiet = {
      rulesVersion: RULES_VERSION,
      strict,
      combinedFrontmatterHash: combinedHash,
      status,
      checkedAt: new Date().toISOString(),
    };
    writeCache(cachePath, cache);
  }

  return {
    rulesVersion: RULES_VERSION,
    totalSkills: validated.length,
    scannedCount: validated.length,
    changedCount: prev && prev.combinedFrontmatterHash === combinedHash ? 0 : validated.length,
    skipped: false,
    verbose,
    missingNegativeBoundaryCount,
    errors: filteredErrors,
    warnings: filteredWarnings,
    collisions,
    tokenTax: {
      client: profile.name,
      totalMetadataChars,
      totalMetadataTokens,
      maxStartupChars: warnChars,
      ceilingChars,
      maxStartupTokens: warnTokens,
      ceilingPercent,
      truncatedSkills,
      topOffenders,
      skills: skillStats,
    },
    dietPlans,
    evalResults,
    promptResults,
    testPrompt: testPrompt ?? null,
    exitCode,
  };
}

export function formatReport(report, options = {}) {
  if (options.json) {
    return JSON.stringify(report, null, 2);
  }

  const lines = [];

  if (report.promptResults) {
    lines.push(`TRIGGER TEST: "${report.testPrompt}"`);
    for (const r of report.promptResults) {
      const details = [];
      if (r.exactNameHit) details.push('exact-name');
      if (r.positiveMatches.length > 0) details.push(`pos: ${r.positiveMatches.join(', ')}`);
      if (r.negativeMatches.length > 0) details.push(`neg: ${r.negativeMatches.join(', ')}`);
      lines.push(`- ${r.verdict} \`${r.name}\` (score ${r.score})${details.length ? ` — ${details.join(' | ')}` : ''}`);
    }
    if (report.errors.length === 0 && report.warnings.length === 0 && !report.evalResults && (!report.dietPlans || report.dietPlans.length === 0)) {
      return lines.join('\n');
    }
    lines.push('');
  }

  if (report.evalResults) {
    const fragNote = report.evalResults.fragileCount > 0 ? `, ${report.evalResults.fragileCount} fragile` : '';
    lines.push(`EVAL SUITE: ${report.evalResults.passed}/${report.evalResults.total} passed (${report.evalResults.failed} failed${fragNote})`);
    for (const res of report.evalResults.results) {
      const icon = !res.passed ? 'FAIL' : (res.fragile ? `PASS [FRAGILE margin=${res.margin} vs \`${res.runnerUp}\`]` : 'PASS');
      const detail = res.passed ? `-> \`${res.actual}\` (${res.verdict})` : res.reasons.join('; ');
      lines.push(`- ${icon}: "${res.prompt}" ${detail}`);
    }
    return lines.join('\n');
  }

  if (report.dietPlans && report.dietPlans.length > 0) {
    lines.push('DIET BLUEPRINT:');
    for (const plan of report.dietPlans) {
      lines.push(`- \`${plan.relPath}\`: ${plan.beforeLines} lines (~${plan.beforeTokens} tok) -> ${plan.afterLines} lines (~${plan.afterTokens} tok, -${plan.percentSaved}%)`);
      for (const mv of plan.moves) {
        lines.push(`  - Move \`## ${mv.heading}\` (line ${mv.startLine}, ${mv.lineCount} lines, ~${mv.tokens} tok) -> \`${mv.suggestedRef}\``);
      }
    }
    lines.push('');
  }

  if (report.errors.length === 0 && report.warnings.length === 0) {
    if (report.skipped) {
      return `OK: ${report.totalSkills} skills verified (0 changed, 0 scanned).`;
    }
    const negNote = report.missingNegativeBoundaryCount > 0
      ? ` (${report.missingNegativeBoundaryCount} without negative boundary; pass --strict to flag)`
      : '';
    const okLine = `OK: ${report.totalSkills} skills verified (${report.changedCount} changed, ${report.scannedCount} scanned, 0 issues, ~${report.tokenTax.totalMetadataTokens} startup tokens).${negNote}`;
    if (report.verbose && report.tokenTax.topOffenders && report.tokenTax.topOffenders.length > 0) {
      const topLines = ['', 'Top startup metadata consumers:'];
      for (const s of report.tokenTax.topOffenders) {
        topLines.push(`- \`${s.name}\`: ~${s.metadataTokens} tokens (${s.metadataChars} chars)`);
      }
      return [okLine, ...topLines].join('\n');
    }
    return okLine;
  }

  lines.push(
    `ISSUES: ${report.totalSkills} skills linted — ${report.errors.length} errors, ${report.warnings.length} warnings (~${report.tokenTax.totalMetadataTokens} startup tokens, ${report.tokenTax.totalMetadataChars} chars)`
  );

  for (const err of report.errors) {
    lines.push(`- ERROR \`${err.rule}\` (${err.file}:${err.line}): ${err.message}`);
  }
  for (const warn of report.warnings) {
    lines.push(`- WARN \`${warn.rule}\` (${warn.file}:${warn.line}): ${warn.message}`);
  }
  const hasBudgetWarn = report.warnings.some((w) => w.rule === 'STARTUP_TOKEN_BUDGET');
  if ((hasBudgetWarn || report.verbose) && report.tokenTax.topOffenders && report.tokenTax.topOffenders.length > 0) {
    lines.push('Top startup metadata consumers:');
    for (const s of report.tokenTax.topOffenders) {
      lines.push(`- \`${s.name}\`: ~${s.metadataTokens} tokens (${s.metadataChars} chars)`);
    }
  }
  if (report.missingNegativeBoundaryCount > 0 && !report.warnings.some((w) => w.rule === 'MISSING_NEGATIVE_BOUNDARY')) {
    lines.push(`- INFO: ${report.missingNegativeBoundaryCount}/${report.totalSkills} skills omit explicit negative boundaries (use --strict or --path to audit).`);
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
    const report = runLint(opts);
    console.log(formatReport(report, { json: opts.json }));
    process.exit(report.exitCode);
  } catch (err) {
    console.error(`ERROR: ${err.message}`);
    process.exit(2);
  }
}
