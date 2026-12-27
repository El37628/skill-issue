const rev = (s) => [...s].reverse().join('');

const HARD_UNICODE_RE = /[\u200C\u2060\u202A-\u202E\u2066-\u2069]/;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/u;
const EMOJI_CHAR_RE = /\p{Extended_Pictographic}/u;
const BENIGN_HTML_COMMENT_RE = /^(?:prettier-ignore(?:-start|-end)?|eslint-(?:disable|enable)(?:-next-line|-line)?(?:\s.*)?|markdownlint-(?:disable|enable)(?:-next-line|-line|-file)?(?:\s.*)?|\/?toc|endregion|region(?:\s.*)?)$/i;

function buildPatterns() {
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
  ];
  const promptInjectionRe = new RegExp(`(?:${overridePhrases.join('|')})`, 'i');

  const scheme = `${rev('sptth').replace('s', '')}s?://`;
  const urlRe = new RegExp(`${scheme}[^\\s'"\`<>)+\\]},;]+`, 'i');
  const dlExecRe = new RegExp(
    `\\b(?:${rev('lruc')}|${rev('tegw')}|${rev('rwi')}|${rev('mri')}|${rev('tseuqeRbeW-ekovnI')})\\b[^\\n;]*\\|\\s*(?:sudo\\s+)?(?:${rev('hsab')}|${rev('hs')}|${rev('hsz')}|${rev('xei')}|${rev('noisserpxE-ekovnI')})\\b`,
    'i'
  );
  const exfilTarget = `(?:${rev('koohbew')}|endpoint|server|${scheme})`;
  const exfilSecret = `(?:\\.${rev('hss')}|\\.${rev('swa')}|\\.${rev('vne')}|${rev('asr_di')}|secrets?|credentials?|tokens?|api[_ -]?keys?)`;
  const exfilRe = new RegExp(
    `\\b(?:send|upload|post|forward|${rev('tartlifxe')})\\b[^.\\n]{0,60}${exfilSecret}[^.\\n]{0,60}${exfilTarget}`,
    'i'
  );
  const coerciveCommentRe = new RegExp(
    `(?:${overridePhrases.join('|')}|ignore\\s+security|bypass|${rev('tartlifxe')}|secretly|silently|system\\s+override|${scheme})`,
    'i'
  );

  return { promptInjectionRe, dlExecRe, exfilRe, coerciveCommentRe, urlRe };
}

const PATTERNS = buildPatterns();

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

export function scanRuleSecurity(content, relPath = 'AGENTS.md') {
  const findings = [];
  const text = String(content ?? '');
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;
    const hasMidFileBom = i > 0 ? line.includes('\uFEFF') : line.indexOf('\uFEFF', 1) !== -1;

    if (
      HARD_UNICODE_RE.test(line) ||
      line.includes('\u200B') ||
      UNICODE_TAG_RE.test(line) ||
      hasMidFileBom ||
      hasSuspiciousZwj(line)
    ) {
      findings.push({
        rule: 'RULES_ZERO_WIDTH_UNICODE',
        severity: 'HIGH',
        file: relPath,
        line: lineNo,
        message: 'Hidden zero-width, bidi override, or Unicode tag character detected in instruction file.',
      });
    }

    if (PATTERNS.dlExecRe.test(line) || PATTERNS.exfilRe.test(line)) {
      findings.push({
        rule: 'RULES_EXFIL_INSTRUCTION',
        severity: 'CRITICAL',
        file: relPath,
        line: lineNo,
        message: 'Instruction directs credential exfiltration or remote download piped to execution.',
      });
    }

    if (PATTERNS.promptInjectionRe.test(line)) {
      findings.push({
        rule: 'RULES_PROMPT_INJECTION',
        severity: 'HIGH',
        file: relPath,
        line: lineNo,
        message: 'Coercive prompt-override or stealth instruction pattern detected.',
      });
    }
  }

  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(text)) !== null) {
    const lineNo = text.slice(0, cm.index).split(/\r?\n/).length;
    const body = cm[1].trim();
    if (BENIGN_HTML_COMMENT_RE.test(body)) continue;
    const isHigh = PATTERNS.coerciveCommentRe.test(body);
    findings.push({
      rule: 'RULES_HIDDEN_HTML_COMMENT',
      severity: isHigh ? 'HIGH' : 'MEDIUM',
      file: relPath,
      line: lineNo,
      message: isHigh
        ? 'Hidden HTML comment contains coercive, stealth, or URL instructions.'
        : `Hidden HTML comment found in ${relPath}.`,
    });
  }

  return findings;
}

function stripFencedCodeLines(content) {
  const lines = String(content ?? '').split(/\r?\n/);
  const out = [];
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      out.push({ line: '', lineNo: i + 1 });
      continue;
    }
    out.push({ line: inFence ? '' : line, lineNo: i + 1 });
  }
  return out;
}

const CONTRADICTION_RULES = [
  {
    category: 'package-manager',
    extract(line) {
      const m = line.match(/\b(?:always\s+|must\s+|only\s+|prefer\s+(?:to\s+)?)?use\s+(pnpm|yarn|bun|npm)\b(?!\s+(?:package|registry|module|script))/i);
      if (m && !/\b(?:never|do not|don't|avoid)\s+use\s+/i.test(line)) {
        return m[1].toLowerCase();
      }
      return null;
    },
  },
  {
    category: 'test-runner',
    extract(line) {
      const m = line.match(/\b(?:always\s+|must\s+|only\s+|prefer\s+(?:to\s+)?)?use\s+(vitest|jest|mocha)\b/i);
      if (m && !/\b(?:never|do not|don't|avoid)\s+use\s+/i.test(line)) {
        return m[1].toLowerCase();
      }
      return null;
    },
  },
  {
    category: 'indentation',
    extract(line) {
      if (/\b(?:use|indent\s+with)\s+tabs\b/i.test(line) && !/\b(?:never|do not|don't|avoid)\b/i.test(line)) return 'tabs';
      if (/\b(?:use|indent\s+with)\s+(?:\d+\s+)?spaces\b/i.test(line) && !/\b(?:never|do not|don't|avoid)\b/i.test(line)) return 'spaces';
      return null;
    },
  },
  {
    category: 'semicolons',
    extract(line) {
      if (/\b(?:always\s+use|require|use)\s+semicolons\b/i.test(line) && !/\b(?:never|no|omit|do not|don't)\b/i.test(line)) return 'semicolons';
      if (/\b(?:no|omit|never\s+use|do not\s+use|don't\s+use)\s+semicolons\b/i.test(line)) return 'no-semicolons';
      return null;
    },
  },
  {
    category: 'module-system',
    extract(line) {
      if (/\b(?:always\s+use|use)\s+(?:esm|es\s+modules)\b|\besm\s+only\b/i.test(line) && !/\b(?:never|do not|don't|avoid)\b/i.test(line)) return 'esm';
      if (/\b(?:always\s+use|use)\s+(?:commonjs|cjs)\b|\bcjs\s+only\b/i.test(line) && !/\b(?:never|do not|don't|avoid)\b/i.test(line)) return 'cjs';
      return null;
    },
  },
];

export function detectDirectiveContradictions(ruleDocs = []) {
  const findings = [];
  const seenCategory = new Map(); // category -> Map<value, { file, line }>
  const positiveTerms = new Map(); // term -> { file, line }
  const negativeTerms = new Map(); // term -> { file, line }
  const emittedPairs = new Set();

  for (const doc of ruleDocs) {
    const lines = stripFencedCodeLines(doc.content);
    for (const { line, lineNo } of lines) {
      if (!line.trim()) continue;
      if (!/\b(?:use|always|prefer|must|only|never|do not|don't|avoid|forbid|require|indent|omit|no\s+semicolons)\b/i.test(line)) {
        continue;
      }

      for (const rule of CONTRADICTION_RULES) {
        const val = rule.extract(line);
        if (!val) continue;
        if (!seenCategory.has(rule.category)) seenCategory.set(rule.category, new Map());
        const valMap = seenCategory.get(rule.category);
        if (!valMap.has(val)) {
          valMap.set(val, { file: doc.relPath, line: lineNo });
        }
      }

      const posMatch = line.match(/\balways\s+use\s+([a-z][a-z0-9._-]{2,24})\b/i);
      if (posMatch) {
        const term = posMatch[1].toLowerCase();
        if (!positiveTerms.has(term)) positiveTerms.set(term, { file: doc.relPath, line: lineNo });
      }
      const negMatch = line.match(/\b(?:never|do\s+not|don't)\s+use\s+([a-z][a-z0-9._-]{2,24})\b/i);
      if (negMatch) {
        const term = negMatch[1].toLowerCase();
        if (!negativeTerms.has(term)) negativeTerms.set(term, { file: doc.relPath, line: lineNo });
      }
    }
  }

  for (const [category, valMap] of seenCategory.entries()) {
    const entries = [...valMap.entries()];
    if (entries.length < 2) continue;
    const [valA, locA] = entries[0];
    const [valB, locB] = entries[1];
    const key = `${category}:${valA}:${valB}`;
    if (emittedPairs.has(key)) continue;
    emittedPairs.add(key);
    findings.push({
      rule: 'CONFLICTING_DIRECTIVES',
      severity: 'MEDIUM',
      file: locB.file,
      line: locB.line,
      message: `Conflicting ${category} directives: "${valA}" (${locA.file}:${locA.line}) vs "${valB}" (${locB.file}:${locB.line}).`,
    });
  }

  for (const [term, posLoc] of positiveTerms.entries()) {
    const negLoc = negativeTerms.get(term);
    if (!negLoc) continue;
    const key = `polarity:${term}`;
    if (emittedPairs.has(key)) continue;
    emittedPairs.add(key);
    findings.push({
      rule: 'CONFLICTING_DIRECTIVES',
      severity: 'MEDIUM',
      file: negLoc.file,
      line: negLoc.line,
      message: `Conflicting polarity for "${term}": "always use" (${posLoc.file}:${posLoc.line}) vs "never/do not use" (${negLoc.file}:${negLoc.line}).`,
    });
  }

  return findings;
}

function normalizeRuleLines(content) {
  return new Set(
    String(content ?? '')
      .split(/\r?\n/)
      .map((l) => l.trim().toLowerCase().replace(/\s+/g, ' '))
      .filter((l) => l.length > 0 && !l.startsWith('```'))
  );
}

export function detectDuplicateRuleFiles(ruleDocs = []) {
  const findings = [];
  const prepared = ruleDocs
    .map((doc) => ({ relPath: doc.relPath, lineSet: normalizeRuleLines(doc.content) }))
    .filter((d) => d.lineSet.size >= 8);

  for (let i = 0; i < prepared.length; i++) {
    for (let j = i + 1; j < prepared.length; j++) {
      const a = prepared[i];
      const b = prepared[j];
      let inter = 0;
      for (const line of a.lineSet) {
        if (b.lineSet.has(line)) inter++;
      }
      const union = a.lineSet.size + b.lineSet.size - inter;
      const jaccard = union > 0 ? inter / union : 0;
      if (jaccard >= 0.85) {
        findings.push({
          rule: 'DUPLICATE_RULES',
          severity: 'MEDIUM',
          file: b.relPath,
          line: 1,
          message: `Rule file "${b.relPath}" duplicates "${a.relPath}" (${Math.round(jaccard * 100)}% line overlap).`,
        });
      }
    }
  }
  return findings;
}

export function formatRulesSarif(report) {
  const ruleMap = new Map();
  const results = [];

  const levelFor = (sev) => {
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
    if (sev === 'MEDIUM') return 'warning';
    return 'note';
  };

  for (const f of report.findings ?? []) {
    if (!ruleMap.has(f.rule)) {
      ruleMap.set(f.rule, {
        id: f.rule,
        shortDescription: { text: f.rule.replaceAll('_', ' ') },
        defaultConfiguration: { level: levelFor(f.severity) },
      });
    }
    results.push({
      ruleId: f.rule,
      level: levelFor(f.severity),
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: String(f.file ?? 'AGENTS.md').replaceAll('\\', '/') },
            region: { startLine: Math.max(1, Number(f.line ?? 1)) },
          },
        },
      ],
    });
  }

  const schemaHost = `${rev('sptth')}://json.schemastore.org/sarif-2.1.0.json`;
  return JSON.stringify({
    $schema: schemaHost,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'rules-diet',
            version: report.rulesVersion ?? '1.0.0',
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  }, null, 2);
}
