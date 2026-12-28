export const CLIENT_PROFILES = {
  claude: { name: 'claude', warnChars: 12000, ceilingChars: 15000, warnTokens: 3000 },
  codex: { name: 'codex', warnChars: 12000, ceilingChars: 16000, warnTokens: 3200 },
  antigravity: { name: 'antigravity', warnChars: 14000, ceilingChars: 20000, warnTokens: 4000 },
  cursor: { name: 'cursor', warnChars: 10000, ceilingChars: 12000, warnTokens: 2500 },
};

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function slugifyHeading(heading) {
  const slug = String(heading ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug || 'section';
}

export function planSkillDiet(parsed, relPath, estimateTokensFn, limits = { maxLines: 500, maxTokens: 4000 }) {
  const body = String(parsed?.body ?? '');
  const bodyStartLine = parsed?.bodyStartLine ?? 1;
  const lines = body.length === 0 ? [] : body.split(/\r?\n/);
  const beforeLines = lines.length;
  const beforeTokens = estimateTokensFn(body);

  const sections = [];
  let current = { heading: 'Introduction', level: 1, startIdx: 0, lines: [] };
  let inFence = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      current.lines.push(line);
      continue;
    }
    const hMatch = !inFence ? line.match(/^(#{2,3})\s+(.+?)\s*#*$/) : null;
    if (hMatch) {
      if (current.lines.length > 0 || current.heading !== 'Introduction') {
        sections.push(current);
      }
      current = {
        heading: hMatch[2].trim(),
        level: hMatch[1].length,
        startIdx: i,
        lines: [line],
      };
      continue;
    }
    current.lines.push(line);
  }
  if (current.lines.length > 0) {
    sections.push(current);
  }

  const scored = sections.map((sec) => {
    const text = sec.lines.join('\n');
    const tokens = estimateTokensFn(text);
    const isCore = sec.level === 1 || /^(?:workflow|quick\s*start|overview|rules|usage)$/i.test(sec.heading);
    return {
      heading: sec.heading,
      level: sec.level,
      startLine: bodyStartLine + sec.startIdx,
      lineCount: sec.lines.length,
      tokens,
      movable: !isCore && sec.lines.length >= 10,
      suggestedRef: `references/${slugifyHeading(sec.heading)}.md`,
    };
  });

  let remainingLines = beforeLines;
  let remainingTokens = beforeTokens;
  const moves = [];
  const movableBySize = scored
    .filter((s) => s.movable)
    .sort((a, b) => b.tokens - a.tokens || b.lineCount - a.lineCount || asciiCompare(a.heading, b.heading));

  for (const sec of movableBySize) {
    if (remainingLines <= limits.maxLines && remainingTokens <= limits.maxTokens) break;
    moves.push({
      heading: sec.heading,
      startLine: sec.startLine,
      lineCount: sec.lineCount,
      tokens: sec.tokens,
      suggestedRef: sec.suggestedRef,
    });
    // Replace section inline with a 1-line link stub (~12 tokens)
    remainingLines = Math.max(1, remainingLines - sec.lineCount + 1);
    remainingTokens = Math.max(1, remainingTokens - sec.tokens + 12);
  }

  const percentSaved = beforeTokens > 0
    ? Math.max(0, Math.round(((beforeTokens - remainingTokens) / beforeTokens) * 100))
    : 0;

  return {
    relPath,
    beforeLines,
    beforeTokens,
    afterLines: remainingLines,
    afterTokens: remainingTokens,
    percentSaved,
    moves,
    sections: scored.map(({ heading, level, startLine, lineCount, tokens }) => ({
      heading, level, startLine, lineCount, tokens,
    })),
  };
}

export function computeTfIdfCollisions(skills, helpers, options = {}) {
  const threshold = options.threshold ?? 0.35;
  const shadowThreshold = options.shadowThreshold ?? 0.75;
  const shadowMinTerms = options.shadowMinTerms ?? 4;
  const { splitDescriptionClauses, tokenizeForTrigger } = helpers;

  const valid = skills.filter((s) => s.description && s.description.trim().length > 0);
  const tokenized = valid.map((s) => {
    const clauses = s.clauses ?? splitDescriptionClauses(s.description);
    const positiveText = clauses.positive || s.description;
    return {
      name: s.name,
      tokens: tokenizeForTrigger(positiveText),
    };
  });

  const useTfIdf = tokenized.length >= 4;
  const idfMap = new Map();
  if (useTfIdf) {
    const nDocs = tokenized.length;
    const df = new Map();
    for (const doc of tokenized) {
      for (const term of doc.tokens.allSet) {
        df.set(term, (df.get(term) ?? 0) + 1);
      }
    }
    for (const [term, count] of df.entries()) {
      idfMap.set(term, Math.log((nDocs + 1) / (count + 1)) + 1);
    }
  }

  const weightedJaccard = (setA, setB) => {
    if (setA.size === 0 || setB.size === 0) return { score: 0, shared: [] };
    let sharedWeight = 0;
    let totalWeight = 0;
    const shared = [];
    for (const item of setA) {
      const w = useTfIdf ? (idfMap.get(item) ?? 1) : 1;
      totalWeight += w;
      if (setB.has(item)) {
        sharedWeight += w;
        shared.push(item);
      }
    }
    for (const item of setB) {
      if (!setA.has(item)) {
        totalWeight += useTfIdf ? (idfMap.get(item) ?? 1) : 1;
      }
    }
    shared.sort(asciiCompare);
    return { score: totalWeight === 0 ? 0 : sharedWeight / totalWeight, shared };
  };

  const collisions = [];
  for (let i = 0; i < tokenized.length; i++) {
    for (let j = i + 1; j < tokenized.length; j++) {
      const a = tokenized[i];
      const b = tokenized[j];
      const uni = weightedJaccard(a.tokens.unigramSet, b.tokens.unigramSet);
      const bi = weightedJaccard(a.tokens.bigramSet, b.tokens.bigramSet);
      const comb = weightedJaccard(a.tokens.allSet, b.tokens.allSet);
      const score = Math.max(comb.score, (uni.score * 0.7) + (bi.score * 0.3));
      const minUnigrams = Math.min(a.tokens.unigramSet.size, b.tokens.unigramSet.size);
      const containment = minUnigrams > 0 ? uni.shared.length / minUnigrams : 0;

      const isPrimary = score >= threshold;
      const isShadow = !isPrimary && minUnigrams >= shadowMinTerms && uni.shared.length >= shadowMinTerms && containment >= shadowThreshold;

      if (isPrimary || isShadow) {
        collisions.push({
          skillA: a.name,
          skillB: b.name,
          kind: isPrimary ? (useTfIdf ? 'tfidf' : 'jaccard') : 'shadowing',
          similarity: Number(score.toFixed(3)),
          containment: Number(containment.toFixed(3)),
          sharedTerms: isPrimary ? comb.shared : uni.shared,
        });
      }
    }
  }

  collisions.sort((a, b) => b.similarity - a.similarity || b.containment - a.containment || asciiCompare(a.skillA, b.skillA));
  return collisions;
}

export function runEvalSuite(cases, skills, scoreFn, options = {}) {
  const list = Array.isArray(cases) ? cases : [];
  const minMargin = Number.isFinite(Number(options.minMargin)) ? Number(options.minMargin) : 0.15;
  const results = [];
  let passed = 0;
  let failed = 0;
  let fragileCount = 0;

  for (const tc of list) {
    const prompt = String(tc?.prompt ?? '');
    const ranked = scoreFn(prompt, skills);
    const top = ranked[0] ?? null;
    const runnerUp = ranked[1] ?? null;
    const runnerUpScore = runnerUp ? runnerUp.score : 0;
    const margin = Number(((top ? top.score : 0) - runnerUpScore).toFixed(3));
    const expectedList = tc.expect === null || tc.expect === undefined
      ? null
      : (Array.isArray(tc.expect) ? tc.expect : [tc.expect]);
    const forbidList = Array.isArray(tc.forbid) ? tc.forbid : [];
    const allowWeak = Boolean(tc.allowWeak);

    let ok = true;
    const reasons = [];

    if (expectedList === null) {
      if (top && top.verdict === 'LIKELY_TRIGGER') {
        ok = false;
        reasons.push(`expected no trigger, got "${top.name}" (${top.verdict})`);
      }
    } else if (!top || !expectedList.includes(top.name)) {
      ok = false;
      reasons.push(`expected top skill in [${expectedList.join(', ')}], got "${top ? top.name : 'none'}"`);
    } else if (top.verdict !== 'LIKELY_TRIGGER' && !(allowWeak && top.verdict === 'WEAK_MATCH')) {
      ok = false;
      reasons.push(`expected LIKELY_TRIGGER for "${top.name}", got ${top.verdict}`);
    }

    for (const fName of forbidList) {
      const hit = ranked.find((r) => r.name === fName);
      if (hit && hit.verdict === 'LIKELY_TRIGGER') {
        ok = false;
        reasons.push(`forbidden skill "${fName}" triggered (${hit.score})`);
      }
    }

    const fragile = Boolean(
      ok &&
      expectedList !== null &&
      runnerUp &&
      runnerUp.verdict !== 'SUPPRESSED' &&
      margin < minMargin
    );
    if (fragile) fragileCount++;

    if (ok) passed++;
    else failed++;

    results.push({
      prompt,
      expect: expectedList,
      actual: top ? top.name : null,
      verdict: top ? top.verdict : 'NO_MATCH',
      score: top ? top.score : 0,
      runnerUp: runnerUp ? runnerUp.name : null,
      runnerUpScore,
      margin,
      fragile,
      passed: ok,
      reasons,
    });
  }

  return {
    total: list.length,
    passed,
    failed,
    fragileCount,
    minMargin,
    results,
  };
}
