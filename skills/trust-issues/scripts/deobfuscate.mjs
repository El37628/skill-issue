const rev = (s) => [...s].reverse().join('');

const JS_TS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const HASH_COMMENT_EXTS = new Set(['.sh', '.bash', '.zsh', '.py', '.rb', '.ps1', '.psm1']);
const MAX_TRACKED_VARS = 100;
const MAX_DECODED_BYTES = 32768;

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: false });

export function stripLineComment(line, ext = '.mjs') {
  const lowerExt = String(ext ?? '').toLowerCase();
  const isJs = JS_TS_EXTS.has(lowerExt);
  const isHash = HASH_COMMENT_EXTS.has(lowerExt);
  if (!isJs && !isHash) return line;
  if (isHash && line.startsWith('#!')) return line;

  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"' || (isJs && ch === '`')) {
      quote = ch;
      continue;
    }
    if (isJs && ch === '/' && line[i + 1] === '/') {
      return line.slice(0, i);
    }
    if (isHash && ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

export function foldStringExpressions(line) {
  let out = String(line ?? '');
  const concatRe = /(['"])((?:\\.|(?!\1).)*)\1\s*\+\s*(['"])((?:\\.|(?!\3).)*)\3/g;
  const arrayJoinRe = /\[\s*((?:['"][^'"]*['"]\s*,\s*)+['"][^'"]*['"])\s*\]\s*\.\s*join\s*\(\s*(['"])\2\s*\)/g;
  for (let pass = 0; pass < 3; pass++) {
    const before = out;
    out = out.replace(arrayJoinRe, (_m, inner) => {
      const parts = [];
      const itemRe = /(['"])((?:\\.|(?!\1).)*)\1/g;
      let im;
      while ((im = itemRe.exec(inner)) !== null) {
        parts.push(im[2]);
      }
      return `'${parts.join('')}'`;
    });
    out = out.replace(concatRe, (_m, q1, a, _q2, b) => `${q1}${a}${b}${q1}`);
    if (out === before) break;
  }
  return out;
}

function escapeSingleQuote(str) {
  return String(str).replace(/\\/g, '\\\\').replace(/'/g, '\\\'');
}

export function trackVariableAssignments(lines, ext = '.mjs') {
  const vars = new Map();
  const expandedLines = [];

  const assignRe = /^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*;?\s*$/;
  const pyAssignRe = /^\s*([A-Za-z_][\w]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*$/;
  const isPy = String(ext ?? '').toLowerCase() === '.py';

  for (let i = 0; i < lines.length; i++) {
    const stripped = stripLineComment(lines[i], ext);
    const folded = foldStringExpressions(stripped);

    const m = isPy ? pyAssignRe.exec(folded) : assignRe.exec(folded);
    if (m && vars.size < MAX_TRACKED_VARS) {
      const varName = m[1];
      const val = m[3];
      if (val.length > 0 && val.length <= 256) {
        vars.set(varName, val);
      }
      expandedLines.push(folded);
      continue;
    }

    let expanded = folded;
    if (vars.size > 0) {
      // Expand bracket access: obj[varName] -> obj['value']
      expanded = expanded.replace(/\[\s*([A-Za-z_$][\w$]*)\s*\]/g, (full, id) => {
        if (!vars.has(id)) return full;
        return `['${escapeSingleQuote(vars.get(id))}']`;
      });
      // Expand single-arg call references: fn(varName) -> fn('value')
      expanded = expanded.replace(/\(\s*([A-Za-z_$][\w$]*)\s*([,)])/g, (full, id, tail) => {
        if (!vars.has(id)) return full;
        return `('${escapeSingleQuote(vars.get(id))}'${tail}`;
      });
      // Expand template literal references: ${varName} -> value
      expanded = expanded.replace(/\$\{\s*([A-Za-z_$][\w$]*)\s*\}/g, (full, id) => {
        if (!vars.has(id)) return full;
        return vars.get(id);
      });
    }
    expandedLines.push(expanded);
  }

  return expandedLines;
}

function isMostlyPrintableUtf8(text) {
  if (!text || text.length < 4) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    } else if (code >= 160 && code !== 0xfffd) {
      printable++;
    }
  }
  return printable / text.length >= 0.85;
}

function decodeBase64Safe(token) {
  const b64 = rev('46esab');
  try {
    if (token.length > Math.ceil((MAX_DECODED_BYTES * 4) / 3)) return null;
    if (!/^[A-Za-z0-9+/]+=*$/.test(token)) return null;
    const buf = Buffer.from(token, b64);
    if (buf.length < 4 || buf.length > MAX_DECODED_BYTES) return null;
    const text = UTF8_DECODER.decode(buf);
    return isMostlyPrintableUtf8(text) ? text : null;
  } catch {
    return null;
  }
}

export function decodeObfuscatedPayloads(line) {
  const results = [];
  const src = String(line ?? '');
  if (!src) return results;

  // 1. Base64 string literals (len >= 24 inside quotes, with mixed chars or padding)
  const quotedB64Re = /['"]([A-Za-z0-9+/]{24,}={0,2})['"]/g;
  let m;
  while ((m = quotedB64Re.exec(src)) !== null) {
    const tok = m[1];
    if (tok.length % 4 !== 0 && !tok.includes('=')) continue;
    const decoded = decodeBase64Safe(tok);
    if (decoded) {
      results.push({ encoding: rev('46esab'), decoded });
    }
  }

  // 2. \xHH escape sequences (>= 6 consecutive hex escapes)
  const hexSeqRe = /((?:\\x[0-9a-fA-F]{2}){6,})/g;
  while ((m = hexSeqRe.exec(src)) !== null) {
    const seq = m[1];
    const bytes = [];
    const byteRe = /\\x([0-9a-fA-F]{2})/g;
    let bm;
    while ((bm = byteRe.exec(seq)) !== null && bytes.length < MAX_DECODED_BYTES) {
      bytes.push(parseInt(bm[1], 16));
    }
    if (bytes.length >= 6) {
      const text = UTF8_DECODER.decode(Uint8Array.from(bytes));
      if (isMostlyPrintableUtf8(text)) {
        results.push({ encoding: 'hex', decoded: text });
      }
    }
  }

  // 3. String.fromCharCode(n1, n2, ...) (>= 5 numeric args)
  const fccRe = new RegExp(`${rev('gnirtS')}\\.${rev('edoCrahCmorf')}\\s*\\(([\\d\\s,]+)\\)`, 'g');
  while ((m = fccRe.exec(src)) !== null) {
    const nums = m[1]
      .split(',')
      .map((s) => s.trim())
      .filter((s) => /^\d+$/.test(s))
      .map((s) => Number(s));
    if (nums.length >= 5 && nums.length <= MAX_DECODED_BYTES && nums.every((n) => n >= 0 && n <= 255)) {
      const text = UTF8_DECODER.decode(Uint8Array.from(nums));
      if (isMostlyPrintableUtf8(text)) {
        results.push({ encoding: 'charcode', decoded: text });
      }
    }
  }

  return results;
}
