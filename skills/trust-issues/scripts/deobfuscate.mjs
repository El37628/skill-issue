const rev = (s) => [...s].reverse().join('');

const JS_TS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const HASH_COMMENT_EXTS = new Set(['.sh', '.bash', '.zsh', '.py', '.rb', '.ps1', '.psm1']);
const SHELL_EXTS = new Set(['.sh', '.bash', '.zsh']);
const PS_EXTS = new Set(['.ps1', '.psm1']);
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

  const lowerExt = String(ext ?? '').toLowerCase();
  const assignRe = /^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*;?\s*$/;
  const pyAssignRe = /^\s*([A-Za-z_][\w]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*$/;
  const shAssignRe = /^\s*(?:export\s+)?([A-Za-z_][\w]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*;?\s*$/;
  const psAssignRe = /^\s*\$([A-Za-z_][\w]*)\s*=\s*(['"])((?:\\.|(?!\2).)*)\2\s*;?\s*$/;

  const isPy = lowerExt === '.py';
  const isShell = SHELL_EXTS.has(lowerExt);
  const isPs = PS_EXTS.has(lowerExt);

  for (let i = 0; i < lines.length; i++) {
    const stripped = stripLineComment(lines[i], ext);
    const folded = foldStringExpressions(stripped);

    let m = null;
    if (isPy) m = pyAssignRe.exec(folded);
    else if (isShell) m = shAssignRe.exec(folded);
    else if (isPs) m = psAssignRe.exec(folded);
    else m = assignRe.exec(folded);

    if (m && vars.size < MAX_TRACKED_VARS) {
      const varName = isPs ? m[1].toLowerCase() : m[1];
      const val = m[3];
      if (val.length > 0 && val.length <= 256) {
        vars.set(varName, val);
      }
      expandedLines.push(folded);
      continue;
    }

    let expanded = folded;
    if (vars.size > 0) {
      if (isShell) {
        expanded = expanded.replace(/\$\{([A-Za-z_][\w]*)\}|\$([A-Za-z_][\w]*)/g, (full, braced, bare) => {
          const id = braced ?? bare;
          return vars.has(id) ? vars.get(id) : full;
        });
      } else if (isPs) {
        expanded = expanded.replace(/\$\{?([A-Za-z_][\w]*)\}?/g, (full, id) => {
          const key = id.toLowerCase();
          return vars.has(key) ? vars.get(key) : full;
        });
      } else {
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

function decodeBase64Safe(token, options = {}) {
  const b64 = rev('46esab');
  const preferUtf16 = Boolean(options.preferUtf16);
  const minLen = Number(options.minLen ?? 4);
  try {
    let normalized = String(token).replace(/[\s]/g, '');
    if (options.urlsafe) {
      normalized = normalized.replace(/-/g, '+').replace(/_/g, '/');
    }
    if (!/^[A-Za-z0-9+/]+=*$/.test(normalized)) return null;
    if (normalized.length % 4 !== 0 && !normalized.includes('=')) {
      while (normalized.length % 4 !== 0) normalized += '=';
    }
    if (normalized.length > Math.ceil((MAX_DECODED_BYTES * 4) / 3)) return null;
    const buf = Buffer.from(normalized, b64);
    if (buf.length < minLen || buf.length > MAX_DECODED_BYTES) return null;

    if (preferUtf16 && buf.length >= 8 && buf.length % 2 === 0) {
      const u16 = buf.toString('utf16le');
      if (!u16.includes('\0') && isMostlyPrintableUtf8(u16)) {
        return u16;
      }
    }

    const text = UTF8_DECODER.decode(buf);
    if (isMostlyPrintableUtf8(text)) return text;

    if (!preferUtf16 && buf.length >= 8 && buf.length % 2 === 0) {
      const u16 = buf.toString('utf16le');
      if (!u16.includes('\0') && isMostlyPrintableUtf8(u16)) {
        return u16;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function decodeHexPairs(hexStr) {
  const clean = String(hexStr).replace(/\s+/g, '');
  if (clean.length < 12 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const bytes = [];
  for (let i = 0; i < clean.length && bytes.length < MAX_DECODED_BYTES; i += 2) {
    bytes.push(parseInt(clean.slice(i, i + 2), 16));
  }
  const text = UTF8_DECODER.decode(Uint8Array.from(bytes));
  return isMostlyPrintableUtf8(text) ? text : null;
}

export function decodeObfuscatedPayloads(line) {
  const results = [];
  const seen = new Set();
  const src = String(line ?? '');
  if (!src) return results;

  const pushDecoded = (encoding, decoded) => {
    if (!decoded) return;
    const key = `${encoding}\0${decoded}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ encoding, decoded });
  };

  const b64Tok = rev('46esab');
  const pyB64Fn = `${rev('edoced46b_efaslru')}|${rev('edoced46b')}`;
  const psFromB64 = rev('gnirtS46esaBmorF');
  const psEncCmd = `${rev('dnammocdedocne')}|enc|e`;

  // 1. Base64 string literals (len >= 24 inside quotes)
  const quotedB64Re = /['"]([A-Za-z0-9+/]{24,}={0,2})['"]/g;
  let m;
  while ((m = quotedB64Re.exec(src)) !== null) {
    const tok = m[1];
    if (tok.length % 4 !== 0 && !tok.includes('=')) continue;
    pushDecoded(b64Tok, decodeBase64Safe(tok));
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
        pushDecoded('hex', text);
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
        pushDecoded('charcode', text);
      }
    }
  }

  // 4. Python b64decode / urlsafe_b64decode
  const pyB64Re = new RegExp(`\\b(?:${pyB64Fn})\\s*\\(\\s*b?['"]([A-Za-z0-9+/=_-]{12,})['"]\\s*\\)`, 'g');
  while ((m = pyB64Re.exec(src)) !== null) {
    pushDecoded(`py-${b64Tok}`, decodeBase64Safe(m[1], { urlsafe: true }));
  }

  // 5. Python bytes.fromhex / bytearray.fromhex
  const pyHexRe = /\b(?:bytes|bytearray)\.fromhex\s*\(\s*['"]([0-9a-fA-F\s]{12,})['"]\s*\)/g;
  while ((m = pyHexRe.exec(src)) !== null) {
    pushDecoded('py-hex', decodeHexPairs(m[1]));
  }

  // 6. Python chr() joins
  const pyChrListRe = /join\s*\(\s*\[\s*((?:chr\s*\(\s*\d+\s*\)\s*,\s*){4,}chr\s*\(\s*\d+\s*\))\s*\]\s*\)/g;
  while ((m = pyChrListRe.exec(src)) !== null) {
    const nums = [...m[1].matchAll(/chr\s*\(\s*(\d+)\s*\)/g)].map((x) => Number(x[1]));
    if (nums.length >= 5 && nums.length <= MAX_DECODED_BYTES && nums.every((n) => n >= 0 && n <= 255)) {
      const text = UTF8_DECODER.decode(Uint8Array.from(nums));
      if (isMostlyPrintableUtf8(text)) pushDecoded('py-chr', text);
    }
  }
  const pyChrGenRe = /join\s*\(\s*(?:chr\s*\(\s*[A-Za-z_]\w*\s*\)\s+for\s+[A-Za-z_]\w*\s+in|map\s*\(\s*chr\s*,)\s*[\[(]([\d\s,]+)[\])]\s*\)/g;
  while ((m = pyChrGenRe.exec(src)) !== null) {
    const nums = m[1].split(',').map((s) => s.trim()).filter((s) => /^\d+$/.test(s)).map((s) => Number(s));
    if (nums.length >= 5 && nums.length <= MAX_DECODED_BYTES && nums.every((n) => n >= 0 && n <= 255)) {
      const text = UTF8_DECODER.decode(Uint8Array.from(nums));
      if (isMostlyPrintableUtf8(text)) pushDecoded('py-chr', text);
    }
  }

  // 7. Shell ANSI-C octal $'\143\165...' (>= 6 octal escapes)
  const shOctRe = /\$'((?:\\[0-3]?[0-7]{2,3}){6,})'/g;
  while ((m = shOctRe.exec(src)) !== null) {
    const bytes = [];
    const octRe = /\\([0-3]?[0-7]{2,3})/g;
    let om;
    while ((om = octRe.exec(m[1])) !== null && bytes.length < MAX_DECODED_BYTES) {
      const code = parseInt(om[1], 8);
      if (code >= 0 && code <= 255) bytes.push(code);
    }
    if (bytes.length >= 6) {
      const text = UTF8_DECODER.decode(Uint8Array.from(bytes));
      if (isMostlyPrintableUtf8(text)) pushDecoded('sh-octal', text);
    }
  }

  // 8. Shell piped base64: echo <b64> | base64 -d/-D/--decode
  const shB64Re = new RegExp(`\\becho\\s+(?:-[neE]+\\s+)?['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?\\s*\\|\\s*${b64Tok}\\s+(?:-d|-D|--decode)\\b`, 'gi');
  while ((m = shB64Re.exec(src)) !== null) {
    pushDecoded(`sh-${b64Tok}`, decodeBase64Safe(m[1]));
  }

  // 9. PowerShell -EncodedCommand / -enc / -e <b64> (UTF-16LE preferred)
  const psEncRe = new RegExp(`(?:^|\\s)-(?:${psEncCmd})\\s+['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?`, 'gi');
  while ((m = psEncRe.exec(src)) !== null) {
    pushDecoded(`ps-${b64Tok}`, decodeBase64Safe(m[1], { preferUtf16: true }));
  }

  // 10. PowerShell [Convert]::FromBase64String('...')
  const psConvRe = new RegExp(`::${psFromB64}\\s*\\(\\s*['"]([A-Za-z0-9+/]{16,}={0,2})['"]\\s*\\)`, 'gi');
  while ((m = psConvRe.exec(src)) !== null) {
    pushDecoded(`ps-${b64Tok}`, decodeBase64Safe(m[1], { preferUtf16: true }));
  }

  return results;
}
