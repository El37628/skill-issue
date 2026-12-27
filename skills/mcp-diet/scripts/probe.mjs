import { spawn } from 'node:child_process';

const rev = (s) => [...s].reverse().join('');

function stripTomlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteTomlString(raw) {
  const s = String(raw ?? '').trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1).replace(/\\(.)/g, '$1');
    }
  }
  if (s.length >= 2 && s.startsWith('\'') && s.endsWith('\'')) {
    return s.slice(1, -1);
  }
  return null;
}

function splitTopLevelCommas(inner) {
  const parts = [];
  let current = '';
  let quote = null;
  let depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      current += ch;
      if (quote === '"' && ch === '\\' && i + 1 < inner.length) {
        current += inner[++i];
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
    if (ch === ',' && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function parseTomlKey(rawKey) {
  const s = rawKey.trim();
  const unq = unquoteTomlString(s);
  if (unq !== null) return unq;
  if (/^[A-Za-z0-9_-]+$/.test(s)) return s;
  return null;
}

function splitTablePath(headerText) {
  const parts = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < headerText.length; i++) {
    const ch = headerText[i];
    if (quote) {
      current += ch;
      if (quote === '"' && ch === '\\' && i + 1 < headerText.length) {
        current += innerNext(headerText, ++i);
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '.') {
      const k = parseTomlKey(current);
      if (k === null) return null;
      parts.push(k);
      current = '';
      continue;
    }
    current += ch;
  }
  if (!current.trim()) return null;
  const last = parseTomlKey(current);
  if (last === null) return null;
  parts.push(last);
  return parts;
}

function innerNext(str, idx) {
  return str[idx];
}

function parseTomlValue(rawVal) {
  const s = rawVal.trim();
  if (!s) return { ok: false, value: undefined };
  if (s === 'true') return { ok: true, value: true };
  if (s === 'false') return { ok: true, value: false };
  if (/^[+-]?\d+$/.test(s)) return { ok: true, value: Number(s) };
  if (/^[+-]?\d+\.\d+$/.test(s)) return { ok: true, value: Number(s) };

  const str = unquoteTomlString(s);
  if (str !== null) return { ok: true, value: str };

  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return { ok: true, value: [] };
    const items = splitTopLevelCommas(inner);
    const arr = [];
    for (const item of items) {
      const parsed = parseTomlValue(item);
      if (!parsed.ok) return { ok: false, value: undefined };
      arr.push(parsed.value);
    }
    return { ok: true, value: arr };
  }

  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return { ok: true, value: obj };
    for (const entry of splitTopLevelCommas(inner)) {
      const eq = findTopLevelEquals(entry);
      if (eq === -1) return { ok: false, value: undefined };
      const k = parseTomlKey(entry.slice(0, eq));
      if (k === null) return { ok: false, value: undefined };
      const parsed = parseTomlValue(entry.slice(eq + 1));
      if (!parsed.ok) return { ok: false, value: undefined };
      obj[k] = parsed.value;
    }
    return { ok: true, value: obj };
  }

  return { ok: false, value: undefined };
}

function findTopLevelEquals(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '=') return i;
  }
  return -1;
}

function countUnquotedBrackets(str) {
  let quote = null;
  let delta = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) {
      if (quote === '"' && ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '[') delta++;
    else if (ch === ']') delta--;
  }
  return delta;
}

export function parseCodexTomlMcp(rawText, filePath = 'config.toml') {
  try {
    const lines = String(rawText ?? '').split(/\r?\n/);
    const servers = {};
    let currentServer = null;
    let currentSub = null; // null | 'env' | 'headers'

    for (let i = 0; i < lines.length; i++) {
      let line = stripTomlComment(lines[i]).trim();
      if (!line) continue;

      if (line.startsWith('[')) {
        if (line.startsWith('[[') && line.endsWith(']]')) {
          currentServer = null;
          currentSub = null;
          continue;
        }
        if (!line.endsWith(']')) {
          return { ok: false, servers: {}, error: `Malformed TOML section header at ${filePath}:${i + 1}` };
        }
        const inner = line.slice(1, -1).trim();
        const segs = splitTablePath(inner);
        if (!segs) {
          return { ok: false, servers: {}, error: `Invalid TOML table path at ${filePath}:${i + 1}` };
        }
        if (segs[0] === 'mcp_servers' && segs.length === 2) {
          currentServer = segs[1];
          currentSub = null;
          if (!servers[currentServer]) servers[currentServer] = {};
        } else if (segs[0] === 'mcp_servers' && segs.length === 3 && (segs[2] === 'env' || segs[2] === 'headers')) {
          currentServer = segs[1];
          currentSub = segs[2];
          if (!servers[currentServer]) servers[currentServer] = {};
          if (!servers[currentServer][currentSub]) servers[currentServer][currentSub] = {};
        } else {
          currentServer = null;
          currentSub = null;
        }
        continue;
      }

      const eqIdx = findTopLevelEquals(line);
      if (eqIdx === -1) {
        return { ok: false, servers: {}, error: `Invalid TOML assignment at ${filePath}:${i + 1}` };
      }
      const key = parseTomlKey(line.slice(0, eqIdx));
      if (key === null) {
        return { ok: false, servers: {}, error: `Invalid TOML key at ${filePath}:${i + 1}` };
      }
      let rhs = line.slice(eqIdx + 1).trim();
      if (rhs.startsWith('[')) {
        let depth = countUnquotedBrackets(rhs);
        while (depth > 0 && i + 1 < lines.length) {
          i++;
          const next = stripTomlComment(lines[i]).trim();
          if (!next) continue;
          rhs += ` ${next}`;
          depth += countUnquotedBrackets(next);
        }
        if (depth !== 0) {
          return { ok: false, servers: {}, error: `Unterminated TOML array at ${filePath}:${i + 1}` };
        }
      }

      const parsedVal = parseTomlValue(rhs);
      if (!parsedVal.ok) {
        return { ok: false, servers: {}, error: `Unsupported or malformed TOML value at ${filePath}:${i + 1}` };
      }

      if (!currentServer) continue;
      if (currentSub) {
        servers[currentServer][currentSub][key] = parsedVal.value;
      } else {
        servers[currentServer][key] = parsedVal.value;
      }
    }

    return { ok: true, servers, error: null };
  } catch (err) {
    return { ok: false, servers: {}, error: `Failed to parse TOML config ${filePath}: ${err.message}` };
  }
}

export function probeStdioServer(serverName, cfg, options = {}) {
  const timeoutMs = Math.max(500, Math.min(30000, Number(options.timeoutMs ?? 4000) || 4000));
  const cmd = typeof cfg?.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg?.args) ? cfg.args.map((a) => String(a)) : [];
  if (!cmd) {
    return Promise.resolve({ ok: false, tools: [], error: `Server "${serverName}" has no command to probe.` });
  }

  return new Promise((resolve) => {
    let settled = false;
    let child = null;
    let stdoutBuf = Buffer.alloc(0);
    let initSent = false;
    let listSent = false;
    let stderrTail = '';

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && !child.killed) {
        try {
          child.stdin?.end();
        } catch {
          // Ignore pipe teardown error.
        }
        try {
          child.kill();
        } catch {
          // Ignore process kill race.
        }
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({ ok: false, tools: [], error: `Probe timed out after ${timeoutMs}ms for server "${serverName}".` });
    }, timeoutMs);

    const writeMsg = (obj) => {
      if (!child || !child.stdin || child.stdin.destroyed) return;
      try {
        child.stdin.write(`${JSON.stringify(obj)}\n`);
      } catch {
        // Handled by error/close events.
      }
    };

    const handleMessage = (msg) => {
      if (!msg || typeof msg !== 'object') return;
      if (msg.id === 1 && !listSent) {
        if (msg.error) {
          finish({ ok: false, tools: [], error: `Initialize error from "${serverName}": ${msg.error.message ?? 'unknown'}` });
          return;
        }
        listSent = true;
        writeMsg({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
        writeMsg({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
        return;
      }
      if (msg.id === 2) {
        if (msg.error) {
          finish({ ok: false, tools: [], error: `tools/list error from "${serverName}": ${msg.error.message ?? 'unknown'}` });
          return;
        }
        const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
        finish({ ok: true, tools, error: null });
      }
    };

    const drainBuffer = () => {
      while (stdoutBuf.length > 0 && !settled) {
        const textPrefix = stdoutBuf.subarray(0, Math.min(64, stdoutBuf.length)).toString('utf8');
        if (/^Content-Length:\s*\d+/i.test(textPrefix)) {
          const headerEnd = stdoutBuf.indexOf('\r\n\r\n');
          const lfHeaderEnd = headerEnd === -1 ? stdoutBuf.indexOf('\n\n') : -1;
          const sepIdx = headerEnd !== -1 ? headerEnd : lfHeaderEnd;
          const sepLen = headerEnd !== -1 ? 4 : 2;
          if (sepIdx === -1) return;
          const headerText = stdoutBuf.subarray(0, sepIdx).toString('utf8');
          const lenMatch = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!lenMatch) {
            finish({ ok: false, tools: [], error: `Malformed Content-Length header from "${serverName}".` });
            return;
          }
          const bodyLen = Number(lenMatch[1]);
          if (stdoutBuf.length < sepIdx + sepLen + bodyLen) return;
          const body = stdoutBuf.subarray(sepIdx + sepLen, sepIdx + sepLen + bodyLen).toString('utf8');
          stdoutBuf = stdoutBuf.subarray(sepIdx + sepLen + bodyLen);
          try {
            handleMessage(JSON.parse(body));
          } catch (err) {
            finish({ ok: false, tools: [], error: `Malformed JSON-RPC frame from "${serverName}": ${err.message}` });
            return;
          }
          continue;
        }

        const nlIdx = stdoutBuf.indexOf('\n');
        if (nlIdx === -1) return;
        const line = stdoutBuf.subarray(0, nlIdx).toString('utf8').trim();
        stdoutBuf = stdoutBuf.subarray(nlIdx + 1);
        if (!line) continue;
        if (!line.startsWith('{')) continue;
        try {
          handleMessage(JSON.parse(line));
        } catch (err) {
          finish({ ok: false, tools: [], error: `Malformed JSON-RPC line from "${serverName}": ${err.message}` });
          return;
        }
      }
    };

    try {
      const env = { ...process.env };
      if (cfg.env && typeof cfg.env === 'object') {
        for (const [k, v] of Object.entries(cfg.env)) {
          env[k] = String(v ?? '');
        }
      }
      child = spawn(cmd, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        env,
      });
    } catch (err) {
      finish({ ok: false, tools: [], error: `Failed to start "${serverName}": ${err.message}` });
      return;
    }

    child.on('error', (err) => {
      finish({ ok: false, tools: [], error: `Failed to spawn "${serverName}" (${cmd}): ${err.message}` });
    });

    child.stdout.on('data', (chunk) => {
      stdoutBuf = Buffer.concat([stdoutBuf, chunk]);
      drainBuffer();
    });

    child.stderr.on('data', (chunk) => {
      stderrTail = `${stderrTail}${chunk.toString('utf8')}`.slice(-240);
    });

    child.on('close', (code) => {
      if (!settled) {
        const suffix = stderrTail.trim() ? ` (${stderrTail.trim().replace(/\s+/g, ' ')})` : '';
        finish({ ok: false, tools: [], error: `Server "${serverName}" exited with code ${code ?? 'null'} before returning tools/list.${suffix}` });
      }
    });

    if (!initSent) {
      initSent = true;
      writeMsg({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'mcp-diet', version: '1.1.0' },
        },
      });
    }
  });
}

export function formatMcpSarif(report) {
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
      message: { text: `[${f.server ?? 'mcp'}] ${f.message}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: String(f.file ?? '.mcp.json').replaceAll('\\', '/') },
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
            name: 'mcp-diet',
            version: report.rulesVersion ?? '1.1.0',
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  }, null, 2);
}
