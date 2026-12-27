function isLoopbackUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

function parseJsonOrSse(rawText, contentType = '') {
  const text = String(rawText ?? '').trim();
  if (!text) return null;
  if (contentType.toLowerCase().includes('text/event-stream') || text.startsWith('event:') || text.startsWith('data:')) {
    const lines = text.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i].trim();
      if (!line.startsWith('data:')) continue;
      const payload = line.slice(5).trim();
      if (!payload || payload === '[DONE]') continue;
      try {
        return JSON.parse(payload);
      } catch {
        // Try earlier data line.
      }
    }
    return null;
  }
  return JSON.parse(text);
}

export async function probeHttpMcpServer(serverName, cfg, options = {}) {
  const rawUrl = typeof cfg?.url === 'string' ? cfg.url.trim() : (typeof cfg?.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
  if (!rawUrl) {
    return { ok: false, skipped: true, tools: [], error: `Server "${serverName}" has no HTTP URL to probe.` };
  }
  if (!/^https?:\/\//i.test(rawUrl)) {
    return { ok: false, skipped: true, tools: [], error: `Server "${serverName}" URL scheme is unsupported for HTTP probe.` };
  }
  if (!isLoopbackUrl(rawUrl) && !options.allowRemote) {
    return {
      ok: false,
      skipped: true,
      tools: [],
      error: `Skipped HTTP probe of non-localhost server "${serverName}" (${rawUrl}); pass --probe-remote to opt in.`,
    };
  }

  const timeoutMs = Math.max(500, Math.min(30000, Number(options.timeoutMs ?? 4000) || 4000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const baseHeaders = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (cfg?.headers && typeof cfg.headers === 'object') {
    for (const [k, v] of Object.entries(cfg.headers)) {
      if (v !== undefined && v !== null) baseHeaders[k] = String(v);
    }
  }

  try {
    const initRes = await fetch(rawUrl, {
      method: 'POST',
      headers: baseHeaders,
      signal: controller.signal,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'skill-issue-http-probe', version: '3.0.0' },
        },
      }),
    });
    if (!initRes.ok) {
      return { ok: false, skipped: false, tools: [], error: `HTTP ${initRes.status} on initialize from "${serverName}".` };
    }
    const sessionId = initRes.headers.get('mcp-session-id');
    const initJson = parseJsonOrSse(await initRes.text(), initRes.headers.get('content-type') ?? '');
    if (initJson?.error) {
      return { ok: false, skipped: false, tools: [], error: `Initialize error from "${serverName}": ${initJson.error.message ?? 'unknown'}` };
    }

    const reqHeaders = sessionId ? { ...baseHeaders, 'Mcp-Session-Id': sessionId } : baseHeaders;
    const listRes = await fetch(rawUrl, {
      method: 'POST',
      headers: reqHeaders,
      signal: controller.signal,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
        params: {},
      }),
    });
    if (!listRes.ok) {
      return { ok: false, skipped: false, tools: [], error: `HTTP ${listRes.status} on tools/list from "${serverName}".` };
    }
    const listJson = parseJsonOrSse(await listRes.text(), listRes.headers.get('content-type') ?? '');
    if (listJson?.error) {
      return { ok: false, skipped: false, tools: [], error: `tools/list error from "${serverName}": ${listJson.error.message ?? 'unknown'}` };
    }
    const tools = Array.isArray(listJson?.result?.tools) ? listJson.result.tools : [];
    return { ok: true, skipped: false, tools, error: null };
  } catch (err) {
    const msg = err?.name === 'AbortError'
      ? `HTTP probe timed out after ${timeoutMs}ms for server "${serverName}".`
      : `HTTP probe failed for "${serverName}": ${err.message}`;
    return { ok: false, skipped: false, tools: [], error: msg };
  } finally {
    clearTimeout(timer);
  }
}
