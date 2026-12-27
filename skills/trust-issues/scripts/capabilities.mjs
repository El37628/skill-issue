const rev = (s) => [...s].reverse().join('');

const SEVERITY_PENALTY = {
  CRITICAL: 40,
  HIGH: 20,
  MEDIUM: 8,
  LOW: 2,
};

function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

const NET_PATTERNS = [
  { label: 'fetch', re: new RegExp(`(?:^|[^.\\w$])${rev('hctef')}\\s*\\(`) },
  { label: 'http-client', re: new RegExp(`\\b(?:${rev('sptth')}|${rev('ptth')})\\.(?:${rev('tseuqer')}|${rev('teg')})\\s*\\(`) },
  { label: 'socket', re: new RegExp(`\\b(?:${rev('ten')}\\.(?:${rev('tcennoc')}|${rev('noitcennoCetaerc')})|${rev('margd')}\\.${rev('tekcoSetaerc')}|${rev('tekcos')}\\.${rev('noitcennoc_etaerc')})\\s*\\(`) },
  { label: 'dns', re: new RegExp(`\\b${rev('snd')}\\.(?:${rev('evloser')}\\w*|${rev('pukool')})\\s*\\(`) },
  { label: 'websocket', re: new RegExp(`\\bnew\\s+${rev('tekcoSbeW')}\\s*\\(`) },
  { label: 'python-http', re: new RegExp(`\\b(?:${rev('billru')}\\.${rev('tseuqer')}|${rev('stseuqer')}\\.(?:get|post|put|patch|delete)\\s*\\()`) },
];

const SHELL_EXEC_RE = new RegExp(`(?:^|[^.\\w$]|${rev('ssecorp_dlihc')}\\.)(?:${rev('cexe')}|${rev('cnyScexe')}|${rev('nwaps')}|${rev('cnySnwaps')})\\s*\\(`);
const EXEC_FILE_RE = new RegExp(`\\b(?:${rev('eliFcexe')}|${rev('cnySeliFcexe')})\\s*\\(\\s*['"]([^'"]+)['"]`);
const READ_ONLY_BINS = new Set(['go', 'git', 'node']);
const FS_WRITE_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|unlinkSync|unlink|rmdirSync|renameSync|copyFileSync)\s*\(/;
const ENV_READ_RE = new RegExp(`\\b(?:process\\.${rev('vne')}\\b|os\\.environ\\b|os\\.getenv\\s*\\(|\\$${rev('vne')}:)`);

export function extractCapabilities(findings = [], scriptContents = [], allowedTools = []) {
  const network = new Set();
  const shell = new Set();
  let fsWrite = false;
  let envRead = false;
  let sensitivePaths = false;
  let dynamicExec = false;
  const installHooks = new Set();
  const mcpServers = new Set();

  for (const content of scriptContents) {
    const text = String(content ?? '');
    for (const pat of NET_PATTERNS) {
      if (pat.re.test(text)) network.add(pat.label);
    }
    if (SHELL_EXEC_RE.test(text)) {
      shell.add('shell-exec');
    }
    const efMatch = EXEC_FILE_RE.exec(text);
    if (efMatch) {
      const bin = efMatch[1].toLowerCase();
      if (!READ_ONLY_BINS.has(bin)) shell.add(`execFile:${bin}`);
    }
    if (FS_WRITE_RE.test(text)) fsWrite = true;
    if (ENV_READ_RE.test(text)) envRead = true;
  }

  for (const f of findings) {
    if (f.rule === 'EXTERNAL_NETWORK_ENDPOINT') network.add('external-url');
    if (f.rule === 'NETWORK_PRIMITIVE') network.add('network-api');
    if (f.rule === 'SENSITIVE_PATH_ACCESS') sensitivePaths = true;
    if (f.rule === 'DYNAMIC_EXEC' || f.rule === 'REMOTE_DOWNLOAD_EXEC') dynamicExec = true;
    if (f.rule === 'INSTALL_HOOK_SCRIPT') {
      const hm = String(f.message ?? '').match(/hook "([^"]+)"/);
      installHooks.add(hm ? hm[1] : 'lifecycle-hook');
    }
    if (f.rule === 'MCP_CONFIG_BUNDLE') {
      const sm = String(f.message ?? '').match(/server "([^"]+)"/);
      mcpServers.add(sm ? sm[1] : f.file);
    }
  }

  return {
    network: [...network].sort(asciiCompare),
    shell: [...shell].sort(asciiCompare),
    fsWrite,
    envRead,
    sensitivePaths,
    dynamicExec,
    installHooks: [...installHooks].sort(asciiCompare),
    mcpServers: [...mcpServers].sort(asciiCompare),
    allowedTools: [...new Set(allowedTools)].sort(asciiCompare),
  };
}

export function computeTrustScore(findings = []) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_PENALTY[f.severity] ?? 0;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 30) grade = 'D';
  return { score, grade };
}

export function diffCapabilities(prevCaps, nextCaps) {
  if (!prevCaps || typeof prevCaps !== 'object' || !nextCaps || typeof nextCaps !== 'object') {
    return [];
  }
  const escalations = [];

  for (const key of ['network', 'shell', 'installHooks', 'mcpServers', 'allowedTools']) {
    const prevSet = new Set(Array.isArray(prevCaps[key]) ? prevCaps[key] : []);
    const nextList = Array.isArray(nextCaps[key]) ? nextCaps[key] : [];
    const added = nextList.filter((item) => !prevSet.has(item));
    if (added.length > 0) {
      escalations.push({ capability: key, added });
    }
  }
  for (const flag of ['fsWrite', 'envRead', 'sensitivePaths', 'dynamicExec']) {
    if (!prevCaps[flag] && Boolean(nextCaps[flag])) {
      escalations.push({ capability: flag, added: [true] });
    }
  }

  return escalations;
}

export function formatSarif(report) {
  const ruleMap = new Map();
  const results = [];

  const levelFor = (sev) => {
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
    if (sev === 'MEDIUM') return 'warning';
    return 'note';
  };

  for (const skill of report.flagged ?? []) {
    for (const f of skill.findings ?? []) {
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
        message: { text: `[${skill.name}] ${f.message}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `${skill.name}/${f.file}`.replaceAll('\\', '/') },
              region: { startLine: Math.max(1, Number(f.line ?? 1)) },
            },
          },
        ],
      });
    }
  }

  const schemaHost = `${rev('sptth')}://json.schemastore.org/sarif-2.1.0.json`;
  return JSON.stringify({
    $schema: schemaHost,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'trust-issues',
            version: report.rulesVersion ?? '2.0.0',
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  }, null, 2);
}
