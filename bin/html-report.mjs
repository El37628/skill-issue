function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll('\'', '&#39;');
}

function gradeBadgeClass(grade) {
  const g = String(grade ?? 'A').toUpperCase();
  if (g === 'A') return 'badge-ok';
  if (g === 'B' || g === 'C') return 'badge-warn';
  return 'badge-risk';
}

function sevBadgeClass(sev) {
  const s = String(sev ?? 'LOW').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'badge-risk';
  if (s === 'MEDIUM') return 'badge-warn';
  return 'badge-ok';
}

export function renderHtmlReport(summary) {
  const statusLabel = summary.exitCode === 0 ? 'PASS' : (summary.exitCode === 1 ? 'WARN' : 'RISK');
  const statusClass = summary.exitCode === 0 ? 'badge-ok' : (summary.exitCode === 1 ? 'badge-warn' : 'badge-risk');
  const generatedAt = escapeHtml(summary.generatedAt ?? new Date().toISOString());
  const rootLabel = escapeHtml(summary.root ?? '.');
  const version = escapeHtml(summary.version ?? '3.0.0');

  const trust = summary.reports?.trust ?? null;
  const tokens = summary.reports?.tokens ?? null;
  const mcp = summary.reports?.mcp ?? null;
  const rules = summary.reports?.rules ?? null;
  const rtfm = summary.reports?.rtfm ?? null;

  const scorecards = trust?.scorecards ?? [];
  const gradeRank = { A: 5, B: 4, C: 3, D: 2, F: 1 };
  let lowestGrade = trust ? 'A' : '—';
  if (scorecards.length > 0) {
    for (const sc of scorecards) {
      if ((gradeRank[sc.grade] ?? 5) < (gradeRank[lowestGrade] ?? 5)) {
        lowestGrade = sc.grade;
      }
    }
  }

  const ceilingPct = tokens?.tokenTax?.ceilingPercent ?? 0;
  const pctWidth = Math.max(0, Math.min(100, ceilingPct));
  const barClass = pctWidth >= 85 ? 'bar-risk' : (pctWidth >= 65 ? 'bar-warn' : 'bar-ok');

  const allFindings = Array.isArray(summary.findings) ? summary.findings : [];
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of allFindings) {
    const s = String(f.severity ?? 'LOW').toUpperCase();
    if (s in counts) counts[s]++;
  }

  const scorecardRows = scorecards.length > 0
    ? scorecards.map((sc) => {
      const flaggedEntry = (trust?.flagged ?? []).find((x) => x.name === sc.name);
      const findingCount = flaggedEntry ? (flaggedEntry.findings?.length ?? 0) : 0;
      const statusText = flaggedEntry ? flaggedEntry.status : 'CLEAN';
      return `<tr>
        <td><code>${escapeHtml(sc.name)}</code></td>
        <td><span class="badge ${gradeBadgeClass(sc.grade)}">${escapeHtml(sc.grade)}</span></td>
        <td>${escapeHtml(sc.score)}/100</td>
        <td>${escapeHtml(statusText)}</td>
        <td>${escapeHtml(findingCount)}</td>
      </tr>`;
    }).join('\n')
    : '<tr><td colspan="5" class="muted">No skill scorecards recorded.</td></tr>';

  const findingRows = allFindings.length > 0
    ? allFindings.map((f) => {
      const sev = String(f.severity ?? 'LOW').toUpperCase();
      const tool = String(f.tool ?? 'audit');
      const loc = `${f.file ?? ''}${f.line ? `:${f.line}` : ''}`;
      return `<tr class="finding-row" data-severity="${escapeHtml(sev)}" data-tool="${escapeHtml(tool)}">
        <td><span class="badge ${sevBadgeClass(sev)}">${escapeHtml(sev)}</span></td>
        <td><code>${escapeHtml(tool)}</code></td>
        <td><code>${escapeHtml(f.rule)}</code></td>
        <td><code>${escapeHtml(loc)}</code></td>
        <td>${escapeHtml(f.message)}</td>
      </tr>`;
    }).join('\n')
    : '<tr><td colspan="5" class="muted">Zero findings across all enabled audits.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>skill-issue Audit Report</title>
<style>
  :root {
    --bg: #f8fafc;
    --card: #ffffff;
    --text: #0f172a;
    --muted: #64748b;
    --border: #e2e8f0;
    --ok-bg: #dcfce7;
    --ok-fg: #166534;
    --warn-bg: #fef9c3;
    --warn-fg: #854d0e;
    --risk-bg: #fee2e2;
    --risk-fg: #991b1b;
    --accent: #2563eb;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --border: #334155;
      --ok-bg: #14532d;
      --ok-fg: #bbf7d0;
      --warn-bg: #713f12;
      --warn-fg: #fef08a;
      --risk-bg: #7f1d1d;
      --risk-fg: #fecaca;
      --accent: #60a5fa;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--border);
  }
  h1 { margin: 0; font-size: 1.5rem; }
  h2 { margin: 24px 0 10px; font-size: 1.15rem; }
  .muted { color: var(--muted); font-size: 0.9rem; }
  .badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.02em;
  }
  .badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
  .badge-risk { background: var(--risk-bg); color: var(--risk-fg); }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
  }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px;
  }
  .kpi-title { font-size: 0.8rem; text-transform: uppercase; color: var(--muted); font-weight: 600; }
  .kpi-value { font-size: 1.5rem; font-weight: 700; margin: 4px 0; }
  .bar-track {
    width: 100%;
    height: 8px;
    border-radius: 4px;
    background: var(--border);
    overflow: hidden;
    margin-top: 6px;
  }
  .bar-fill { height: 100%; }
  .bar-ok { background: #22c55e; }
  .bar-warn { background: #eab308; }
  .bar-risk { background: #ef4444; }
  .filters {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 10px;
    align-items: center;
  }
  select {
    background: var(--card);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 0.9rem;
  }
  .table-wrap {
    overflow-x: auto;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { font-size: 0.8rem; text-transform: uppercase; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.84em;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>skill-issue Audit Report <span class="badge ${statusClass}">${statusLabel}</span></h1>
      <div class="muted">Root: <code>${rootLabel}</code> · Generated: ${generatedAt} · v${version}</div>
    </div>
    <div class="muted">
      CRITICAL: ${counts.CRITICAL} · HIGH: ${counts.HIGH} · MEDIUM: ${counts.MEDIUM} · LOW: ${counts.LOW}
    </div>
  </header>

  <section class="grid">
    <div class="card">
      <div class="kpi-title">Skills Trust</div>
      <div class="kpi-value">${trust ? `${escapeHtml(trust.totalSkills)} skills` : 'Skipped'}</div>
      <div class="muted">Lowest grade: <strong>${escapeHtml(lowestGrade)}</strong></div>
    </div>
    <div class="card">
      <div class="kpi-title">Startup Token Budget</div>
      <div class="kpi-value">${tokens ? `~${escapeHtml(tokens.tokenTax?.totalMetadataTokens ?? 0)} tok` : 'Skipped'}</div>
      <div class="muted">${tokens ? `${escapeHtml(tokens.tokenTax?.totalMetadataChars ?? 0)} chars (${escapeHtml(ceilingPct)}% of ceiling)` : 'Disabled'}</div>
      ${tokens ? `<div class="bar-track"><div class="bar-fill ${barClass}" style="width:${escapeHtml(pctWidth)}%"></div></div>` : ''}
    </div>
    <div class="card">
      <div class="kpi-title">MCP Audit</div>
      <div class="kpi-value">${mcp ? `${escapeHtml(mcp.serverCount ?? 0)} servers` : 'Skipped'}</div>
      <div class="muted">${mcp ? `${escapeHtml(mcp.findings?.length ?? 0)} findings · ~${escapeHtml(mcp.totalTokens ?? 0)} schema tok` : 'Disabled'}</div>
    </div>
    <div class="card">
      <div class="kpi-title">Repo Rules</div>
      <div class="kpi-value">${rules ? `${escapeHtml(rules.fileCount ?? 0)} files` : 'Skipped'}</div>
      <div class="muted">${rules ? `${escapeHtml(rules.findings?.length ?? 0)} findings · ~${escapeHtml(rules.totalTokens ?? 0)} tok` : 'Disabled'}</div>
    </div>
    <div class="card">
      <div class="kpi-title">Dependency Drift</div>
      <div class="kpi-value">${rtfm ? `${escapeHtml(rtfm.findings?.length ?? 0)} drift` : 'Skipped'}</div>
      <div class="muted">${rtfm ? `${escapeHtml(rtfm.manifestCount ?? 0)} manifests inspected` : 'Disabled'}</div>
    </div>
  </section>

  <h2>Skills Trust Scorecard</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>Skill</th><th>Grade</th><th>Score</th><th>Status</th><th>Findings</th></tr>
      </thead>
      <tbody>
        ${scorecardRows}
      </tbody>
    </table>
  </div>

  <h2>Findings (${allFindings.length})</h2>
  <div class="filters">
    <label class="muted" for="sevFilter">Severity:</label>
    <select id="sevFilter">
      <option value="ALL">All</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
    </select>
    <label class="muted" for="toolFilter">Tool:</label>
    <select id="toolFilter">
      <option value="ALL">All</option>
      <option value="trust-issues">trust-issues</option>
      <option value="token-diet">token-diet</option>
      <option value="mcp-diet">mcp-diet</option>
      <option value="rules-diet">rules-diet</option>
      <option value="rtfm">rtfm</option>
    </select>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>Severity</th><th>Tool</th><th>Rule</th><th>Location</th><th>Message</th></tr>
      </thead>
      <tbody id="findingsBody">
        ${findingRows}
      </tbody>
    </table>
  </div>
</div>
<script>
  (function () {
    var sevEl = document.getElementById('sevFilter');
    var toolEl = document.getElementById('toolFilter');
    function applyFilters() {
      var sev = sevEl.value;
      var tool = toolEl.value;
      var rows = document.querySelectorAll('.finding-row');
      for (var i = 0; i < rows.length; i++) {
        var r = rows[i];
        var okSev = sev === 'ALL' || r.getAttribute('data-severity') === sev;
        var okTool = tool === 'ALL' || r.getAttribute('data-tool') === tool;
        r.style.display = (okSev && okTool) ? '' : 'none';
      }
    }
    sevEl.addEventListener('change', applyFilters);
    toolEl.addEventListener('change', applyFilters);
  })();
</script>
</body>
</html>
`;
}
