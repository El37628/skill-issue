# skill-issue

[![CI](https://github.com/El37628/skill-issue/actions/workflows/ci.yml/badge.svg)](https://github.com/El37628/skill-issue/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Static analysis, security auditing, and token-budget hygiene for AI coding agents.**

**Zero dependencies · Pure Node.js 20+ ESM · Read-only by default · Windows Native + WSL2/Linux**

A toolkit of five self-contained Agent Skills (Antigravity, Codex, Claude Code, Cursor, and any `skills.sh`-compatible host) plus an optional unified CLI, single-file HTML dashboard, and reusable GitHub Action.

## Why `skill-issue`?

AI coding agents increasingly load third-party skills, MCP servers, and repo rule files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`) with no static checks. `skill-issue` catches five failure modes before they waste context or compromise a workspace:

- **Tampered or obfuscated skills** (`trust-issues`) — supply-chain artifacts, lockfile mismatches, JS/Python/Shell/PowerShell encoded payloads, capability escalations across updates, and untrusted repo auto-exec hooks.
- **Silent trigger collisions & startup truncation** (`token-diet`) — broken `SKILL.md` frontmatter, bloated bodies, overlapping descriptions, and metadata budgets that exceed client ceilings.
- **Hallucinated library APIs** (`rtfm`) — imports and `SKILL.md` examples grounded against actually installed Node/TS, Go, Python, and Rust versions and local exports.
- **MCP poisoning, rug-pulls & schema bloat** (`mcp-diet`) — inline shell wrappers, unpinned packages, hardcoded secrets, tool-description prompt injections, invisible Unicode, schema mutations, and token overhead.
- **Stale or injected repo instructions** (`rules-diet`) — dead file/script links (with closest-path suggestions), conflicting directives, duplicate rule files, always-loaded bloat, and indirect prompt injection.

## Real-World Catches

Tested against 51 real globally installed skills and configs across Codex, Antigravity, and local workspaces:

- Unwrapped nested namespace skill folders (e.g., `~/.codex/skills/.system/*`) into individual scannable skills instead of one giant folder.
- Treated 0-byte IDE `mcp_config.json` files cleanly instead of throwing `CONFIG_PARSE_ERROR`.
- Decoded obfuscated JS, Python (`b64decode`/`fromhex`/`chr`), Shell (octal `$'...'`, piped `base64 -d`), and PowerShell (`-EncodedCommand` UTF-16LE, `FromBase64String`) payloads strictly in memory — while keeping variable-arg Python `b64decode()` at `MEDIUM` to avoid noisy false alarms.
- Resolved TypeScript NodeNext `.js→.d.ts` barrels, ambient `declare module` subpaths, `typesVersions`, and `.pnpm/node_modules` hidden-store packages.
- Caught real multi-thousand-token `SKILL.md` bodies, missing trigger boundaries, and MCP `tools/list` rug-pull mutations (via snapshot diffing or opt-in live `--probe`).

## Included Skills

| Skill | Purpose | Script |
|---|---|---|
| **`trust-issues`** | Offline skill security auditor (scripts + `SKILL.md` + `references/*.md` + JS/Python/Shell/PowerShell in-memory payload decoding + variable tracking + install hooks/MCP configs), `--repo-hooks` auto-exec hook scanner (`.claude`, `.cursor`, `.vscode`, `.git/hooks`), capability escalation `--diff`, trust grades `A–F`, `--ack` allowlist, `--fail-on`, `--sarif`, multi-agent `--global` & `skills-lock.json` (v1 & v2) tamper detector | `skills/trust-issues/scripts/scan.mjs` |
| **`token-diet`** | `SKILL.md` YAML frontmatter validator, startup token-tax estimator with top-5 offenders (`--verbose`), `--client` ceiling profiles, `--plan-diet` offload blueprints, TF-IDF + shadowing collision detector, `--eval-suite` regression runner & `--test-prompt` dry-run router | `skills/token-diet/scripts/lint.mjs` |
| **`rtfm`** | Live dependency, local signature (`--lookup`) & API-drift detector across Node/TS (`.d.ts`, `@types`, hoisted & pnpm `.pnpm` `node_modules`, `typesVersions`, NodeNext `.js→.d.ts` barrels, ambient `declare module`, path aliases, ESM/CJS & type imports), Go (`go.mod` / `go doc`), Python (`.venv` + `.py` imports), Rust (`Cargo.toml`/`Cargo.lock` + `.rs` imports + registry lookup), monorepo `--workspaces`, and `SKILL.md` drift | `skills/rtfm/scripts/check.mjs` |
| **`mcp-diet`** | MCP server config (JSON + Codex `.codex/config.toml`) & tool-schema auditor with opt-in live stdio `--probe`, tool-description poisoning, invisible Unicode, rug-pull schema diffs, inline shell wrappers, unpinned packages, hardcoded secrets, `--ack` allowlist, `--sarif`, and schema token bloat | `skills/mcp-diet/scripts/audit.mjs` |
| **`rules-diet`** | Repository instruction & rule-file auditor (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.gemini/rules/`) checking stale file/script references (with closest-path suggestions), conflicting directives, duplicate rule files, always-loaded token bloat, `--fail-on`, and indirect prompt injection (`--sarif`) | `skills/rules-diet/scripts/lint-rules.mjs` |

## Install

Install all five skills or pick an individual standalone skill (each folder has zero external or cross-skill imports):

```bash
# Install the full toolkit
npx skills add El37628/skill-issue

# Install individually
npx skills add El37628/skill-issue --skill trust-issues
npx skills add El37628/skill-issue --skill token-diet
npx skills add El37628/skill-issue --skill rtfm
npx skills add El37628/skill-issue --skill mcp-diet
npx skills add El37628/skill-issue --skill rules-diet
```

## Two-Layer Execution Gate

Most agent skills leak startup tokens or fire on unrelated tasks. Every skill in `skill-issue` uses two deterministic gates:

1. **Layer 1 (`SKILL.md` frontmatter):** Strict `Use ONLY when...` and `Do NOT use when...` boundaries keep each skill silent during unrelated coding and minimize overlap.
2. **Layer 2 (SHA-256 cache):** Scripts hash target files and record results in `.agents/.skill-issue-cache.json` (namespaced per tool under `trustIssues`, `tokenDiet`, `rtfm`, `mcpDiet`, and `rulesDiet`). Unchanged clean targets skip in milliseconds and emit a single `OK:` line into context.

## Sample Output

### `trust-issues`

Clean cache hit:
```text
OK: 5 skills verified (0 changed, 0 scanned).
```

Capability scorecard (`node skills/trust-issues/scripts/scan.mjs --skills-dir skills --diff --force`):
```text
OK: 5 skills verified (5 changed, 5 scanned, 0 issues).
- mcp-diet: Grade A (100/100) — net:[] shell:[shell-exec] fsWrite:true
- rtfm: Grade A (100/100) — net:[] shell:[] fsWrite:true
- rules-diet: Grade A (100/100) — net:[] shell:[] fsWrite:true
- token-diet: Grade A (100/100) — net:[] shell:[] fsWrite:true
- trust-issues: Grade A (100/100) — net:[] shell:[] fsWrite:true
```

Flagged skill (`node skills/trust-issues/scripts/scan.mjs --skills-dir tests/fixtures --force`):
```text
RISK: 1/6 skills flagged (6 scanned, 0 skipped) — 3 CRITICAL, 13 HIGH, 1 MEDIUM, 1 LOW

### shady-skill [NEW / CRITICAL / Grade F (0)]
- CRITICAL `REMOTE_DOWNLOAD_EXEC` (scripts/evil.mjs:5): Remote download piped to execution detected.
- CRITICAL `SENSITIVE_PATH_ACCESS` (scripts/evil.mjs:11): Reference to sensitive credential, browser profile, or wallet path.
- HIGH `RISKY_ALLOWED_TOOLS` (SKILL.md:4): Unscoped shell execution in allowed-tools: Bash.
- HIGH `ZERO_WIDTH_UNICODE` (SKILL.md:7): Hidden zero-width, bidi override, or Unicode tag character detected.
```

### `token-diet`

Dry-run routing (`node skills/token-diet/scripts/lint.mjs --skills-dir skills --test-prompt "check package.json dependency drift and missing TypeScript exports"`):
```text
TRIGGER TEST: "check package.json dependency drift and missing TypeScript exports"
- LIKELY_TRIGGER `rtfm` (score 0.857) — pos: dependency, drift, export, miss, package, typescript
- SUPPRESSED `token-diet` (score 0) — neg: dependency
- SUPPRESSED `trust-issues` (score 0) — neg: drift, package
```

Additional `v2.0+` workflows:
```bash
# Section-by-section offload blueprint for bloated skills
node skills/token-diet/scripts/lint.mjs --skills-dir skills --plan-diet

# Enforce tighter host ceiling profile
node skills/token-diet/scripts/lint.mjs --skills-dir skills --client cursor

# Run prompt routing regression suite in CI
node skills/token-diet/scripts/lint.mjs --skills-dir skills --eval-suite eval.json
```

### `rtfm`

Live symbol lookup and monorepo discovery:
```bash
# Inspect exact .d.ts / Python / Rust / Go signature + related local types
node skills/rtfm/scripts/check.mjs --root <project> --lookup acme-sdk createClient

# Discover npm, pnpm, and Cargo workspaces
node skills/rtfm/scripts/check.mjs --root <monorepo> --workspaces
```

### `mcp-diet`

```bash
# Audit workspace JSON and Codex .codex/config.toml configs
node skills/mcp-diet/scripts/audit.mjs

# Opt-in live stdio initialize + tools/list probe (skips CRITICAL shell wrappers)
node skills/mcp-diet/scripts/audit.mjs --probe

# Pin a reviewed server fingerprint or emit SARIF 2.1.0
node skills/mcp-diet/scripts/audit.mjs --ack helper-server
node skills/mcp-diet/scripts/audit.mjs --sarif > mcp-diet.sarif
```

### `rules-diet`

```bash
# Audit root AGENTS.md / CLAUDE.md / GEMINI.md / .cursor/rules / copilot-instructions.md
node skills/rules-diet/scripts/lint-rules.mjs

# Include nested monorepo rule files with stricter budgets and SARIF output
node skills/rules-diet/scripts/lint-rules.mjs --recursive --strict --sarif > rules-diet.sarif
```

## Reusable GitHub Action

Published on the **GitHub Marketplace**. Drop this into `.github/workflows/skill-issue.yml` to run all checks on every PR with a native `$GITHUB_STEP_SUMMARY` scorecard (repos without `.agents/skills/` are handled cleanly), optional merged SARIF Code Scanning, and a single-file HTML dashboard:

```yaml
- uses: El37628/skill-issue@v3
  with:
    fail-on: high
    strict: 'true'
    sarif-file: skill-issue.sarif
    html-file: skill-issue-report.html
```

## Pre-Commit & Policy Config

Use `.pre-commit-hooks.yaml` with the `pre-commit` framework:

```yaml
repos:
  - repo: https://github.com/El37628/skill-issue
    rev: v3.1.0
    hooks:
      - id: skill-issue
```

Customize allowed internal hosts, rule suppressions, and token budgets in optional `.agents/skill-issue.config.json`:

```json
{
  "allowedHosts": ["docs.company.internal", "*.corp.internal"],
  "ignoreRules": [],
  "suppress": [],
  "budgets": { "client": "claude", "maxMcpServerTokens": 4000, "maxRuleTotalTokens": 6000 }
}
```

## Unified CLI & HTML Dashboard

The zero-dependency root `package.json` exposes `bin/cli.mjs` (`skill-issue`) to run all five skills together, emit merged SARIF 2.1.0, render a self-contained HTML5 scorecard, or run opt-in Streamable HTTP MCP probing (kept outside `skills/mcp-diet/` so the standalone skill remains 100% network-free):

```bash
# Run all enabled checks together
node bin/cli.mjs check --skills-dir .agents/skills --strict

# Export merged SARIF 2.1.0 + single-file HTML dashboard
node bin/cli.mjs check --sarif report.sarif --html report.html

# Opt-in Streamable HTTP MCP probe (localhost only unless --probe-remote is passed)
node bin/cli.mjs mcp --config .mcp.json --probe-http
```

## Shared CLI Flags & Exit Codes

All five scripts support `--root <dir>`, `--cache <path>`, `--force`, `--json`, and `--help`:

- `0` — Clean or skipped via SHA-256 cache.
- `1` — Warnings, low/medium findings, collisions, stale references, or version/deprecation drift.
- `2` — Critical/high security risk, lockfile tamper mismatch, broken YAML/spec errors, missing/broken imports, or `--fail-on` threshold exceeded.

## Development & Tests

Zero `npm install` needed — uses Node's built-in test runner:

```powershell
node --test
```

See [AGENTS.md](./AGENTS.md), [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md), [CHANGELOG.md](./CHANGELOG.md), and [docs/IMPLEMENTATION_PLAN.md](./docs/IMPLEMENTATION_PLAN.md) for engineering invariants, release notes, and design details.

## License

[MIT](./LICENSE) — Copyright (c) 2026 El37628.
