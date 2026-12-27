# skill-issue

[![CI](https://github.com/El37628/skill-issue/actions/workflows/ci.yml/badge.svg)](https://github.com/El37628/skill-issue/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

A zero-dependency Agent Skills toolkit for AI coding agents (Antigravity, Codex, Claude Code, Cursor, and any `skills.sh`-compatible host). Every skill is self-contained, read-only by default, cross-platform (Windows Native PowerShell + WSL2/Linux), and runs pure Node.js (`>=20`, recommended `22+` LTS) built-in modules only.

## Included Skills

| Skill | Purpose | Script |
|---|---|---|
| **`trust-issues`** | Offline skill security auditor (scripts + `SKILL.md` + `references/*.md` + JS/Python/Shell/PowerShell in-memory payload decoding + variable tracking + install hooks/MCP configs), `--repo-hooks` auto-exec hook scanner (`.claude`, `.cursor`, `.vscode`, `.git/hooks`), capability escalation `--diff`, trust grades `A–F`, `--ack` allowlist, `--fail-on`, `--sarif`, multi-agent `--global` & `skills-lock.json` (v1 & v2) tamper detector | `skills/trust-issues/scripts/scan.mjs` |
| **`token-diet`** | `SKILL.md` YAML frontmatter validator, startup token-tax estimator with top-5 offenders (`--verbose`), `--client` ceiling profiles, `--plan-diet` offload blueprints, TF-IDF + shadowing collision detector, `--eval-suite` regression runner & `--test-prompt` dry-run router | `skills/token-diet/scripts/lint.mjs` |
| **`rtfm`** | Live dependency, local signature (`--lookup`) & API-drift detector across Node/TS (`.d.ts`, `@types`, hoisted & pnpm `.pnpm` `node_modules`, `typesVersions`, NodeNext `.js→.d.ts` barrels, ambient `declare module`, path aliases, ESM/CJS & type imports), Go (`go.mod` / `go doc`), Python (`.venv` + `.py` imports), Rust (`Cargo.toml`/`Cargo.lock` + `.rs` imports + registry lookup), monorepo `--workspaces`, and `SKILL.md` drift | `skills/rtfm/scripts/check.mjs` |
| **`mcp-diet`** | MCP server config (JSON + Codex `.codex/config.toml`) & tool-schema auditor with opt-in live stdio `--probe`, tool-description poisoning, invisible Unicode, rug-pull schema diffs, inline shell wrappers, unpinned packages, hardcoded secrets, `--ack` allowlist, `--sarif`, and schema token bloat | `skills/mcp-diet/scripts/audit.mjs` |
| **`rules-diet`** | Repository instruction & rule-file auditor (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.gemini/rules/`) checking stale file/script references, conflicting directives, duplicate rule files, always-loaded token bloat, and indirect prompt injection (`--sarif`) | `skills/rules-diet/scripts/lint-rules.mjs` |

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

## CI / GitHub Actions Integration

Drop this snippet into your repository to scan skills, frontmatter, MCP configs, and rule files on every PR:

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 22
- name: Audit skills, rules, and MCP configs
  run: |
    node skills/trust-issues/scripts/scan.mjs --skills-dir skills --diff --fail-on high --force
    node skills/token-diet/scripts/lint.mjs --skills-dir skills --strict --force
    node skills/rules-diet/scripts/lint-rules.mjs --force
    node skills/mcp-diet/scripts/audit.mjs --config .mcp.json --force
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
