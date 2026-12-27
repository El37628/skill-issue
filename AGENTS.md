# AGENTS.md — skill-issue

## Project Identity
`skill-issue` is a zero-dependency Agent Skills toolkit for AI coding agents, distributed via `npx skills add El37628/skill-issue`. It contains five self-contained skills backed by pure Node.js (`.mjs`) scripts:
- **`trust-issues`** — Local skill security auditor, repo hook checker & tamper detector.
- **`token-diet`** — `SKILL.md` frontmatter linter, startup token-tax calculator & trigger collision debugger.
- **`rtfm`** — Live API & dependency doc-drift detector against actually installed packages.
- **`mcp-diet`** — Offline/opt-in-probe MCP server config & tool-schema auditor.
- **`rules-diet`** — Repository instruction & rule-file auditor (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules`).

Optional repo-level entrypoints (`bin/cli.mjs`, `action.yml`, and zero-dependency root `package.json`) orchestrate all five skills together with merged SARIF 2.1.0, Streamable HTTP probing (`bin/http-probe.mjs`), and a single-file HTML dashboard (`bin/html-report.mjs`). None of the five `skills/<name>/` directories may ever import from `bin/` or from sibling skills.

## Environment & Runtime Rules
- **Primary Dev OS:** Windows Native (PowerShell). Every script must run identically on Windows Native and WSL2/Linux.
- **Runtime:** Node.js `22+` LTS using native ESM (`.mjs`) and built-in modules only (`node:fs`, `node:path`, `node:crypto`, `node:child_process`, `node:test`, `node:assert`).
- **Zero Dependencies:** Never add `package.json` runtime dependencies or commit `node_modules/`. A security skill with bundled `node_modules` defeats its own trust model and breaks fast `npx skills` installs.
- **Cross-Platform Paths:** Always use `node:path` (`path.join`, `path.resolve`, `path.relative`). Never hardcode `\` or `/`.

### Standard Commands (PowerShell)
```powershell
# Run all unit & fixture tests (built-in Node test runner)
node --test

# Run individual skill scripts manually
node skills/trust-issues/scripts/scan.mjs --help
node skills/token-diet/scripts/lint.mjs --help
node skills/rtfm/scripts/check.mjs --help
node skills/mcp-diet/scripts/audit.mjs --help
node skills/rules-diet/scripts/lint-rules.mjs --help

# Run unified orchestrator (merged SARIF 2.1.0 + HTML dashboard)
node bin/cli.mjs check --help
```

## Non-Negotiable Engineering Invariants
1. **Strict Skill Self-Containment:** Users install individual skills via `npx skills add El37628/skill-issue --skill <name>`, which copies only `skills/<name>/`. Scripts inside `skills/<name>/scripts/` MUST NOT import files from outside their own skill folder (no shared `../../lib/`).
2. **Two-Layer Execution Gate:**
   - **Layer 1 (`SKILL.md` frontmatter):** Every `description` must state explicit **Use ONLY when...** and **Do NOT use when...** boundaries so the skill never fires during unrelated coding.
   - **Layer 2 (SHA-256 hash cache):** Every script must hash its target inputs and compare against a local cache file under `.agents/`. Unchanged targets are skipped in milliseconds unless `--force` is passed or `rulesVersion` changes.
3. **Token-Efficient Stdout:** Scripts execute outside the LLM context; only `stdout` enters context.
   - When nothing changed or everything is clean, print a single summary line (e.g., `OK: 8 skills verified (0 changed, 0 scanned).`).
   - Only emit detailed findings (compact Markdown or `--json`) for `NEW`, `CHANGED`, `DRIFT`, or `RISK` items.
   - Instruct the agent in `SKILL.md` to run the script first and never manually read every installed skill into context.
4. **Scanner-Safe `SKILL.md` Authoring:** Keep `SKILL.md` files concise and free of raw exploit strings, obfuscated snippets, or shell-pipe examples so automated registry scanners (`skills.sh`) do not false-positive your own security skill. Keep all detection heuristics inside `scripts/*.mjs`.
5. **Read-Only by Default:** None of the five skills may silently delete or modify user skills, MCP configs, or project files. They only write their own cache or allowlist files under `.agents/` and report actionable findings.

## Code Style & Testing Expectations
- Keep each script cleanly separated into pure functions (parsing, hashing, rule evaluation, formatting) plus a thin CLI entry guarded by `import.meta.url` so `node --test` can import and test functions directly.
- Every detection rule must have a positive and negative fixture test under `tests/fixtures/`.
- Never throw unhandled exceptions on malformed YAML, binary files, or missing lockfiles—report structured diagnostics and continue scanning remaining targets.