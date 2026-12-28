# Changelog

All notable changes to `skill-issue` are documented in this file.

## [3.1.0] — 2026-12-28

### Added
- **Marketplace Action Hardening (`action.yml` + `$GITHUB_STEP_SUMMARY`)** — Zero-config handling for repos without `.agents/skills/`, full `env:` input indirection (eliminating script-injection warnings), `author: 'El37628'`, native Markdown Job Summary (`--summary-file` / `write-summary`), and live `uses: ./` dogfooding in CI.
- **`.pre-commit-hooks.yaml`** — Ready-to-use `pre-commit` hooks (`skill-issue`, `skill-issue-trust`, `skill-issue-tokens`, `skill-issue-mcp`, `skill-issue-rules`).
- **Shared Repo Policy (`.agents/skill-issue.config.json`)** — Optional workspace policy supporting `allowedHosts`, `ignoreRules`, `suppress`, and token-budget overrides across skills.
- **`mcp-diet` v1.3.0** — Cross-server tool-name shadowing (`MCP_TOOL_SHADOWING`) and side-channel exfiltration `inputSchema` parameter detection (`MCP_SUSPICIOUS_PARAM`).
- **`rules-diet` v1.2.0** — `.cursor/rules/*.mdc` & `.github/instructions/*.instructions.md` frontmatter validation (`DEAD_RULE_GLOB`, `ALWAYS_APPLY_BLOAT`), `Makefile` target checks, and fenced `python` script checks.
- **`token-diet` v2.2.0** — Routing runner-up margin warnings (`fragileCount`, `--min-margin`) in `--eval-suite` and cleanup of duplicate `formatReport` branches.
- **`trust-issues` v2.3.0** — Added `--changed-only` / `--base-ref` git PR diff mode and cross-file relative import taint analysis (`CROSS_FILE_TAINT`) in `policy-and-taint.mjs`.
- **`rtfm` v2.2.0** — Added lockfile-only inspection (`lockfile-inspector.mjs`) for `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `uv.lock` when `node_modules/` or `.venv/` is absent.

## [3.0.0] — 2026-12-27

### Added
- **Unified Zero-Dependency CLI (`bin/cli.mjs` + root `package.json`)** — Runs all five skills together (`check`), delegates subcommands (`trust`, `tokens`, `rtfm`, `mcp`, `rules`), merges SARIF 2.1.0 runs, and supports `--fail-on <severity>`.
- **Single-File HTML Dashboard (`bin/html-report.mjs`)** — Zero-dependency, dark/light responsive HTML5 audit report with KPI cards, Skills Trust Scorecard (`A–F`), and filterable findings table (XSS-escaped).
- **Opt-in Streamable HTTP MCP Probe (`bin/http-probe.mjs`)** — Supports JSON and SSE `text/event-stream` responses with `Mcp-Session-Id` propagation; restricted to loopback by default unless `--probe-remote` is passed. Kept outside `skills/mcp-diet/` so the standalone skill remains 100% network-free.
- **Reusable Composite GitHub Action (`action.yml`)** — Enables PR checks, merged SARIF output, and HTML report artifacts in 4 lines of workflow YAML.
- **`rules-diet` v1.1.0** — Added `suggestClosestPaths` ("did you mean" hints on moved/typo `DEAD_FILE_REF` paths) and `--fail-on <severity>` CI gating.

### Fixed (Real-World Field Audit Calibrations)
- **`trust-issues` v2.2.0** — Unwraps nested namespace skill folders one level deep (e.g., `~/.codex/skills/.system/*`), adds `~/.gemini/skills` and `~/.gemini/antigravity/skills` to `--global`, aligns variable-argument Python `b64decode()` to `MEDIUM` (keeping hardcoded 40+ char literals `HIGH`), and collapses repeated `LOW` fence-escape `U+200B` findings into one summary line per file.
- **`token-diet` v2.1.0** — Discovers nested namespace skill folders one level deep and includes `~/.gemini/skills` and `~/.gemini/antigravity/skills` in `--global`.
- **`mcp-diet` v1.2.0** — Treats empty 0-byte MCP config JSON files as clean (0 servers) instead of throwing `CONFIG_PARSE_ERROR`.

## [2.1.0] — 2026-12-27

### Added
- **`rules-diet` v1.0.0** — New 5th standalone skill auditing repository instruction and rule files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.gemini/rules/`). Detects `DEAD_FILE_REF`, `DEAD_SCRIPT_REF`, `CONFLICTING_DIRECTIVES`, `DUPLICATE_RULES`, `RULES_FILE_BLOAT`, `RULES_TOKEN_BLOAT`, `RULES_ZERO_WIDTH_UNICODE`, `RULES_PROMPT_INJECTION`, `RULES_EXFIL_INSTRUCTION`, and `RULES_HIDDEN_HTML_COMMENT`, with `--recursive`, `--strict`, and `--sarif` support.
- **`mcp-diet` v1.1.0** — Added zero-dependency Codex `.codex/config.toml` parser (`parseCodexTomlMcp`), opt-in live stdio JSON-RPC `--probe` (NDJSON & `Content-Length` framing, skips `CRITICAL` shell wrappers), `--ack` per-server fingerprint allowlist, `--sarif` 2.1.0 output, and Windows Claude Desktop global discovery.
- **`trust-issues` v2.1.0** — Extended `deobfuscate.mjs` with Python (`b64decode`, `urlsafe_b64decode`, `bytes.fromhex`, `chr()` joins), Shell (octal `$'...'`, piped `base64 -d`, var expansion), and PowerShell (`-EncodedCommand` UTF-16LE, `FromBase64String`, var expansion). Added `--repo-hooks` (`workspace-hooks.mjs` for `.claude/settings*.json`, `.cursor/hooks.json`, `.vscode/tasks.json` `folderOpen`, and `.git/hooks/*`) and CI `--fail-on <severity>` gate.
- **`rtfm` v2.1.0** — Hardened `node-inspector.mjs` and `signature-lookup.mjs` for real-world monorepos: NodeNext `.js→.d.ts` barrel chaining with `type` kind propagation, ambient `declare module` root and subpath extraction, `typesVersions` fallback, and `.pnpm/node_modules` hidden-store resolution.
- **Release Polish & CI** — Updated `README.md` (CI badge, 5-skill table, sample outputs, copy-paste GitHub Actions recipe), `AGENTS.md`, `docs/ARCHITECTURE.md`, and `.github/workflows/ci.yml` (adds `mcp-diet`, `rules-diet`, SARIF validation, and 5-skill `--eval-suite`).

## [2.0.0] — 2026-12-27

### Added
- **`mcp-diet` v1.0.0** — Offline MCP config & `tools/list` schema auditor detecting poisoning, zero-width Unicode, rug-pull diffs, shell wrappers, unpinned packages, remote endpoints, secrets, and token bloat.
- **`trust-issues` v2.0.0** — Added `deobfuscate.mjs` (JS in-memory payload decoding + variable tracking) and `capabilities.mjs` (capability escalation `--diff`, `A–F` trust scorecards, SARIF 2.1.0).
- **`token-diet` v2.0.0** — Added `analyzer.mjs` (`--client` profiles, `--plan-diet` offload blueprints, TF-IDF collision weighting, and `--eval-suite` regression runner).
- **`rtfm` v2.0.0** — Added `signature-lookup.mjs` (`--lookup <pkg> [sym]`, `--workspaces`), plus `CJS_REQUIRE_ESM`, `TYPE_IMPORT_IN_JS`, and `TYPE_ONLY_VALUE_IMPORT`.

## [1.2.0] — 2026-12-27

### Added
- Modularized `rtfm` inspectors (`node`, `go`, `python`, `rust`), added Rust `Cargo.toml`/`Cargo.lock`/`.rs` support, `token-diet` top-5 offenders, `trust-issues` guard hardening, MIT `LICENSE`, and GitHub Actions CI.

## [1.1.0] — 2026-12-27

### Added
- `skills-lock.json` v2 support, `--ack` hash-pinned allowlist, `--global` multi-agent discovery, lifecycle hook and bundled MCP detection, CJK tokenization, and Python `.venv` import auditing.

## [1.0.0] — 2026-12-27

### Added
- Initial release with `trust-issues`, `token-diet`, and `rtfm` using the Two-Layer Execution Gate.
