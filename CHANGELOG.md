# Changelog

All notable changes to `skill-issue` are documented in this file.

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
