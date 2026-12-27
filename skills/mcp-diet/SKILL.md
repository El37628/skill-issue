---
name: mcp-diet
license: MIT
description: Inspects MCP server configuration files and tool JSON schemas for tool-description poisoning, hardcoded secrets, rug-pull schema mutations, and excessive schema context overhead. Use ONLY when auditing MCP server configs, investigating MCP tool schema changes, or measuring MCP context bloat. Do NOT use when auditing local agent skill folders, linting SKILL.md frontmatter, or checking project package dependencies.
---

# mcp-diet

Offline auditor for MCP server definitions (JSON and Codex `.codex/config.toml`) and `tools/list` schema snapshots. Run `scripts/audit.mjs` first so raw configs and large tool schemas stay out of context.

## Workflow

1. Run the auditor:
   - Workspace MCP configs: `node <skill-dir>/scripts/audit.mjs`
   - User-global MCP configs: `node <skill-dir>/scripts/audit.mjs --global`
   - Specific config / tool snapshot: `node <skill-dir>/scripts/audit.mjs --config <path> --schemas <tools.json>`
   - Opt-in live stdio `tools/list` probe (safe servers only): add `--probe` (optional `--probe-timeout <ms>`)
   - Pin a reviewed non-critical server fingerprint: add `--ack <server-name>`
   - SARIF 2.1.0 output for CI Code Scanning: add `--sarif`
   - Force rescan / JSON output: add `--force` or `--json`
2. If stdout starts with `OK:`, stop immediately and report the single-line summary.
3. For flagged findings, address citations by rule:
   - **`MCP_TOOL_POISONING` / `MCP_ZERO_WIDTH_UNICODE`**: Disable or review the flagged server before letting the agent invoke its tools.
   - **`MCP_RUG_PULL_DIFF`**: Inspect the changed tool description/schema before continuing.
   - **`MCP_SHELL_WRAPPER` / `MCP_HARDCODED_SECRET` / `MCP_UNPINNED_PACKAGE`**: Replace inline shell wrappers, move literal secrets into env vars, and pin explicit package versions.
   - **`MCP_SERVER_TOKEN_BLOAT` / `MCP_TOTAL_TOKEN_BLOAT`**: Disable unused MCP servers or trim verbose tool schemas listed under top consumers.

## Rules

- Read-only by default: never modify MCP configs or disable servers automatically.
- Exit codes: `0` clean/cached, `1` warnings or token bloat, `2` critical/high poisoning, rug-pull diff, secrets, shell wrapper, or malformed JSON.
