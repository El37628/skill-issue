---
name: trust-issues
license: MIT
description: Audits locally installed agent skills offline for tampering, suspicious supply-chain artifacts, and hidden instruction risks using deterministic SHA-256 caching. Use ONLY when asked to security-audit installed skills, verify lockfile hashes after installing or updating skills, or investigate a suspicious skill folder. Do NOT use when linting SKILL.md frontmatter or token budgets, checking package API drift, or reviewing ordinary application source code.
---

# trust-issues

Offline static auditor and tamper detector for installed agent skills. All inspection logic executes outside context inside `scripts/scan.mjs`, covering `SKILL.md`, supporting Markdown/text files (including `references/`), scripts with in-memory payload decoding, capability escalation diffs, lifecycle hooks, bundled MCP configs, and `skills-lock.json` (v1 & v2).

## Workflow

1. Run the scanner first instead of reading installed skill files into context:
   - Workspace skills: `node <skill-dir>/scripts/scan.mjs`
   - Global user skills (multi-agent dirs): `node <skill-dir>/scripts/scan.mjs --global`
   - Custom directory: `node <skill-dir>/scripts/scan.mjs --skills-dir <path>`
   - Hash-pin a reviewed non-critical skill: `node <skill-dir>/scripts/scan.mjs --ack <skill-name>`
   - Capability scorecard & escalation diffs: add `--diff`
   - Scan only git-modified/untracked skill folders: add `--changed-only` (optional `--base-ref <ref>`)
   - Audit untrusted repo auto-exec hooks (`.claude`, `.cursor`, `.vscode`, `.git/hooks`): add `--repo-hooks`
   - CI severity gate (`low|medium|high|critical`): add `--fail-on <severity>`
   - SARIF 2.1.0 output for CI Code Scanning: add `--sarif`
   - Full rescan / JSON output: add `--force` or `--json`
   - Optional workspace policy file: `.agents/skill-issue.config.json` (`allowedHosts`, `ignoreRules`, `suppress`)
2. If stdout starts with `OK:`, stop immediately and report the single-line summary. Do not open clean skills.
3. If stdout starts with `RISK:`, inspect only the specific `file:line` citations reported for flagged skills.
4. Summarize findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and recommend concrete remediation (remove untrusted artifacts, inspect lockfile mismatches, or tighten tool permissions).

## Rules

- Keep audits read-only: never delete or modify user skills unless explicitly instructed.
- Treat `--cache` updates under `.agents/.skill-issue-cache.json` as internal bookkeeping.
- Exit codes: `0` clean/cached, `1` low/medium findings or diagnostics, `2` critical/high risk or lockfile mismatch.
