---
name: rtfm
license: MIT
description: Grounds coding work in actually installed library versions and local package exports by parsing project manifests, lockfiles (package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock), TypeScript declarations, go.mod, Cargo.toml/Cargo.lock, and Python virtualenvs. Use ONLY when upgrading dependencies, troubleshooting missing-export or import errors, or verifying library API drift after manifest changes. Do NOT use when reviewing security risks, checking lockfile hashes, or linting SKILL.md frontmatter and token budgets.
---

# rtfm

Live dependency and local API-drift checker. Run `scripts/check.mjs` first to obtain an **Installed Reality Sheet** directly from the workspace before writing imports or assuming package APIs.

## Workflow

1. Run the inspector:
   - Workspace manifests: `node <skill-dir>/scripts/check.mjs`
   - Check specific source files (`.js`/`.ts`/`.py`/`.rs`): `node <skill-dir>/scripts/check.mjs --file <path>`
   - Look up live symbol signature & related types: `node <skill-dir>/scripts/check.mjs --lookup <pkg> [symbol]`
   - Discover monorepo workspaces (npm, pnpm, Cargo): add `--workspaces`
   - Check installed guides against workspace versions: `node <skill-dir>/scripts/check.mjs --check-skills`
   - Skip read-only `go doc` calls: add `--no-go-doc`
   - Force refresh / JSON output: add `--force` or `--json`
2. If stdout starts with `OK: ... (0 changed, 0 scanned)`, stop and proceed using the cached baseline.
3. Otherwise, treat the **Installed Reality Sheet** (exact installed versions, exported subpaths, and `.d.ts` / venv symbols) as the source of truth rather than memory.
4. Fix every reported `UNINSTALLED_IMPORT`, `UNINSTALLED_DEPENDENCY`, `VERSION_MISMATCH`, `CJS_REQUIRE_ESM`, `TYPE_IMPORT_IN_JS`, `MISSING_SUBPATH_EXPORT`, `MISSING_EXPORT`, `SKILL_VERSION_DRIFT`, `SKILL_API_DRIFT`, or `DEPRECATED_PATTERN` citation against the installed version.

## Rules

- Read-only by default: never install, upgrade, or modify dependencies or user files without explicit approval.
- Exit codes: `0` clean/cached, `1` version drift or deprecation warnings, `2` missing imports, broken exports, or malformed manifests.
