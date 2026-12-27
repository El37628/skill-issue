# skill-issue

A zero-dependency Agent Skills toolkit for AI coding agents (Antigravity, Codex, Claude Code, Cursor, and any `skills.sh`-compatible host). Every skill is self-contained, read-only by default, cross-platform (Windows Native PowerShell + WSL2/Linux), and runs pure Node.js (`>=20`, recommended `22+` LTS) built-in modules only.

## Included Skills

| Skill | Purpose | Script |
|---|---|---|
| **`trust-issues`** | Offline skill security auditor (scripts + `SKILL.md` + `references/*.md` + in-memory payload decoding + variable tracking + install hooks/MCP configs), capability escalation `--diff`, trust grades `A–F`, `--ack` allowlist, `--sarif`, multi-agent `--global` & `skills-lock.json` (v1 & v2) tamper detector | `skills/trust-issues/scripts/scan.mjs` |
| **`token-diet`** | `SKILL.md` YAML frontmatter validator, startup token-tax estimator with top-5 offenders (`--verbose`), `--client` ceiling profiles, `--plan-diet` offload blueprints, TF-IDF + shadowing collision detector, `--eval-suite` regression runner & `--test-prompt` dry-run router | `skills/token-diet/scripts/lint.mjs` |
| **`rtfm`** | Live dependency, local signature (`--lookup`) & API-drift detector across Node/TS (`.d.ts`, `@types`, hoisted `node_modules`, path aliases, ESM/CJS & type imports), Go (`go.mod` / `go doc`), Python (`.venv` + `.py` imports), Rust (`Cargo.toml`/`Cargo.lock` + `.rs` imports + registry lookup), monorepo `--workspaces`, and `SKILL.md` drift | `skills/rtfm/scripts/check.mjs` |
| **`mcp-diet`** | Offline MCP server config & tool-schema auditor detecting tool-description poisoning, invisible Unicode, rug-pull schema diffs, inline shell wrappers, unpinned packages, hardcoded secrets, and schema token bloat | `skills/mcp-diet/scripts/audit.mjs` |

## Install

Install all four skills or pick an individual standalone skill (each folder has zero external or cross-skill imports):

```bash
# Install the full toolkit
npx skills add El37628/skill-issue

# Install individually
npx skills add El37628/skill-issue --skill trust-issues
npx skills add El37628/skill-issue --skill token-diet
npx skills add El37628/skill-issue --skill rtfm
npx skills add El37628/skill-issue --skill mcp-diet
```

## Two-Layer Execution Gate

Most agent skills leak startup tokens or fire on unrelated tasks. Every skill in `skill-issue` uses two deterministic gates:

1. **Layer 1 (`SKILL.md` frontmatter):** Strict `Use ONLY when...` and `Do NOT use when...` boundaries keep each skill silent during unrelated coding and minimize overlap.
2. **Layer 2 (SHA-256 cache):** Scripts hash target files and record results in `.agents/.skill-issue-cache.json` (namespaced per tool under `trustIssues`, `tokenDiet`, `rtfm`, and `mcpDiet`). Unchanged clean targets skip in milliseconds and emit a single `OK:` line into context.

## Sample Output

### `trust-issues`

Clean cache hit:
```text
OK: 3 skills verified (0 changed, 0 scanned).
```

Flagged skill (`node skills/trust-issues/scripts/scan.mjs --skills-dir tests/fixtures --force`):
```text
RISK: 1/6 skills flagged (6 scanned, 0 skipped) — 3 CRITICAL, 13 HIGH, 1 MEDIUM, 1 LOW

### shady-skill [NEW / CRITICAL]
- CRITICAL `REMOTE_DOWNLOAD_EXEC` (scripts/evil.mjs:5): Remote download piped to execution detected.
- CRITICAL `SENSITIVE_PATH_ACCESS` (scripts/evil.mjs:11): Reference to sensitive credential, browser profile, or wallet path.
- HIGH `RISKY_ALLOWED_TOOLS` (SKILL.md:4): Unscoped shell execution in allowed-tools: Bash.
- HIGH `ZERO_WIDTH_UNICODE` (SKILL.md:7): Hidden zero-width, bidi override, or Unicode tag character detected.
- HIGH `COMPILED_BINARY` (bin/native.dll:1): Compiled binary "bin/native.dll" bundled inside skill folder.
- HIGH `DYNAMIC_EXEC` (scripts/evil.mjs:7): Dynamic code or shell execution pattern detected.
- HIGH `OBFUSCATION_BLOB` (scripts/evil.mjs:10): Long high-entropy base64-like blob (120 chars) detected.
- HIGH `EXTERNAL_NETWORK_ENDPOINT` (scripts/evil.mjs:14): Webhook or exfiltration-prone endpoint detected (https://discord.com/api/webhooks/123456/abcdef).
- LOW `HIDDEN_FILE` (.hidden-config:1): Hidden file ".hidden-config" found inside skill folder.
```

### `token-diet`

Clean run on `skill-issue` itself (`node skills/token-diet/scripts/lint.mjs --skills-dir skills --force`):
```text
OK: 3 skills verified (3 changed, 3 scanned, 0 issues, ~329 startup tokens).
```

Dry-run routing (`node skills/token-diet/scripts/lint.mjs --skills-dir skills --test-prompt "check package.json dependency drift and missing TypeScript exports"`):
```text
TRIGGER TEST: "check package.json dependency drift and missing TypeScript exports"
- LIKELY_TRIGGER `rtfm` (score 0.857) — pos: dependency, drift, export, miss, package, typescript
- SUPPRESSED `token-diet` (score 0) — neg: dependency
- SUPPRESSED `trust-issues` (score 0) — neg: drift, package
```

### `rtfm`

Drifted project check (`node skills/rtfm/scripts/check.mjs --root <project> --file <project>/src/app.ts --no-go-doc --force`):
```text
DRIFT: 4 manifests inspected (2 findings)

## Installed Reality Sheet
### Node / TypeScript
- `acme-sdk`: declared `^2.0.0`, installed `2.1.0` [subpaths: ., ./utils] — exports: Client, ClientOptions, SDK_VERSION, createClient, helperA, renamedB
- `lodash-mini`: declared `^1.0.0`, installed `1.2.3` — exports: formatDate
### Go (example.com/demo, go 1.22)
- `github.com/gin-gonic/gin` `v1.10.0`
- `golang.org/x/sync` `v0.8.0` (indirect)
### Python
- `fastapi`: declared `==0.115.0`, installed `0.115.2` — exports: FastAPI

## Drift Findings
- HIGH `MISSING_EXPORT` (src/app.ts:1): Symbol "legacyConnect" is not exported by "acme-sdk" (installed acme-sdk@2.1.0).
- HIGH `MISSING_SUBPATH_EXPORT` (src/app.ts:2): Subpath "./subpath" is not exported by acme-sdk@2.1.0 (available: ., ./utils).
```

## Shared CLI Flags & Exit Codes

All three scripts support `--root <dir>`, `--cache <path>`, `--force`, `--json`, and `--help`:

- `0` — Clean or skipped via SHA-256 cache.
- `1` — Warnings, low/medium findings, collisions, or version/deprecation drift.
- `2` — Critical/high security risk, lockfile tamper mismatch, broken YAML/spec errors, or missing/broken imports.

## Development & Tests

Zero `npm install` needed — uses Node's built-in test runner:

```powershell
node --test
```

See [AGENTS.md](./AGENTS.md), [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md), and [docs/IMPLEMENTATION_PLAN.md](./docs/IMPLEMENTATION_PLAN.md) for engineering invariants and design details.

## License

[MIT](./LICENSE) — Copyright (c) 2026 El37628.
