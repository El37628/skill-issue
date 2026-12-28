# ARCHITECTURE.md — skill-issue

## 1. System Overview
`skill-issue` is a pure **Agent Skills** repository (not an MCP server or compiled binary). Each skill lives under `skills/<name>/` as a self-contained folder (`SKILL.md` + zero-dependency `.mjs` scripts) that `npx skills` copies directly into `.agents/skills/` (or global agent skill directories).

Each skill follows the same **Two-Layer Gate** architecture so it adds near-zero token overhead when idle and activates deterministically only when needed:
1. **Agent-Level Gate:** Strict activation rules in `SKILL.md` YAML frontmatter.
2. **Script-Level Gate:** Local SHA-256 content hashing cached in `.agents/.skill-issue-cache.json` to skip unchanged skills, manifests, MCP configs, and rule files.

## 2. Repository Layout
```text
skill-issue/
├── AGENTS.md
├── CHANGELOG.md
├── README.md
├── action.yml                       # Reusable composite GitHub Action (env-hardened + Job Summary)
├── .pre-commit-hooks.yaml           # pre-commit framework hooks for all 5 skills + unified CLI
├── package.json                     # Zero-dep root manifest exposing bin/cli.mjs
├── bin/
│   ├── cli.mjs                      # Unified orchestrator, SARIF merger & subcommand router
│   ├── html-report.mjs              # Single-file HTML5 dashboard generator (XSS-escaped)
│   └── http-probe.mjs               # Opt-in Streamable HTTP MCP probe (outside skills/)
├── docs/
│   ├── ARCHITECTURE.md
│   └── IMPLEMENTATION_PLAN.md
├── skills/
│   ├── trust-issues/
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── scan.mjs             # Static scanner, lockfile tamper check, --repo-hooks, --fail-on
│   │       ├── deobfuscate.mjs      # JS/Python/Shell/PowerShell in-memory decoding & var tracking
│   │       ├── capabilities.mjs     # Capability diffs, A–F trust scorecards & SARIF 2.1.0
│   │       └── workspace-hooks.mjs  # Untrusted repo auto-exec surface auditor
│   ├── token-diet/
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── lint.mjs             # Frontmatter validator, token estimator & routing dry-run
│   │       └── analyzer.mjs         # Client profiles, diet planner, TF-IDF & eval suite
│   ├── rtfm/
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── check.mjs            # Orchestrator & drift checker
│   │       ├── node-inspector.mjs   # .d.ts, NodeNext barrels, ambient modules, typesVersions, pnpm
│   │       ├── go-inspector.mjs     # go.mod & read-only go doc inspector
│   │       ├── python-inspector.mjs # .venv METADATA / __init__.py & .py imports
│   │       ├── rust-inspector.mjs   # Cargo.toml / Cargo.lock & .rs imports
│   │       └── signature-lookup.mjs # Live --lookup & monorepo --workspaces
│   ├── mcp-diet/
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── audit.mjs            # MCP JSON/TOML config & schema auditor + --ack allowlist
│   │       └── probe.mjs            # Codex TOML parser, opt-in stdio JSON-RPC probe & SARIF 2.1.0
│   └── rules-diet/
│       ├── SKILL.md
│       └── scripts/
│           ├── lint-rules.mjs       # Dead refs, bloat & caching orchestrator
│           └── rules-security.mjs   # Injection, Unicode, contradictions, duplicates & SARIF 2.1.0
└── tests/
    ├── trust-issues.test.mjs
    ├── token-diet.test.mjs
    ├── rtfm.test.mjs
    ├── mcp-diet.test.mjs
    ├── rules-diet.test.mjs
    └── fixtures/
```

> **Design Rule:** Each `skills/<name>/` directory is completely independent. Small shared helpers (like SHA-256 folder hashing or lightweight YAML frontmatter parsing) are intentionally inlined inside each `.mjs` script so single-skill installs (`--skill <name>`) always work standalone.

## 3. Caching & Incremental Execution Model
Cache file location: `.agents/.skill-issue-cache.json` (configurable via `--cache <path>`).

```json
{
  "schemaVersion": 1,
  "trustIssues": {
    "rulesVersion": "2.3.0",
    "skills": {
      "golang-code-style": { "hash": "sha256...", "status": "clean", "capabilities": {}, "scannedAt": "2026-12-27T00:00:00Z" }
    }
  },
  "tokenDiet": {
    "rulesVersion": "2.2.0",
    "combinedFrontmatterHash": "sha256..."
  },
  "rtfm": {
    "rulesVersion": "2.2.0",
    "manifests": {
      "package.json": "sha256...",
      "go.mod": "sha256..."
    }
  },
  "mcpDiet": {
    "rulesVersion": "1.3.0",
    "configs": { ".mcp.json": "sha256..." },
    "tools": { "server::tool": "sha256..." }
  },
  "rulesDiet": {
    "rulesVersion": "1.2.0",
    "strict": false,
    "files": { "AGENTS.md": "sha256..." }
  }
}
```

### Decision Matrix
| State | Behavior |
|---|---|
| Cached hash matches current hash & `status === "clean"` & `rulesVersion` unchanged | **SKIP** — 0ms, prints single-line `OK` summary. |
| New item not in cache | **SCAN** — full analysis, update cache. |
| Hash changed since last scan | **SCAN** — re-analyze modified item, update cache. |
| Hash differs from `skills-lock.json` `computedHash` (`trust-issues`) | **SCAN + FLAG** — emit `HIGH` tamper warning. |
| `--force` flag or `rulesVersion` bumped | **RESCAN ALL** — ignore cache hits. |

## 4. Skill Subsystems

### 4.1 `trust-issues` (Local Skill Security Auditor)
**Target:** `.agents/skills/` (workspace), optional `--global` agent skill directories, `skills-lock.json` (v1 & v2), and optional `--repo-hooks` auto-exec configs (`.claude/settings*.json`, `.cursor/hooks.json`, `.vscode/tasks.json`, `.git/hooks/*`).
- Static supply-chain, binary, hidden dotfile, install hook, and bundled MCP config checks.
- In-memory payload decoding across JavaScript, Python (`b64decode`, `fromhex`, `chr`), Shell (octal `$'...'`, piped `base64 -d`), and PowerShell (`-EncodedCommand` UTF-16LE, `FromBase64String`) plus variable tracking.
- Capability extraction, escalation `--diff`, `A–F` trust scorecards, hash-pinned `--ack` allowlist, `--fail-on <severity>`, and SARIF 2.1.0 output.

### 4.2 `token-diet` (Trigger Debugger & Token-Tax Linter)
**Target:** All installed `SKILL.md` files under `.agents/skills/` (or a single `--path`).
- Zero-dep YAML frontmatter validation, startup metadata token budgets, `--client` ceiling profiles (`claude`, `codex`, `antigravity`, `cursor`), and `--plan-diet` offload blueprints.
- TF-IDF weighted pairwise collision + shadowing detection, `--test-prompt` dry-run routing, and `--eval-suite` CI regression runner.

### 4.3 `rtfm` (Live API / Doc Drift Detector)
**Target:** Project manifests (`package.json`, `package-lock.json`, `go.mod`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, `Cargo.lock`) plus installed local package metadata and source/skill references.
- **Node/TS:** `.d.ts`, `@types`, hoisted and `.pnpm/node_modules`, `typesVersions`, NodeNext `.js→.d.ts` barrels, ambient `declare module`, `export =` namespaces, path aliases, ESM/CJS & type imports.
- **Go / Python / Rust:** `go.mod` + read-only `go doc`, `.venv` `METADATA`/`__init__.py` + `.py` imports, `Cargo.toml`/`Cargo.lock` + `.rs` imports + registry lookup.
- **Discovery:** `--lookup <pkg> [sym]` live signatures and `--workspaces` monorepo discovery.

### 4.4 `mcp-diet` (MCP Config & Tool-Schema Auditor)
**Target:** Workspace and `--global` MCP configs (`.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/mcp.json`, `.codex/config.toml`, Claude Desktop configs) and `tools/list` JSON snapshots or opt-in `--probe`.
- Detects inline shell wrappers, unpinned `npx`/`uvx` specs, remote/insecure endpoints, hardcoded secrets, tool-description poisoning, invisible Unicode, rug-pull schema diffs, and schema token bloat.
- Opt-in live stdio JSON-RPC `--probe` (NDJSON and `Content-Length` framing, default `shell: false`, skips `CRITICAL` shell wrappers), `--ack` server fingerprint allowlist, and SARIF 2.1.0 output.

### 4.5 `rules-diet` (Repository Instruction & Rule-File Auditor)
**Target:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.cursor/rules/*.{mdc,md}`, `.github/instructions/*.instructions.md`, `.gemini/rules/*.md`, `.claude/rules/*.md` (plus optional `--recursive` nested rules).
- Detects stale local file/link/command references (`DEAD_FILE_REF`, `DEAD_SCRIPT_REF`), conflicting directives (`CONFLICTING_DIRECTIVES`), duplicate rule files (`DUPLICATE_RULES`), bloat (`RULES_FILE_BLOAT`, `RULES_TOKEN_BLOAT`), and indirect prompt injection (`RULES_ZERO_WIDTH_UNICODE`, `RULES_PROMPT_INJECTION`, `RULES_EXFIL_INSTRUCTION`, `RULES_HIDDEN_HTML_COMMENT`).
- Emits compact Markdown, JSON, or SARIF 2.1.0 output.

## 5. CLI & Exit Code Contract
All five scripts share a consistent CLI interface:
- `--root <dir>`: Workspace root (defaults to `process.cwd()`).
- `--cache <path>`: Cache JSON path (defaults to `<root>/.agents/.skill-issue-cache.json`).
- `--force`: Bypass cache and run a full scan.
- `--json`: Output compact machine-readable JSON instead of Markdown.
- **Exit codes:**
  - `0` — Clean or skipped via cache.
  - `1` — Warnings / medium findings / collisions / stale references / drift detected.
  - `2` — Critical/high security risk, tamper mismatch, broken frontmatter, missing/broken imports, or `--fail-on` threshold exceeded.
