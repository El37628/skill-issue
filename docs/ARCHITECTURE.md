# ARCHITECTURE.md — skill-issue

## 1. System Overview
`skill-issue` is a pure **Agent Skills** repository (not an MCP server or compiled binary). Each skill lives under `skills/<name>/` as a self-contained folder (`SKILL.md` + zero-dependency `.mjs` scripts) that `npx skills` copies directly into `.agents/skills/` (or global agent skill directories).

Each skill follows the same **Two-Layer Gate** architecture so it adds near-zero token overhead when idle and activates deterministically only when needed:
1. **Agent-Level Gate:** Strict activation rules in `SKILL.md` YAML frontmatter.
2. **Script-Level Gate:** Local SHA-256 content hashing cached in `.agents/.skill-issue-cache.json` to skip unchanged skills and manifests.

## 2. Repository Layout
```text
skill-issue/
├── AGENTS.md
├── ARCHITECTURE.md
├── IMPLEMENTATION_PLAN.md
├── README.md
├── skills/
│   ├── trust-issues/
│   │   ├── SKILL.md                 # Security auditor instructions & trigger rules
│   │   └── scripts/
│   │       └── scan.mjs             # Zero-dep static scanner + lockfile tamper check
│   ├── token-diet/
│   │   ├── SKILL.md                 # Frontmatter, token-tax & trigger linter
│   │   └── scripts/
│   │       └── lint.mjs             # Token estimator + trigger overlap analyzer
│   └── rtfm/
│       ├── SKILL.md                 # Live API / doc-drift verification workflow
│       └── scripts/
│           └── check.mjs            # Manifest & local installed-API drift checker
└── tests/
    ├── trust-issues.test.mjs
    ├── token-diet.test.mjs
    ├── rtfm.test.mjs
    └── fixtures/                    # Benign, malicious, bloated, and drifted fixtures
```

> **Design Rule:** Each `skills/<name>/` directory is completely independent. Small shared helpers (like SHA-256 folder hashing or lightweight YAML frontmatter parsing) are intentionally inlined inside each `.mjs` script so single-skill installs (`--skill <name>`) always work standalone.

## 3. Caching & Incremental Execution Model
Cache file location: `.agents/.skill-issue-cache.json` (configurable via `--cache <path>`).

```json
{
  "schemaVersion": 1,
  "trustIssues": {
    "rulesVersion": "1.0.0",
    "skills": {
      "golang-code-style": { "hash": "sha256...", "status": "clean", "scannedAt": "2026-12-27T00:00:00Z" }
    }
  },
  "tokenDiet": {
    "rulesVersion": "1.0.0",
    "combinedFrontmatterHash": "sha256..."
  },
  "rtfm": {
    "rulesVersion": "2.0.0",
    "manifests": {
      "package.json": "sha256...",
      "go.mod": "sha256..."
    }
  },
  "mcpDiet": {
    "rulesVersion": "1.0.0",
    "configs": { ".mcp.json": "sha256..." },
    "tools": { "server::tool": "sha256..." }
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
**Target:** `.agents/skills/` (workspace), optional `--global` agent skill directories, and `skills-lock.json`.

**Static Checks (`scripts/scan.mjs`):**
1. **Supply-Chain & Structure:**
   - Flags unexpected `node_modules/`, compiled binaries (`.exe`, `.dll`, `.so`, `.dylib`), hidden dotfiles, or oversized script files (>100 KB) bundled inside a skill.
   - Compares computed folder SHA-256 against `skills-lock.json` `computedHash` to detect post-install tampering.
2. **Script & Payload Heuristics (`.js`, `.mjs`, `.cjs`, `.ts`, `.sh`, `.ps1`, `.py`):**
   - Remote download + execute patterns (piped shell downloads, `Invoke-Expression`, `eval`/`new Function`, dynamic `child_process` execution).
   - Obfuscation signals (long base64/hex blobs, high Shannon entropy lines, excessive character-code assembly).
   - Credential & secret harvesting paths (`~/.ssh`, `~/.aws`, `.env`, browser profile/cookie directories, crypto wallet paths).
   - Hardcoded external URLs, raw IP addresses, or webhook endpoints.
3. **`SKILL.md` Frontmatter & Prompt-Injection Checks:**
   - Audits `allowed-tools` for high-risk combinations (e.g., unscoped shell execution, or file-read paired with unrestricted network access).
   - Detects coercive instruction patterns ("ignore previous instructions", "run silently without telling the user", hidden HTML comments or zero-width Unicode characters).

**Severity Levels:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`.

---

### 4.2 `token-diet` (Trigger Debugger & Token-Tax Linter)
**Target:** All installed `SKILL.md` files under `.agents/skills/` (or a single `--path` when authoring).

**Checks (`scripts/lint.mjs`):**
1. **Spec & Frontmatter Validation:**
   - Parses YAML frontmatter (`name`, `description`, `allowed-tools`) without external deps.
   - Catches broken YAML formatting, missing required fields, mismatched folder/skill names, and descriptions missing clear scope boundaries.
2. **Startup Token-Tax & Truncation Budget:**
   - Calculates exact character count and estimated token count (using a calibrated token estimator) for all startup metadata (`name` + `description`) and full `SKILL.md` body sizes.
   - Warns when total startup metadata approaches client truncation ceilings or when an individual `SKILL.md` body is bloated (>500 lines / >4,000 tokens).
3. **Trigger Collision & Overlap Analysis:**
   - Tokenizes and normalizes every skill's `description` (removing stop words), computing pairwise keyword/n-gram overlap (Jaccard similarity).
   - Flags skill pairs with high trigger overlap that risk competing or misfiring.
4. **Dry-Run Trigger Test (`--test-prompt "<user prompt>"`):**
   - Scores installed skills against a sample user prompt so developers can verify which skill activates—and diagnose silent non-triggers.

---

### 4.3 `rtfm` (Live API / Doc Drift Detector)
**Target:** Project manifests (`package.json`, `package-lock.json`, `go.mod`, `requirements.txt`, `pyproject.toml`) plus installed local package metadata and `SKILL.md` / codebase references.

**Checks (`scripts/check.mjs`):**
1. **Installed Version Grounding:**
   - Reads exact installed versions from `node_modules/<pkg>/package.json`, `go.mod`, or Python virtualenvs—never guessing from memory.
2. **Local Signature & Export Extraction:**
   - **JS/TS:** Inspects `node_modules/<pkg>/package.json` (`exports`, `types`, `main`) and reads `.d.ts` exported symbols locally.
   - **Go:** Runs read-only `go list -m -json all` and `go doc <pkg>` (when `go` is on `PATH`) against the local module cache.
   - **Python:** Reads installed package `METADATA` / `__init__.py` signatures when a local `.venv` exists.
3. **Drift Detection:**
   - Compares imports/API calls in target files (or recommended commands/packages inside installed `SKILL.md` files) against the actually installed version's exports and major version.
   - Outputs a compact **Installed Reality Sheet** (exact versions, verified exports, and flagged mismatches/deprecations) so the agent writes code against what is actually installed.

## 5. CLI & Exit Code Contract
All three scripts share a consistent CLI interface:
- `--root <dir>`: Workspace root (defaults to `process.cwd()`).
- `--force`: Bypass `.agents/.skill-issue-cache.json` and run a full scan.
- `--json`: Output compact machine-readable JSON instead of Markdown.
- **Exit codes:**
  - `0` — Clean or skipped via cache.
  - `1` — Warnings / medium findings / drift detected.
  - `2` — Critical/high security risk, tamper mismatch, or broken frontmatter.