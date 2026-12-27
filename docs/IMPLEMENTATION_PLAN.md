# IMPLEMENTATION_PLAN.md — skill-issue

## Phase 0: Repository Skeleton & Test Harness
**Goal:** Clean folder layout, test runner setup, and shared conventions verified on Windows Native.

- [x] Create repository folders:
  - `skills/trust-issues/scripts/`
  - `skills/token-diet/scripts/`
  - `skills/rtfm/scripts/`
  - `tests/fixtures/`
- [x] Add `AGENTS.md`, `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, and initial `README.md`.
- [x] Create baseline test fixtures under `tests/fixtures/`:
  - `clean-skill/` (valid `SKILL.md` + benign script)
  - `shady-skill/` (bundled `node_modules/` materialized in temp dir during tests, base64 blob, credential path access, zero-width chars)
  - `bloated-skill/` (colliding vague description, >600-line body) + `colliding-skill/` + `broken-yaml-skill/`
  - `drifted-project/` (mock `package.json` + mock package dir materialized as `node_modules` in temp dir with v2 exports vs. v1 usage)
- [x] Confirm `node --test` runs cleanly from PowerShell.

**Verification:**
- `node --test` executes with 0 errors and zero `node_modules` present in the repo.

---

## Phase 1: `trust-issues` (Local Skill Security Auditor)
**Goal:** Fast, deterministic offline scanner with SHA-256 caching and `skills-lock.json` tamper checks.

- [x] Implement `skills/trust-issues/scripts/scan.mjs`:
  - Recursive folder walker + deterministic SHA-256 folder hashing.
  - Cache reader/writer for `.agents/.skill-issue-cache.json` (`--force`, `--json`, `--root`, `--global`).
  - `skills-lock.json` parser and `computedHash` tamper comparison (both v1 and v2 lockfile formats).
  - Structural checks (bundled `node_modules/`, binaries, oversized scripts, hidden files).
  - Static script rules (remote download-and-exec, `eval`/dynamic exec, high-entropy/base64 blobs, sensitive path access, external URLs/webhooks).
  - `SKILL.md` checks (`allowed-tools` risk combos, zero-width Unicode chars, hidden HTML comments, prompt-injection markers).
  - Compact Markdown + JSON reporter with severity counts and exact file:line citations.
- [x] Author `skills/trust-issues/SKILL.md`:
  - Strict Layer-1 frontmatter (`Use ONLY when...` / `Do NOT use when...`).
  - Workflow instructions: run `scan.mjs` first, only inspect flagged skills, never dump clean skills into context.
  - Ensure `SKILL.md` contains zero raw exploit patterns to avoid false positives on `skills.sh`.
- [x] Write unit & fixture tests in `tests/trust-issues.test.mjs` (clean skip, new skill scan, modified hash rescan, lockfile tamper flag, malicious fixture detection).

**Verification:**
- `node --test tests/trust-issues.test.mjs` passes.
- Running `scan.mjs` twice against a clean `.agents/skills/` folder reports `0 changed, 0 scanned` on the second run.

---

## Phase 2: `token-diet` (Trigger Debugger & Token-Tax Linter)
**Goal:** Catch silent skill failures, broken frontmatter, startup token bloat, and overlapping triggers.

- [x] Implement `skills/token-diet/scripts/lint.mjs`:
  - Zero-dependency YAML frontmatter parser with clear syntax-error diagnostics.
  - Spec validator (`name` matches folder, required `description`, non-empty boundaries).
  - Token-tax estimator for startup metadata (all skills combined) + per-skill body size warnings.
  - Pairwise trigger-collision detector (normalized keyword + bigram Jaccard similarity).
  - Dry-run `--test-prompt "<prompt>"` scorer ranking which skills would match.
  - Combined frontmatter SHA-256 cache check in `.agents/.skill-issue-cache.json`.
- [x] Author `skills/token-diet/SKILL.md` with strict Layer-1 trigger boundaries and remediation guidance (how to trim bloated skills into `references/`).
- [x] Write tests in `tests/token-diet.test.mjs` (valid skills, malformed YAML, token budget warning, colliding descriptions, dry-run prompt matching).

**Verification:**
- `node --test tests/token-diet.test.mjs` passes.
- Running `lint.mjs` against `skill-issue`'s own `skills/` folder reports zero errors and low trigger overlap across `trust-issues`, `token-diet`, and `rtfm`.

---

## Phase 3: `rtfm` (Live API / Doc Drift Detector)
**Goal:** Ground the agent in the project's actually installed library versions and local type/doc signatures.

- [x] Implement `skills/rtfm/scripts/check.mjs`:
  - Manifest discovery & SHA-256 caching (`package.json`, `go.mod`, `requirements.txt`, `pyproject.toml`).
  - **Node/TS Inspector:** Reads exact installed versions from `node_modules/<pkg>/package.json`, parses `exports` and top-level `.d.ts` exported symbols, and flags missing/mismatched imports in target files (`--file` or changed git files).
  - **Go Inspector:** Parses `go.mod` dependencies and optionally queries `go doc <pkg>` (read-only) to extract real installed signatures.
  - **Python Inspector:** Reads installed package versions from local `.venv` metadata when present.
  - **Skill Drift Mode (`--check-skills`):** Scans installed `SKILL.md` files for hardcoded package versions or deprecated CLI flags that conflict with the current workspace's manifests.
  - Compact "Installed Reality Sheet" output (Markdown + `--json`).
- [x] Author `skills/rtfm/SKILL.md` with strict Layer-1 trigger boundaries (fire before dep upgrades, on API/import errors, or when manifests change).
- [x] Write tests in `tests/rtfm.test.mjs` (manifest hashing/skip, JS/TS `.d.ts` export check, `go.mod` parsing, drifted usage detection).

**Verification:**
- `node --test tests/rtfm.test.mjs` passes.
- Running `check.mjs` on a real local project accurately lists installed versions and flags a deliberately broken import.

---

## Phase 4: Dogfooding, Cross-OS QA & Publishing
**Goal:** Verify everything works seamlessly on both Windows Native and WSL2, and publish to GitHub / `skills.sh`.

- [x] Run `trust-issues` and `token-diet` against `skill-issue` itself (dogfooding pass).
- [x] Cross-OS smoke test:
  - Run `node --test` on Windows Native (PowerShell).
  - Run `node --test` inside WSL2 (Ubuntu) to confirm zero path/line-ending issues.
- [x] Test real installation flow in a scratch workspace (verified locally via `npx skills add e:\skill-issue --skill <name> -p --copy -y --no-telemetry`; remote `El37628/skill-issue` repo not yet created/pushed):
  - `npx skills add El37628/skill-issue --skill trust-issues`
  - `npx skills add El37628/skill-issue --skill token-diet`
  - `npx skills add El37628/skill-issue --skill rtfm`
- [ ] Verify each installed skill works standalone in both Codex and Antigravity without needing the other two skills installed. *(Antigravity/universal `.agents/skills` standalone copy & execution verified; live Codex interactive session and remote GitHub publishing require user environment/push.)*
- [x] Write a crisp `README.md` with install commands, sample terminal output for each skill, and a clear explanation of the two-layer gate.