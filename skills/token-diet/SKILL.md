---
name: token-diet
license: MIT
description: Validates SKILL.md YAML frontmatter, estimates startup metadata token budgets, flags bloated bodies, detects trigger keyword overlap, and dry-runs prompt routing. Use ONLY when authoring, linting, shrinking, or debugging silent non-triggers and overlapping descriptions across skills. Do NOT use when auditing security or lockfiles, or when inspecting project dependencies and library APIs.
---

# token-diet

Zero-dependency `SKILL.md` frontmatter validator, startup token-tax estimator, and trigger collision debugger. Run `scripts/lint.mjs` first so full skill bodies stay out of context.

## Workflow

1. Run the linter:
   - Workspace skills: `node <skill-dir>/scripts/lint.mjs`
   - Global user skills (multi-agent dirs): `node <skill-dir>/scripts/lint.mjs --global`
   - Custom directory: `node <skill-dir>/scripts/lint.mjs --skills-dir <path>`
   - Single skill: `node <skill-dir>/scripts/lint.mjs --path <skill-folder-or-SKILL.md>`
   - Strict negative-boundary warnings: add `--strict`
   - Show top 5 startup token consumers: add `--verbose`
   - Section-by-section offload plan: add `--plan-diet`
   - Client ceiling profile: add `--client claude|codex|antigravity|cursor`
   - Prompt regression suite: `node <skill-dir>/scripts/lint.mjs --eval-suite <tests.json>`
   - Dry-run routing: `node <skill-dir>/scripts/lint.mjs --test-prompt "<sample prompt>"`
   - Bypass cache / JSON output: add `--force` or `--json`
2. If stdout starts with `OK:`, stop and report the single-line summary.
3. For each reported issue, remediate strictly what was flagged:
   - **`YAML_SYNTAX` / `MISSING_*` / `NAME_MISMATCH`**: Fix quotes, indentation, or match `name` to the folder name.
   - **`MISSING_POSITIVE_BOUNDARY` / `MISSING_NEGATIVE_BOUNDARY`**: Add crisp `Use ONLY when...` and `Do NOT use when...` clauses to `description`.
   - **`TRIGGER_COLLISION`**: Replace generic shared verbs with domain-specific terms unique to each skill and re-run with `--test-prompt`.
   - **`BODY_TOO_LONG` / `BODY_TOKEN_BLOAT`**: Keep `SKILL.md` as a concise workflow index (`<=500` lines / `<=4,000` tokens) and move verbose examples, schemas, or checklists into `references/*.md` linked on demand.
   - **`STARTUP_TOKEN_BUDGET`**: Shorten verbose descriptions or remove unused skills to stay under client truncation ceilings.

## Rules

- Read-only by default: report diagnostics and propose edits; do not silently rewrite existing skills.
- Exit codes: `0` clean/cached, `1` warnings or trigger collisions, `2` broken YAML or spec errors.
