---
name: clean-skill
description: Formats release changelog entries from structured commit notes. Use ONLY when asked to generate or reformat a Markdown changelog section from commit summaries. Do NOT use when auditing security, checking dependency drift, or linting skill metadata.
---

# Clean Skill

A minimal, benign fixture skill used to verify clean scans and cache hits.

## Workflow
1. Read the provided commit summary notes.
2. Run the helper script to print a deterministic summary header:
   `node scripts/hello.mjs`
3. Group entries under `Added`, `Changed`, and `Fixed`.

## Guidelines
- Keep output concise and factual.
- Preserve commit identifiers when present.
- Do not modify files outside the requested changelog.
