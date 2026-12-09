# Plan Tracking & State File Ownership

Pino retired the Priorities UI tab, header plan chip, `GET /api/plans`, and plans SSE event. Track active plans cleanly without duplicating dashboards:

- **Routine plans & waves (chat + `--dag`):** do NOT maintain `plans.json` or call `scripts/plans.mjs` for routine work. Record decisions as `DECISION:` lines ([`quiet-turns-and-memory.md`](quiet-turns-and-memory.md)) and track multi-wave execution in `--dag` manifests.
- **Council runway ledger (`next-council-ledger.json`):** `scripts/next-council-gate.mjs` tracks pitched, deliberating, launched, and completed councils in `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json` (canonical store).
- **Scoped remaining uses of `~/.config/kovo/priorities.md`:** do NOT hand-maintain a general roadmap in `priorities.md`. Only two automated consumers still read/write narrow sections of it:
  1. `hygiene-and-retro` Step 0 scans the curated portion below `<!-- AUTO:LIVE-END -->` for open P0/release blockers, and Playbook A3 appends its 6-line `## Hygiene retro log` entry below `<!-- AUTO:LIVE-END -->` (retaining the latest 7 entries = 42 lines; never write inside `AUTO:LIVE` markers).
  2. `scripts/next-council-gate.mjs` optionally reads `## Plan C<N>:` checklist sections if present (alongside `next-council-ledger.json`).
- **Machine-synced `live-status.md`:** `scripts/sync-priorities.mjs` updates `live-status.md` automatically on merge and worker hooks — never hand-edit it.
