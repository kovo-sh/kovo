# Plan Tracking & State File Ownership

Track active plans without duplicating dashboards:

- **Routine plans & waves (chat + `--dag`):** `plans.json` is retired — do NOT create or maintain it. Record decisions as `<pino-decision>` tags ([`quiet-turns-and-memory.md`](quiet-turns-and-memory.md)) and track multi-wave execution in `--dag` manifests.
- **Council runway ledger (`next-council-ledger.json`):** `scripts/next-council-gate.mjs` tracks pitched, deliberating, launched, and completed councils in `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json` (canonical store).
- **Scoped remaining uses of `~/.config/kovo/priorities.md`:** do NOT hand-maintain a general roadmap in `priorities.md`. Only three automated consumers still read/write narrow sections of it:
  1. `hygiene-and-retro` Step 0 scans the curated portion below `<!-- AUTO:LIVE-END -->` for open P0/release blockers, and Playbook A3 appends its 6-line `## Hygiene retro log` entry below `<!-- AUTO:LIVE-END -->` (retaining the latest 7 entries = 42 lines; never write inside `AUTO:LIVE` markers).
  2. `scripts/next-council-gate.mjs` optionally reads `## Plan C<N>:` checklist sections if present (alongside `next-council-ledger.json`).
  3. `scripts/parallel-pulse.sh` parses `## Plan …` checklists for `FOLLOW_THROUGH_DUE` / `auto-fire:` ([`proactive-reflexes.md`](proactive-reflexes.md) #7).
- **Machine-synced `live-status.md`:** `scripts/sync-priorities.mjs` updates `live-status.md` automatically on merge and worker hooks — never hand-edit it.
