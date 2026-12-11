# Quiet Turns, Batch Dispatch & Coordinator Memory

## Quiet wakeups & change-only updates

- **Idle wakeup → `swarm_wait(since=<last_seq>)` only:** when nothing is actionable, call `swarm_wait` with zero status write-ups and zero separate `read_board` or `manage_task` polling turns (subject to the continuity and active-lease checks in [`pulse-and-autonomous-lease.md`](pulse-and-autonomous-lease.md)).
- **Plain-English launch & milestone visibility:** whenever you launch meaningful new work (reactive fixes, new feature/refactor streams, audits, benchmarks) or finish/merge work, briefly explain in plain English _what_ is being built or fixed and _why_ it matters — never drop bare stream slugs or launch meaningful new streams silently. Always include clickable `task-###` IDs alongside plain-English descriptions so the operator can click straight into live task logs in the message UI.
- **Stay silent on pure mechanical noise:** keep empty pulses, idle wakeups, unchanged polls, and reactive mechanical retries — including automatic `exit 42` safeguard/cyber-tier escalations (e.g. automatic Tier 1 → Tier 1.5 `opus-cyber`/`fable-cyber` or Tier 2–3 auto-escalation) and transient retries — silent; **never** post a chat reply just to announce an auto-handled retry. Speak only on merges, meaningful new launches, exhausted/unrecovered failures (or manual `exit 42` handoffs requiring intervention after auto-escalation finishes), user blockers, or decisions needed.
- **Batch parallel dispatches & trust summary lines:** launch parallel waves as one `kovo-dispatch.mjs --dag` background task (`WaitMsBeforeAsync: 500`); append newly arriving background coding/repair streams into an already-running `--dag` via `node scripts/kovo-dispatch.mjs --append latest --stream <slug> --prompt-file <f>` (or `--append latest --dag <extra.json>`, which exits `0` synchronously in `<200ms` with zero new background process and zero extra completion wakeups; urgent standalone audits/deliverables the user is actively waiting on may still run standalone). Omit `NotificationTimeoutSeconds: 600` (or raise it to match the real timeout) on commands already wrapped in `kovo-dispatch.mjs` or `scripts/run-babysitter.mjs`, which already enforce stall timeouts for free (eliminating redundant 600s "still running" wakes). Trust `[kovo-dispatch] DONE` summary tables and read worker logs only on failure or `exit 42`.

## Coordinator memory & 256K compaction

Pino caps rooms at **256K**, compacts with a structured handoff, and records durable decisions in `~/.config/kovo/rooms/<room>/history.md`:

- **`DECISION:` marker:** write `DECISION: <what> — <why>` for every meaningful decision so Pino extracts it into `history.md`.
- **Recall before acting:** after compaction, read `handoff.md` + the tail of `history.md`, and run `node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"` before acting or re-asking the user.
- **Compaction handoff:** when asked for a compaction handoff, write it immediately and reply exactly `HANDOFF-READY`.
