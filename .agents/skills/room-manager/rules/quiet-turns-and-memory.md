# Quiet Turns, Batch Dispatch & Coordinator Memory

## Quiet wakeups & change-only updates

- **Idle wakeup → `swarm_wait(since=<last_seq>)` only:** when nothing is actionable, call `swarm_wait` with zero status write-ups and zero separate `read_board` or `manage_task` polling turns (subject to the continuity and active-lease checks in [`pulse-and-autonomous-lease.md`](pulse-and-autonomous-lease.md)).
- **Speak only on change:** post to the user only on a merge, failure, decision needed, `exit 42` handoff, or user blocker; emit zero user output when idle or unchanged.
- **Batch parallel dispatches & trust summary lines:** launch parallel waves as one `kovo-dispatch.mjs --dag` background task (`WaitMsBeforeAsync: 500`); trust `[kovo-dispatch] DONE` summary tables and read worker logs only on failure or `exit 42`.

## Coordinator memory & 256K compaction

Pino caps rooms at **256K**, compacts with a structured handoff, and records durable decisions in `~/.config/kovo/rooms/<room>/history.md`:

- **`DECISION:` marker:** write `DECISION: <what> — <why>` for every meaningful decision so Pino extracts it into `history.md`.
- **Recall before acting:** after compaction, read `handoff.md` + the tail of `history.md`, and run `node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"` before acting or re-asking the user.
- **Compaction handoff:** when asked for a compaction handoff, write it immediately and reply exactly `HANDOFF-READY`.
