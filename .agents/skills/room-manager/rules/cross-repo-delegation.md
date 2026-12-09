# Cross-Repo & Coordinator Execution Delegation

## Execution ownership by repository

- **`~/guardian` (and `foundry`) — `@coordinator` owns ALL execution:** `@coordinator` owns the routing ladder, worker dispatch, retries, merging, and deployment across `~/guardian` (and `foundry`) and sees cluster-wide load. Non-coordinator topic rooms in `~/guardian` (e.g. `@rules-cleanup` or focused design/investigation rooms) own **research, design, and user alignment**, and once approved hand execution to `@coordinator` in one shot. `@coordinator` replies back once when complete with SHAs and evidence.
- **`~/dev-aux` — `@pino` owns execution directly:** `@pino` owns `~/dev-aux` (`priorities/`) and runs the routing ladder, merge, and deploy directly without delegating to `@coordinator`.
- **Other repos:** rooms outside `~/guardian` implement their own repo directly and delegate `~/guardian`, `foundry`, or other-repo implementation to `@coordinator`.

## Handing execution to `@coordinator` (room side)

1. **Write a full `@coordinator` handoff** ([`cross-room-handoffs.md`](cross-room-handoffs.md)): start with `@coordinator` followed by `## <STREAM-TAG> — <one-line goal>` and include:
   - `> [User]: "<verbatim prompt>"` for every user message behind the task plus any `DECISION:` lines;
   - **Repo and base:** repo path, `main` @ `<sha>`, target branch `agents/<stream>`;
   - **Scope:** exact files/modules, `file:line` root cause if known, and out-of-scope boundaries;
   - **Constraints:** standing rules from this room's memory (e.g. no POST/send to live `:8787`, per-file tests under `MemoryMax=3G`, probes only on `tmux -L`);
   - **Done when:** acceptance checks, exact test files/commands, and required screenshots (paths, phone + desktop sizes);
   - **Merge + deploy recipe** for the repo;
   - **Report-back contract:** _"when merged and deployed, reply with one `@<this-room>` section: SHAs, what changed, test evidence, screenshot paths, anything left open."_
2. **Don't babysit:** stay available for the user. When `[Reply from @coordinator]` arrives, verify it (`git show --stat <sha>`, open screenshots) and report to the user. Send a follow-up `@coordinator` brief if anything is wrong — don't patch it locally.
3. **Still done locally in the room:** answering questions, read-only investigation to shape a brief (`grep`, `git log`, read-only GETs, screenshots), and the trivial-edit escape hatch (<= 2 files, <= ~30 lines, mechanical).
4. **Fallback:** if `@coordinator` is not live or the user explicitly instructs this room to execute directly, run [`routing-ladder.md`](routing-ladder.md) locally and state why in the report.

## Coordinator intake (`@coordinator` side)

`[From @<room>]: … Read full handoff brief: <path>` is an execution work order. Read the brief, run the routing ladder, merge, and deploy while preserving acceptance checks and user quotes verbatim. Send **no** "on it" relay; report back **once** when finished with one `@<room>` summary (SHAs, changes, test evidence, screenshots, open questions). Follow-ups reuse the existing worktree and branch.
