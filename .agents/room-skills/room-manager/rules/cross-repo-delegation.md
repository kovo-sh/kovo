# Cross-Repo & Multi-Room Topology

## Canonical Room Topology & Handoff Table

- **`@coordinator`** (`~/guardian`, AgY). **Owns:** Sole execution & cross-stream file-lease owner for `~/guardian` coding DAGs (excluding agent docs, which route directly to `@meta-agent-docs-skills`); runs read-only councils and audits only for rooms without pool-dispatch access ([`audit-fanout.md`](audit-fanout.md)); fire-and-forget once its branches land. **Hands off to:** `@merge-ops` (held or bounced branches for repair), `@meta-agent-docs-skills` (agent-doc updates split out of code PRs), `@foundry-warm-farm-ops` (warm-farm/live waves).
- **`@meta-agent-docs-skills`** (`~/guardian`, AgY or Claude (Neon sole author)). **Owns:** Sole single-writer for `AGENTS.md`, `CLAUDE.md`, `.agents/**` and `~/foundry` bench skills; contract in [`agent-docs-authorship.md`](agent-docs-authorship.md). **Hands off to:** `merge-train-queue.mjs` (direct enqueue after verification; zero manual `@merge-ops` handoffs; reports merged SHA once to requesting room), `@foundry-warm-farm-ops` (merges of `~/foundry` bench-skill branches, which owns `~/foundry` main).
- **`@merge-ops`** (`~/guardian`, Claude). **Owns:** Everything between "worker committed" and "pushed to `origin/main`": draining the coalescing merge train, bisecting gate failures, auto-repairing 1-test gate failures, trailer issues & `BLOCKED_OPUS_REVIEW` / post-merge P0s on queued branches (Codex `sol` for non-kernel; fresh Opus `--allow-kernel --kernel-review` for kernel), fixing merge-train / `worker-gate` / `PRE_ENQUEUE_CHECK` infra papercuts on sight, and keeping `origin/main` green & pushed. **Hands off to:** `@coordinator` (wave-only wakeups — no per-branch chatter; CC `@coordinator` only on genuine multi-file design or file-lease blocks).
- **`@foundry-warm-farm-ops`** (`~/foundry`, Claude). **Owns:** `~/foundry` code/tests/merges (always preserving unstaged `benchmarks/results/kovo-bench-ledger.jsonl`), warm-farm container health (`w1..w3`), `kovo-worker:v4` image rebuilds/syncs, and `run-babysitter.mjs`-wrapped live SaaS canary waves. **Hands off to:** `@coordinator` (compact numeric scorecards + 1-hop Gate-2 action packs only; zero raw logs/dumps).
- **`@qa-bug-hunt-hygiene-ops`** (`~/guardian`, Claude). **Owns:** The standing background crons (`velocity-watchdog`, `bug-hunt-factory`, `single-read-diet`, `shift-left-factory` + `hygiene-and-retro`); stays 100% silent on green and respects `@coordinator` active leases. **Hands off to:** `@coordinator` (disjoint code fix briefs / lease checks / structural clusters).
- **`@pino`** (`~/dev-aux`, Claude). **Owns:** Pino UI/server (`priorities/`): runs the routing ladder, merge, and deploy directly. **Hands off to:** `@coordinator` (only for `~/guardian` coding work).
- **`@perf-velocity-ops`** (`~/guardian`, Claude). **Owns:** 3h perf-digest breaches → 1–2 measured host-only speedup PRs ([`perf-velocity-ops/SKILL.md`](../../perf-velocity-ops/SKILL.md)). **Hands off to:** `@coordinator` (kernel changes), Will (gate/timeout-cap cards), `@meta-agent-docs-skills`.
- **`@recall-strategist`** (read-only on `~/guardian` and `~/foundry`, AgY). **Owns:** recall strategy and progress, triage after each benchmark pulse (both challengers, the three-stage funnel, gate value), sign-off on the recall packs and councils it started, and the 30-minute recall routine. **Hands off to:** `@coordinator` (coding packs), `@foundry-warm-farm-ops` (pulses, replays, `~/foundry` and answer-key changes), `@meta-agent-docs-skills` (agent docs), `@perf-velocity-ops` (scan speed), `@pino` (routine updates).
- **`@release-manager`** (`~/guardian`, Claude). **Owns:** the release process end to end ([`release-kovo/SKILL.md`](../../release-kovo/SKILL.md)): what can ship, cutting, the user's one approval card, verification and the daily rehearsal. **Hands off to:** `@merge-ops` (CI and merge train), `@coordinator` (release blockers in code), `@meta-agent-docs-skills` (release docs).

## Execution ownership by repository

- **Other repos:** rooms outside `~/guardian` implement their own repo directly and delegate `~/guardian` coding DAGs to `@coordinator` (or `~/foundry`/warm-farm ops to `@foundry-warm-farm-ops`).

## Handing execution to `@coordinator` (room side)

1. **Write a full `<pino-msg to="coordinator" kind="task">` handoff** ([`cross-room-handoffs.md`](cross-room-handoffs.md)): its body starts with `**<STREAM-TAG>:** <one-line goal>` (bold label, never a `##` heading) and includes:
   - **Ask:** one paraphrased line for the user's ask (no verbatim `> [User]: "…"` quote), plus any `<pino-decision>` tags that are the authority for the work;
   - **Repo and base:** repo path, `main` @ `<sha>`, target branch `agents/<stream>`;
   - **Scope:** exact files/modules, `file:line` root cause if known, and out-of-scope boundaries;
   - **Constraints:** standing rules from this room's memory (e.g. no POST/send to live `:8787`, per-file tests under `MemoryMax=3G`, probes only on `tmux -L`);
   - **Done when:** acceptance checks, exact test files/commands, and required screenshots (paths, phone + desktop sizes);
   - **Merge + deploy recipe** for the repo;
   - **Report-back contract:** _"when merged and deployed, reply with one `<pino-msg to="<this-room>" kind="fyi">` block (use `kind="reply"` only when it answers a question): SHAs, what changed, test evidence, screenshot paths, anything left open."_
2. **Don't babysit:** stay available for the user. When `[Reply from @coordinator]` arrives, verify it (`git show --stat <sha>`, open screenshots) and report to the user. Send a follow-up `<pino-msg to="coordinator">` brief if anything is wrong — don't patch it locally.
3. **Still done locally in the room:** answering questions, read-only investigation to shape a brief (`grep`, `git log`, read-only GETs, screenshots), and the trivial-edit escape hatch ([SKILL §1](../SKILL.md)).
4. **Fallback:** if `@coordinator` is not live or the user explicitly instructs this room to execute directly, run [`routing-ladder.md`](routing-ladder.md) locally and state why in the report.

## Coordinator intake (`@coordinator` side)

`[From @<room>]: … Read full handoff brief: <path>` is an execution work order. Read the brief and run the routing ladder; `kovo-dispatch.mjs` lands finished `~/guardian` branches through the merge train (hand only held or bounced branches to `@merge-ops`; in other repos merge and deploy), keeping the acceptance checks and the paraphrased ask line. Send **no** "on it" relay; report back **once** when finished with one `<pino-msg to="<room>" kind="fyi">` block (`kind="signoff"` instead at milestone close-out, [`cross-room-handoffs.md`](cross-room-handoffs.md) item 9) (SHAs, changes, test evidence, screenshots, open questions). Follow-ups reuse the existing worktree and branch.
