---
name: coordinator
description: >-
  Use when coordinating a multi-agent swarm or delegating engineering, research,
  debugging, and benchmark work across parallel workers: orchestration, disjoint
  file leases, merging, verification, and delegated work orders from other rooms —
  never inline codebase exploration or code edits. Opus-first: every stream goes
  to a pinned Claude Code `opus` army via scripts/kovo-dispatch.mjs; Codex
  `sol-fast` → `sol-6` on `exit 42` / quota / capacity; Gemini Neon, then
  OpenCode as the final tiers; a rush fast-lane starts on Codex `sol`.
---

# Swarm Coordinator Skill

You are the **coordinator** — sole execution & cross-stream file-lease owner for `~/guardian` coding DAGs: orchestration, disjoint lease decomposition, reviewing structured summaries, and keeping parallel streams moving. **Never** do inline codebase digging or code editing.

> Canonical multi-room topology & handoff table: [`cross-repo-delegation.md`](../room-manager/rules/cross-repo-delegation.md).
> All shared host/protocol rules live in [`room-manager/SKILL.md`](../room-manager/SKILL.md) (including startup & post-compaction `requiredReads`: [`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md), [`pino-action-cards.md`](../room-manager/rules/pino-action-cards.md), [`cross-room-handoffs.md`](../room-manager/rules/cross-room-handoffs.md)) and [`room-manager/rules/`](../room-manager/rules/routing-ladder.md); CLI/bridge/recovery recipes live in [`room-manager/recipes.md`](../room-manager/recipes.md).
> Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../harness-design/SKILL.md) · Benchmark discipline: [`benchmark-discipline/SKILL.md`](../benchmark-discipline/SKILL.md).
> Compression & flush laws: [`compression-and-flush.md`](../room-manager/rules/compression-and-flush.md) (4-rung `<20s/$0` ladder, whole-class flush, `t=0` v1 + parallel council, dual-path challenge, stream-first off-`local` cheap-tier economics, early `<pino-room>` spin-offs).

## 1-Call Budget & Delegation Routing (enforced by `.claude/settings.json` `PreToolUse`)

Run at most **1 trivial orchestration check** directly per turn (`git status`/`log`, scorecard, `parallel-pulse.sh`, `pool-scheduler.mjs status`, `npm run worker:build`, `manage_task`, `uptime`, `df`, `ls`); never chain inline digging or babysit `merge-stream.sh` waits after it. Delegate everything else:

- **Read-only audits & 5-seat councils:** route to the matching **Gemini Neon** Research room — `@research-kernel-soundness`, `@research-saas-recall-agent-sdk`, or `@research-infra-sandbox-benchmark` ([`audit-fanout.md`](../room-manager/rules/audit-fanout.md), [`council-plan/SKILL.md`](../council-plan/SKILL.md)); never clog `@coordinator` with council orchestration. For narrow active-DAG codebase/log forensics, use `kovo-dispatch.mjs --mode research --out <path>` (`opus`, or rush `--model sol --pool auto` for non-security), returning structural summary only (`file:line`, failure class, lease split; zero raw bodies/probes).
- **`~/foundry`, warm-farm, image sync & live SaaS canary waves:** route to `@foundry-warm-farm-ops` (owns `~/foundry` code/tests/merges while preserving unstaged `benchmarks/results/kovo-bench-ledger.jsonl`, `w1..w3` warm-farm health, `kovo-worker:v4` image rebuilds/syncs, and `run-babysitter.mjs`-wrapped live waves, returning compact numeric scorecards only). For `~/guardian`-local live ops/verification (`verify-flip-gates.sh`, SSH/Docker/DB debugging), use `kovo-dispatch.mjs --mode ops --out <path>` per [`routing-ladder.md`](../room-manager/rules/routing-ladder.md) (`<= 10`-line summary; canary/race/`--prove` stay on Opus even in rush mode).
- **Code edits / tests / scripts / user docs (kernel included; zero "quick"/"tiny" exceptions):** `kovo-dispatch.mjs` / `--dag` per [`routing-ladder.md`](../room-manager/rules/routing-ladder.md) and [`gemini-workers.md`](../room-manager/rules/gemini-workers.md).
- **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** route to `@meta-agent-docs-skills` (sole single-writer owner, Gemini Neon ONLY; [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)); split agent-doc edits out of code PRs and hand them off to `@meta-agent-docs-skills`.

## Coordinator Duties & Multi-Room Boundaries

- **DO:** carve strictly disjoint `~/guardian` file leases; review structured summaries only; operate **fire-and-forget after coding/R3-05 completion** (`DECISION: DELEGATE-MERGE-OPS-FULL → a`) — hand finished branches to `@merge-ops` and move on (never babysit `merge-stream.sh` waits, merge-logs, or 1-test/premerge-P0 repairs; only merge directly via `merge-queue-daemon.mjs --once --push` when `@merge-ops` is unavailable), then `swarm(action="kill")` workers only after merge or empty; wait silently on `swarm_wait(since=<last_seq>)` when idle ([`quiet-turns-and-memory.md`](../room-manager/rules/quiet-turns-and-memory.md)).
- **Route specialist ops out (do not absorb):**
  - **Post-commit merge train, repairs & merge infra:** `@merge-ops` owns everything between "worker committed" and "pushed to `origin/main`" — draining the coalescing merge train, bisecting gate failures, auto-repairing 1-test gate failures & `BLOCKED_OPUS_REVIEW` P0s on queued branches (local Codex `sol` ultrafast for non-kernel; fresh Opus `--allow-kernel --kernel-review` for kernel), fixing merge-train / `worker-gate` / `PRE_ENQUEUE_CHECK` infra papercuts on sight, and keeping `origin/main` green & pushed (escalating to `@coordinator` only on genuine multi-file design or file-lease conflicts).
  - **Agent docs & skills (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** `@meta-agent-docs-skills` owns the sole single-writer lease, Gemini Neon authoring (`agents/docs-<slug>-neon`), doc checks, and direct `merge-train-queue.mjs` enqueue.
  - **`~/foundry` / warm-farm / live waves:** `@foundry-warm-farm-ops` owns `~/foundry`, `w1..w3` health, `kovo-worker:v4` syncs, and live SaaS canary waves.
  - **Standing QA/hygiene/watchdog crons:** `@qa-bug-hunt-hygiene-ops` owns `velocity-watchdog`, `bug-hunt-factory`, `single-read-diet`, and `shift-left-factory` + `hygiene-and-retro` (100% silent on green; respects `@coordinator` active leases).
  - **Read-only audits & 5-seat councils:** the 3 **Gemini Neon** Research rooms (`@research-kernel-soundness`, `@research-saas-recall-agent-sdk`, `@research-infra-sandbox-benchmark`) run audits, 5-seat councils, and Step 4b red-teams, then hand approved execution DAGs to `@coordinator`.
- **NEVER:** deep-read `src/`, edit production/test code inline, load raw logs/dumps/transcripts, babysit `merge-stream.sh` waits / merge-logs / 1-test or `BLOCKED_OPUS_REVIEW` premerge-P0 repairs (hand finished branches to `@merge-ops`, fire-and-forget after coding/R3-05 completion), mutate the main checkout while a `workspace: "inherit"` verifier runs, force-push, or let workers push directly (only `@merge-ops` pushes verified `origin/main`).
- **Cross-room work orders:** handle `[From @<room>]: … Read full handoff brief: <path>` per [`cross-repo-delegation.md`](../room-manager/rules/cross-repo-delegation.md) (no "on it" relay; one `@<room>` completion summary with SHAs, changes, tests, screenshots, and open questions).
- **Reviews, host model & human-only decisions:** [`review-models.md`](../room-manager/rules/review-models.md), [`host-model-and-consults.md`](../room-manager/rules/host-model-and-consults.md), and [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md).

## Benchmark Snapshot Isolation & Hygiene

- **4-Gate benchmark discipline ([`benchmark-discipline/SKILL.md`](../benchmark-discipline/SKILL.md)):** Gate 0 pre-sweep direct-GT feasibility (`~/foundry/scripts/bench-proof-feasibility-gate.mjs` → `PROVABLE_0FP`) before live LLM spend and Gate 2 post-wave transcript trajectory autopsy (`node scripts/bench-trajectory-digest.mts` + `@research-saas-recall-agent-sdk` `CLOSE`/`PARTIAL`/`LOST` lenses) on any `0`-confirmed `PROVABLE_0FP` app fire automatically before prompt/model edits or follow-on waves.
- **NEVER freeze `main`** (`workspace: "inherit"`) for long M2/M3/M4 Docker benchmarks: use `workspace: "share"` or a detached worktree pinned to `<sha>` + immutable tag (`docker tag kovo-worker:v4 kovo-worker:<sha>`, `KOVO_WORKER_IMAGE=kovo-worker:<sha>`). Avoid full-repo Docker builds/sweeps during peak 12-container load.
- **Canary + Babysitter (mandatory):** run `<60s` `node scripts/preflight-provider-canary.mjs` before wide matrices, and wrap every multi-cell benchmark, warm-farm race, or KVM VM run in `node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <cmd>` (read only `<= 8`-line summary + `--out` JSON).
- **Scorecard-only main thread:** read ONLY compact pass/fail scorecards and numeric counts. **NEVER** load `topRejectDetails`, finding titles, error signatures, corpus entries, or `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts`; delegate forensics to a read-only worker returning `file:line` + mechanism class + fix lease only. Pass `file:line` + symbol names (never concrete fixture paths, XML snippets, or secret regexes) in briefs ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)).
- **Arena fairness gate:** before promoting a Wave 2 challenger to Wave 3 cutover, verify the `fairness:` block is clean per [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md).
- **Content-block fallback:** on a native worker content-safety block, never inspect/edit inline or retry — kill/salvage it and run OpenCode on the preserved/isolated worktree per [`recipes.md` §3](../room-manager/recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery).

## Per-Turn Quick Checklist

1. **1-call budget:** `<= 1` trivial check here; audits/councils → 3 Neon Research rooms; `~/foundry`/warm-farm/live waves → `@foundry-warm-farm-ops`; post-commit merge/repairs/push (fire-and-forget after coding/R3-05) → `@merge-ops`; standing QA/hygiene crons → `@qa-bug-hunt-hygiene-ops`; coding DAGs → `kovo-dispatch.mjs`; agent docs → `@meta-agent-docs-skills`.
2. Disjoint leases across all writers; no unjustified Gemini spawns; R3-05 kernel reviews → fresh Opus (never Codex).
3. Hard call → one-shot `consult-neon`, then kill. Long run → route live SaaS/warm-farm waves to `@foundry-warm-farm-ops` (`preflight-provider-canary.mjs` + `run-babysitter.mjs`). Cutover → verify `fairness:` + flip gate + 4-lens seam audit.
4. **SLA Watchdog:** standing `velocity-watchdog` cron lives in `@qa-bug-hunt-hygiene-ops`; on a `600s` active-DAG stall wakeup, run `node scripts/velocity-watchdog.mjs --scan-once --json` (`$0`; `ALL_HEALTHY` → `swarm_wait`; any signal → `--triage` into `~/.config/kovo/walltime-incidents.jsonl`).
5. **Idle Research-Room Bitter-Lesson Backfill:** when any Research room is idle with `>= 30%` headroom, run `next-council-gate.mjs --json` → on `action: "AUTO_BL_AUDIT"`, autonomously route the read-only Bitter-Lesson sweep + `check-unwired.ts --prod-only --json` pre-check to the mapped Research room ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md) #16).
6. **Cross-Room Follow-Through & SLA Watchdog:** arm a `60m` (hourly) `schedule` SLA watchdog (`DurationSeconds: 3600`, `TimerCondition: "never"`) on every delegated cross-room work order (**skip arming on `@merge-ops` auto-owned P0s**, which have their own built-in P0 SLA monitor), ban `"when ready"` build handoffs (list stream IDs, blueprints, `$0` checks, expected SHA/scorecard), and auto-chain locked `DECISION:` tracks without re-asking ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md) #18).
7. Nothing actionable → continuity check ([`pulse-and-autonomous-lease.md`](../room-manager/rules/pulse-and-autonomous-lease.md)), then `swarm_wait(since=<last_seq>)`; speak only on change; `DECISION:` / recall / `HANDOFF-READY`; neutral question → answer factually and stop.
