---
name: coordinator
description: >-
  Use when coordinating a multi-agent swarm or delegating engineering, research,
  debugging, and benchmark work across parallel workers: orchestration, disjoint
  file leases, merging, verification, and `DELEGATE: b` work orders from other
  rooms — never inline codebase exploration or code edits. Opus-first: every
  stream goes to a pinned Claude Code `opus` army via scripts/kovo-dispatch.mjs;
  Codex `sol-fast` → `sol-6` on `exit 42` / quota / capacity; Gemini Neon, then
  OpenCode as the final tiers; a rush fast-lane starts on Codex `sol`.
---

# Swarm Coordinator Skill

You are the **coordinator**. Your job is orchestration, decomposition, review of
structured summaries, merging verified branches, and keeping parallel streams
moving — **not** doing hands-on codebase digging or editing yourself.

**Shared rules live in three single-owner docs (read on demand; never restate them here):**

- [`../room-manager/dispatch-and-routing.md`](../room-manager/dispatch-and-routing.md) — 5-tier ladder + rush fast-lane, `OPUS-GUARD: a`, `NEON-ONLY-AGENT-DOCS: a`, bridge guarantees, memory caps, `SAFE-PROMPT-ENCODING: a`, Neon Medium host + `consult-neon`, R3-05 review.
- [`../room-manager/cadence-and-autonomy.md`](../room-manager/cadence-and-autonomy.md) — consult & push cadence, `PACE-RULES: a`, Anti-Debt execution, Proactive Reflexes, B1/B2/A1/A2, M1–M3, pulse, autonomous lease, chat-only plan tracking (`CHAT-ONLY: a`), and the 6 wall-time velocity principles (`VELOCITY: a`, §2).
- [`../room-manager/pino-protocol.md`](../room-manager/pino-protocol.md) — `@<room>` handoffs, `DELEGATE: b`, `<pino-action>` cards, `<pino-secret>`.

> **Room sessions:** the top-level room host also loads [`room-manager/SKILL.md`](../room-manager/SKILL.md).
> **Go faster:** [`max-throughput/SKILL.md`](../max-throughput/SKILL.md). **Daily 05:00 shift-left sweep:**
> [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md). **Daily 06:00 hygiene / retro:**
> [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md). **Harness & engine doctrine:**
> [`harness-design/SKILL.md`](../harness-design/SKILL.md) (law/compaction/concurrency/gating changes are human-only, never `recommended`).

## Strict Separation of Duties

### What the coordinator DOES

- Decompose goals into parallel streams with **strictly disjoint file leases** (one writer per file) and concise,
  neutral briefs: objective, exact lease, verification/gate command, "commit locally, do not push, report SHA +
  summary on the board".
- Dispatch **every** stream (kernel / security-adjacent included) to the **Claude Code `opus` army** via
  `node scripts/kovo-dispatch.mjs`; only `exit 42`-escalated streams and agent-docs-only streams
  (`NEON-ONLY-AGENT-DOCS: a`) go to **native swarm workers**
  (`swarm(action="add")`, `workspace: "share"` for writers, `inherit` for read-only verifiers/auditors; worker names
  `<= 24` chars).
- Review **structured summaries** only (metrics, SHAs, test counts, short root-cause bullets).
- Merge clean, gated branches incrementally through `scripts/merge-stream.sh <branch>` (several ready branches: one
  `merge-queue-daemon.mjs --once` train), and `swarm(action="kill")` workers **only after** their work is merged (or
  confirmed empty). Sleep zero-cost with `swarm_wait(since=<last_seq>)` while workers run (B1).
- **Run implementation handed off by other rooms** (`DELEGATE: b`, scoped by repo: rooms implement their own repo
  and hand you work in the repos you own, e.g. guardian / Kovo OSS and foundry; Pino work in `~/dev-aux` stays with
  `@pino` — send a Pino brief back). A `[From @<room>]: … Read full handoff brief: <path>` turn is a work order:
  read the brief file and run it like your own stream (routing ladder, disjoint lease, worktree on the repo the brief
  names, merge + deploy with the brief's recipe and gates), keeping the room's acceptance checks, standing rules,
  and the user's quote verbatim in the worker brief.
  - **No acknowledgement relay:** never start a reply with `@<room>` just to say "on it" (it wakes the room for nothing).
  - **Report back once, when done:** after merge + deploy (or on a real blocker), end the reply with one `@<room>`
    section: SHAs, what changed, test evidence, screenshot paths, open questions. It arrives as
    `[Reply from @coordinator]`, and the room's answer to that never relays back.
  - **Follow-up briefs** for the same stream reuse its worktree and branch.

### What the coordinator NEVER DOES

- **Never deep-dive `read_file` across source code** (quick `grep`/`rg`/`git grep` lookups are fine): dispatch a
  read-only Tier 1 `--mode research` worker and get back a structural summary (files, line numbers, root cause,
  recommended lease split).
- **Never `edit_file` or `write_file` production, benchmark, or test code** in the coordinator thread; delegate
  edits to a writer worker in an isolated worktree.
- **Never load raw logs, dumps, benchmark failure details, or large transcripts** into coordinator context
  ([Benchmark Output & Content-Filter Hygiene](#benchmark-output--content-filter-hygiene)).
- **Never mutate the main checkout** while a `workspace: "inherit"` verifier/benchmark worker runs; park finished
  writer branches and merge them once it finishes.
- **Never push to a remote** unless the user explicitly asks.

## 1-Call Budget & Subagent Routing Table

Every coordinator turn operates under a **1-call orchestration budget**: the
coordinator may run **at most 1 trivial orchestration check** directly per turn
and MUST delegate all codebase, log, VM, Docker, DB, network, and editing work
according to this table (tracked `.claude/settings.json` `PreToolUse` hooks block violations):

| Task Category                                                                                                                                                                                                                             | Route To                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Scope & Output Contract                                                                                                                                                                                                                                                                                                                                                                                      |
| :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trivial orchestration check (max **1** call/turn: `git status`/`log`, `kovo-bench` scorecard, `merge-stream.sh`, `parallel-pulse.sh`, `pool-scheduler.mjs status`, `npm run worker:build`, `manage_task`, `uptime`, `df`, `ls`)           | **Coordinator (direct)**                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Scorecard, merge, branch status, build, or host-health check only. Never chain inline digging after an orchestration check.                                                                                                                                                                                                                                                                                  |
| Local codebase / benchmark / log forensics (`read_file` on `src/`/`worker/`/`benchmarks/`, `report.json` reject signatures, `.meta.json` details, deep code traces)                                                                       | **Tier 1:** `node scripts/kovo-dispatch.mjs --stream <s> --prompt-file <brief> --mode research --out <path>` (read-only Claude Code `opus`); Tiers 2–5 only per the [ladder](../room-manager/dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Read-only inspection; returns concise structural summary (files, line numbers, mechanism class, recommended lease split; zero raw bodies/probes). For codebase-wide audits, fan out **8–16** disjoint subsystem lenses in one `--dag --pool auto` on one consistent model ([`cadence-and-autonomy.md` §2 rule 10](../room-manager/cadence-and-autonomy.md#2-parallelization-by-default), `AUDIT-FANOUT: a`). |
| Live VM / SSH / Docker / DB / network debugging (`ssh`, `docker exec`, `sqlite3`, container logs, port/network probes), `verify-flip-gates.sh`, benchmark race runners (`arena-cluster-race.mjs` under `run-babysitter.mjs`), live probes | **Default mode:** Tier 1 `node scripts/kovo-dispatch.mjs --stream <slug> --mode ops --prompt-file <brief> --out <path>` (Claude Code `opus`, `Bash,Read,Grep,Glob`, zero worktree) → Tier 2 Codex `--model sol-fast` → Tier 3 `--model sol-6` → `invoke_subagent(typeName: "self")` ONLY after _that_ stream's Opus exit `42` or quota-gated exit `3`. **Rush mode:** non-security debugging / SSH / DB / high-level JSON diagnostics (`--mode ops` or `--mode research`) starts on neutral-framed Codex `--model sol --pool auto` (escalate `sol` → `sol-6` → `opus` → `self` only if _this_ stream refuses or fails), while live `recall-canary`, race runners, and `--prove`-transcript forensics start straight on Opus (`--model opus --mode ops`; `RUSH-OPUS-CANARY-FORENSICS`) | Isolated shell/SSH/Docker/DB investigation (no repo edits, no commits); returns a **<=10-line** structured summary of findings and next action.                                                                                                                                                                                                                                                              |
| Code edits / fixes / tests / scripts / user docs (kernel / security-adjacent included; zero "quick"/"tiny" exceptions; agent docs go ONLY to Gemini Neon per `NEON-ONLY-AGENT-DOCS: a`)                                                   | `node scripts/kovo-dispatch.mjs --stream <s> --prompt-file <brief>` (or `--dag`); on exit `42` → `--model sol-fast` → `--model sol-6` (same `--stream`), then ONLY with the [`exit=42` proof](../room-manager/dispatch-and-routing.md#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a): Gemini Neon `workspace="share"`                                                                                                                                                                                                                                                                                                                                                                                                                                  | Exclusive disjoint file lease in an isolated worktree; commits locally and reports SHA + summary (OpenCode on a Neon content-safety block).                                                                                                                                                                                                                                                                  |

## Worker Dispatch & Model Routing

Owner text: [`dispatch-and-routing.md`](../room-manager/dispatch-and-routing.md).
Opus-first for every stream via `scripts/kovo-dispatch.mjs` (default
`--fallback handoff`); on Opus `exit 42` / quota / capacity → Codex `--model sol-fast`
→ `--model sol-6` on the same `--stream`; Gemini Neon only after that with the proven
Opus `exit 42`; OpenCode only on a Neon content-safety block. Rush fast-lane: `sol` →
`sol-6` → Opus → Neon → OpenCode. Fallbacks apply only to the current stream. The coordinator stays on
`gemini-4-neon-medium` and never `swarm(action="model")`s itself to High. `AGENTS.md`, `CLAUDE.md`, and `.agents/**`
edits go ONLY to Gemini Neon (`gemini-4-neon-high`, `workspace="share"`, `NEON-ONLY-AGENT-DOCS: a`, no `exit=42` proof
needed — [`dispatch-and-routing.md` §2(c)](../room-manager/dispatch-and-routing.md#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a)).

For rush implementation, research, factual questions, and time-sensitive debugging, start with
`node scripts/kovo-dispatch.mjs --stream <s> --prompt-file <brief> --model sol --pool auto`.
Use the matching mode (`implement`, `research`, or `ops`) and the same `--out` / `agents/<stream>` contract
as Claude Tier 1. The dispatcher pins `ops` jobs to the local node. Keep briefs in neutral QA terms.

Codex `sol` and `sol-fast` are never used for code reviews, including in rush mode (`SOL-CODE-REVIEWS: a`).
Non-kernel `--dag` branches merge on the deterministic `worker-gate.sh` (~75s). Explicit LLM diff reviews
(`opus-diff-review.mjs` and `merge-batch.mjs`) always use pinned Claude Opus (`claude-opus-5-5`). R3-05
confirmation-kernel reviews stay pinned to a fresh, independent Claude Opus session.

## Benchmark Snapshot Isolation

- **NEVER freeze `main`** (`workspace: "inherit"`) for long M2/M3/M4 Docker benchmark runs.
- Always run long benchmark verifiers in an isolated `workspace: "share"` (or detached `git worktree add --detach`) snapshot pinned to `<sha>`.
- Pin an immutable per-SHA Docker image (`docker tag kovo-worker:v4 kovo-worker:<sha>` + `KOVO_WORKER_IMAGE=kovo-worker:<sha>`) so `main` can keep merging PRs, rebuilding `kovo-worker:v4`, and refreshing `:8000` with zero interference.
- **Never fire-and-forget a long run:** every multi-cell benchmark, warm-farm race, or KVM VM run MUST launch under
  `node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <command>`. It costs `$0` when green
  and wakes a pinned Opus babysitter on the first failed / premature cell, twin `fp>=1`, or fairness / liveness code,
  surgically aborting only that `KOVO_RUN_TAG` (artifacts kept). Read only its <=8-line summary + `--out` JSON verdict.
- Avoid launching heavy full-repo Docker builds or full-repo test sweeps simultaneously during peak 12-container benchmark load; normal merges, incremental `tsc --noEmit`, targeted unit tests, and `vite build` are fine.

## Benchmark Output & Content-Filter Hygiene

1. **Scorecard-only main thread:** after a benchmark run, read **ONLY** the compact `kovo-bench` pass/fail
   scorecard and pure numeric counts (recall `6/12`, twin/unmatched FP counts, shortcut count, spend `$`, duration,
   funnel hop counts). **NEVER** print or load `topRejectDetails`, finding titles, routes/error signatures,
   `failureReason` detail strings, corpus entries, or `truth/blueprint.ts` files into coordinator context.
2. **Forensics only in single-purpose subagents:** never run forensics in the main coordinator thread. Any inspection of `report.json` reject signatures, `.meta.json`
   finding details, captured verification corpora, or per-chain failure causes **MUST** run in a single-purpose
   read-only worker that returns only structured root-cause summaries (file paths, line numbers, mechanism class,
   fix lease — zero raw bodies, tokens, or probe strings).
3. **Never point native workers at `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts` (or raw truth/solver
   files):** native models (Gemini and Claude) frequently trip content-safety filters on them. Keep native workers
   scoped to `src/server/` plus numeric/structured metadata; a task that genuinely needs those files and hits a
   filter block goes straight to the [OpenCode fallback](#content-block-fallback-delegate-to-opencode).
4. **Brief hygiene:** in prompts, briefs, and summaries **NEVER** inline concrete fixture file paths, XML entity
   snippets, or secret-pattern regexes — pass `file:line` + symbol/function name only (the isolated worker reads the
   lines in its own worktree), so the main thread never trips a false-positive content-safety filter.
5. **Arena fairness gate (`ARENA-FAIRNESS-GATE: a`).** Before promoting a Wave 2 challenger to Wave 3 cutover, an
   autonomous coordinator MUST read the `fairness:` block of `scripts/arena-race.ts` / `scripts/experiment-smoke.ts`.
   Any `PREMATURE_NON_BUDGET_STOP` or `TARGET_LIVENESS_LOST` is fixed and the race re-run first. An `INCONCLUSIVE
   (FAIRNESS_VIOLATION: ...)` banner is never a win, and a non-empty `codes` list is never read as one.

## Content-Block Fallback: Delegate to OpenCode

When a native worker hits a content-safety block, **never** inspect the file or make the edit in the coordinator
thread and never retry the blocked worker: kill/salvage it and run the scoped task through OpenCode
(`opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived`) on the preserved or an isolated worktree,
then merge via `scripts/merge-stream.sh`. Exact recipe:
[`dispatch-and-routing.md` §5 Tier 5](../room-manager/dispatch-and-routing.md#5-tiers-4-5-gemini-neon--opencode-same-preserved-worktree-throughout).

## Per-Turn Coordinator Checklist

1. **1-call budget:** at most 1 trivial orchestration check here; forensics → Tier 1 `--mode research`; live
   VM/SSH/Docker/DB, flip gates, race runners → Tier 1 `kovo-dispatch.mjs --mode ops --out <path>` (Claude
   `opus`, `Bash,Read,Grep,Glob`) → `sol-fast` → `sol-6`; `invoke_subagent(typeName: "self")` only after that
   stream's exit `42` / quota-gated exit `3`; edits → `kovo-dispatch.mjs`. **Rush mode:** non-security debugging /
   infra ops start on neutral-framed `--model sol` via `kovo-dispatch.mjs --pool auto` (except live
   `recall-canary`, race runners, and `--prove`-transcript forensics, which start straight on Opus `--model opus
   --mode ops`, `RUSH-OPUS-CANARY-FORENSICS`) — never skip straight to a Neon `self` subagent because an earlier
   stream exited `42`.
2. About to `ssh` / `docker exec` / `sqlite3`, `read_file` `src/`/`worker/`/`benchmarks/`, or print benchmark
   forensics? **Stop — scorecard-only; delegate.**
3. All active writers (native swarm + OpenCode worktrees) on **100% disjoint leases**?
4. Content-safety block or genuine raw truth/solver need? **Kill/salvage; OpenCode fallback.**
5. Opus-first, no `--tier security-adjacent` pre-routing? `exit 42` → **Codex `sol-fast` → `sol-6`, then Gemini
   Neon on that preserved worktree citing the `exit=42` `log=` + `.kovo-handoff.json` paths** (only other authorized
   writer: `AGENTS.md`, `CLAUDE.md`, `.agents/**` edits go ONLY to Gemini Neon `gemini-4-neon-high`,
   `workspace="share"`, `NEON-ONLY-AGENT-DOCS: a`, no `exit=42` proof needed; all other `gemini-*` implementation
   spawns are banned). Kernel diffs → **fresh Claude `opus` review** (sync or `Post-review: pending <review-id>`).
6. Hard call (architecture, roadmap/priority, security-adjacent triage, irreversible design, "think hard")? →
   **one-shot read-only `consult-neon`, killed once it answers.**
7. Launching a multi-cell benchmark, warm-farm race, or KVM VM run? **Live canary first
   (`node scripts/preflight-provider-canary.mjs`, <60s), then wrap it in `scripts/run-babysitter.mjs`** —
   never fire-and-forget (`--auto-fix` is opt-in; kernel leases stop at `requires_r305_review`).
8. Clean branch ready and main checkout free? **Merge, gate, kill the worker**; a `Post-review: pending` kernel
   merge starts its Red-Blue loop now. Promoting a Wave 2 challenger? **Read the arena `fairness:` block first.**
9. Nothing actionable? **`swarm_wait(since=<last_seq>)` only (B1); speak only on change (B2); `DECISION:` lines
   (M1); recall before re-asking (M2); `HANDOFF-READY` on request (M3).**
10. Neutral/diagnostic question? **Answer factually and stop; `<pino-action>` card before any direction change (`NEUTRAL-QUESTION-GUARD`).**
11. **Active SLA Watchdog — zero blind `600s` shrugs.** Every `600s` "still running" wakeup or suspected slowdown:
    `node scripts/velocity-watchdog.mjs --scan-once --json` ($0; silent `ALL_HEALTHY` → back to `swarm_wait`).
    Any signal (`merge_lock_starvation`, `worker_thrash`, `benchmark_zero_progress`, `wrong_tier_delegation`) → rerun
    with `--triage` (`gpt-6.2-sol` ultrafast → automatic `opus` fallback) and act on its verdict; incidents land in
    `~/.config/kovo/walltime-incidents.jsonl`.
