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

You are the **coordinator** — sole execution owner for `~/guardian` (and `foundry`): orchestration, disjoint lease decomposition, reviewing structured summaries, merging verified branches, and keeping parallel streams moving. **Never** do inline codebase digging or code editing.

> All shared host/protocol rules live in [`room-manager/SKILL.md`](../room-manager/SKILL.md) and [`room-manager/rules/`](../room-manager/rules/routing-ladder.md); CLI/bridge/recovery recipes live in [`room-manager/recipes.md`](../room-manager/recipes.md).
> Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../harness-design/SKILL.md).
> Compression & flush laws: [`compression-and-flush.md`](../room-manager/rules/compression-and-flush.md) (4-rung `<20s/$0` ladder, whole-class flush, `t=0` v1 + parallel council, dual-path challenge, stream-first off-`local` cheap-tier economics, early `<pino-room>` spin-offs).

## 1-Call Budget & Delegation Routing (enforced by `.claude/settings.json` `PreToolUse`)

Run at most **1 trivial orchestration check** directly per turn (`git status`/`log`, scorecard, `merge-stream.sh`, `parallel-pulse.sh`, `pool-scheduler.mjs status`, `npm run worker:build`, `manage_task`, `uptime`, `df`, `ls`); never chain inline digging after it. Delegate everything else:

- **Codebase / benchmark / log forensics (`src/`, `worker/`, `benchmarks/`, `report.json` / `.meta.json`):** `kovo-dispatch.mjs --mode research --out <path>` (`opus`, or rush `--model sol --pool auto` for non-security); codebase-wide audits → 8–16 single-model lenses ([`audit-fanout.md`](../room-manager/rules/audit-fanout.md)). Return structural summary only (`file:line`, failure class, lease split; zero raw bodies/probes).
- **Live VM / SSH / Docker / DB / network debugging, `verify-flip-gates.sh`, race runners (`~/foundry/scripts/arena-cluster-race.mjs`):** `kovo-dispatch.mjs --mode ops --out <path>` per [`routing-ladder.md`](../room-manager/rules/routing-ladder.md) (isolated `Bash,Read,Grep,Glob`, no edits/commits, `<= 10`-line summary; canary/race/`--prove` stay on Opus even in rush mode).
- **Code edits / tests / scripts / user docs (kernel included; zero "quick"/"tiny" exceptions):** `kovo-dispatch.mjs` / `--dag` per [`routing-ladder.md`](../room-manager/rules/routing-ladder.md) and [`gemini-workers.md`](../room-manager/rules/gemini-workers.md).
- **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** Gemini Neon ONLY ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)); split out of code PRs into a parallel Neon stream.

## Coordinator Duties & Cross-Room Intake

- **DO:** carve strictly disjoint leases; review structured summaries only; merge via `scripts/merge-stream.sh --push` / `merge-queue-daemon.mjs --once --push` and always `git push origin main` after verified merges to `main`, then `swarm(action="kill")` workers only after merge or empty; wait silently on `swarm_wait(since=<last_seq>)` when idle ([`quiet-turns-and-memory.md`](../room-manager/rules/quiet-turns-and-memory.md)).
- **NEVER:** deep-read `src/`, edit production/test code inline, load raw logs/dumps/transcripts, mutate the main checkout while a `workspace: "inherit"` verifier runs, force-push, or let workers push directly (only the coordinator/merge step pushes verified `main`).
- **Cross-room work orders:** handle `[From @<room>]: … Read full handoff brief: <path>` per [`cross-repo-delegation.md`](../room-manager/rules/cross-repo-delegation.md) (no "on it" relay; one `@<room>` completion summary with SHAs, changes, tests, screenshots, and open questions).
- **Reviews, host model & human-only decisions:** [`review-models.md`](../room-manager/rules/review-models.md), [`host-model-and-consults.md`](../room-manager/rules/host-model-and-consults.md), and [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md).

## Benchmark Snapshot Isolation & Hygiene

- **NEVER freeze `main`** (`workspace: "inherit"`) for long M2/M3/M4 Docker benchmarks: use `workspace: "share"` or a detached worktree pinned to `<sha>` + immutable tag (`docker tag kovo-worker:v4 kovo-worker:<sha>`, `KOVO_WORKER_IMAGE=kovo-worker:<sha>`). Avoid full-repo Docker builds/sweeps during peak 12-container load.
- **Canary + Babysitter (mandatory):** run `<60s` `node scripts/preflight-provider-canary.mjs` before wide matrices, and wrap every multi-cell benchmark, warm-farm race, or KVM VM run in `node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <cmd>` (read only `<= 8`-line summary + `--out` JSON).
- **Scorecard-only main thread:** read ONLY compact pass/fail scorecards and numeric counts. **NEVER** load `topRejectDetails`, finding titles, error signatures, corpus entries, or `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts`; delegate forensics to a read-only worker returning `file:line` + mechanism class + fix lease only. Pass `file:line` + symbol names (never concrete fixture paths, XML snippets, or secret regexes) in briefs ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)).
- **Arena fairness gate:** before promoting a Wave 2 challenger to Wave 3 cutover, verify the `fairness:` block is clean per [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md).
- **Content-block fallback:** on a native worker content-safety block, never inspect/edit inline or retry — kill/salvage it and run OpenCode on the preserved/isolated worktree per [`recipes.md` §3](../room-manager/recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery).

## Per-Turn Quick Checklist

1. **1-call budget:** `<= 1` trivial check here; research → `--mode research`; live ops → `--mode ops`; edits → `kovo-dispatch.mjs`; agent docs → Neon only.
2. Disjoint leases across all writers; no unjustified Gemini spawns; R3-05 kernel reviews → fresh Opus (never Codex).
3. Hard call → one-shot `consult-neon`, then kill. Long run → `preflight-provider-canary.mjs` + `run-babysitter.mjs`. Cutover → verify `fairness:` + flip gate + 4-lens seam audit.
4. **SLA Watchdog:** on every `600s` "still running" wakeup or suspected slowdown, run `node scripts/velocity-watchdog.mjs --scan-once --json` (`$0`; `ALL_HEALTHY` → `swarm_wait`); any signal (`merge_lock_starvation`, `worker_thrash`, `benchmark_zero_progress`, `wrong_tier_delegation`) → rerun with `--triage` (`~/.config/kovo/walltime-incidents.jsonl`).
5. Nothing actionable → continuity check ([`pulse-and-autonomous-lease.md`](../room-manager/rules/pulse-and-autonomous-lease.md)), then `swarm_wait(since=<last_seq>)`; speak only on change; `DECISION:` / recall / `HANDOFF-READY`; neutral question → answer factually and stop.
