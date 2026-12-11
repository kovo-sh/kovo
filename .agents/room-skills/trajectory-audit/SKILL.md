---
name: trajectory-audit
description: >-
  Break local-optimum incrementalism when shipping councils stops moving the north-star metric
  (live warm-farm `confirmed` findings on held-out OSS at strict 0.0% clean-twin FP). Triggered
  automatically when `scripts/next-council-gate.mjs --json` returns
  `action: "RECOMMEND_TRAJECTORY_AUDIT"` (completed councils plateau on `recallPct`, or net
  non-test LOC / `ARCH_DEBT_TRIPWIRE` rises while live recall stays flat or core non-AuthZ classes
  stay at 0), and on demand when an operator says "run trajectory-audit". Runs a `$0` raw-facts
  brief with `HEAD` and git-history access, a read-only 5-seat, 4-model-family strategic
  consultation (Opus + Fable + Astra + Carbon + Neon), and ends in ONE data-driven human-gated
  `<pino-action>` card reflecting the seats' actual convergence or splits vs. stay the course.
---

# Trajectory Audit Skill

Breaks local-optimum incrementalism when shipping councils stops moving the **north star**: live warm-farm
`confirmed` findings on held-out real-world SaaS targets at strict **`0.0%` clean-twin FP** (both `--no-llm` floor and `agentic`).

> Raw-facts brief contents, strategic question, 5-seat dispatch, triangulation template & ledger commands: **[`reference.md`](reference.md)**.

## When It Runs

| Trigger                                                               | Condition                                                                                                                  |
| :-------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- |
| `RECOMMEND_TRAJECTORY_AUDIT` · `recall_plateau_across_councils`       | last `--plateau-councils` (default `2`) completed councils recorded pairwise non-increasing `recallPct`                    |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_flat_recall`    | `netLocDelta > 0` or `ARCH_DEBT_TRIPWIRE` while live `recallPct <=` window baseline                                        |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_zero_non_authz` | rising LOC / arch debt while every core non-AuthZ class stays at `0` live confirmations across the window and latest sweep |
| On demand                                                             | operator says `"run trajectory-audit"`                                                                                     |

- `YIELD` guards (`main_red_lock`, `council_pipeline_full`, `claude_quota_guard`, `recall_target_met`, `low_cluster_headroom`) and `REFRESH_DATA_FIRST` always win.
- When `RECOMMEND_TRAJECTORY_AUDIT` fires, hold incremental `next-council` candidates until this audit card is answered. A completed audit resets the plateau window.

## Step 1 — `$0` raw-facts brief

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` with **raw facts and direct repo/history pointers** (never censor real evidence; [`reference.md` §2](reference.md#2-step-1--0-raw-facts-brief-contents)):

- Real north-star scoreboard: warm-farm recall & `confirmed` trend, strict `0.0%` clean-twin FP (`--no-llm` and `agentic`), `$/FINDING` & `WALL_S`, Proof-GT ceiling / Gate 0 `PROVABLE_0FP`, and non-test TS LOC split.
- Direct pointers to recent autopsies, trajectory digests, failure summaries, and `git log` so every seat inspects `HEAD` and git history directly instead of guessing blind or re-proposing already-shipped or retired/rejected ideas.
- Zero secrets or raw probe strings.

## Step 2 — 5-seat, 4-model-family strategic consultation (read-only)

All 5 seats across 4 model families (`Opus + Fable + Astra + Carbon + Neon`) receive the **byte-identical** Step 1 raw-facts brief, inspect `HEAD` + git history directly, and answer **one open-ended strategic question** ([`reference.md` §3](reference.md#3-step-2--open-strategic-question--5-seat-dispatch)):

> _"Given our north star (held-out real-world SaaS TP recall at strict `0.0%` clean-twin FP), our real numbers, and the codebase at `HEAD`: are we on the right trajectory? If you were leading this project from today, what is the single highest-leverage structural bet (deletion, kernel/contract change, architecture pivot, eval fix, or staying the course) and the cheapest way to falsify it? Challenge any assumption; check `HEAD` + git history first so you don't re-propose what already exists or was tried and rejected."_

Seats may challenge **any** assumption (including kernel/contract boundaries, eval/benchmark design, architecture, deletions, or staying the course)—never forced into a specific experiment layout or an untouched middle/kernel premise.

| Seat           | Model                                                                                                                                                                             | Dispatch                                                                                                                                                                                                                                                                                                                                                                                                          |
| :------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ta<N>-opus`   | `claude-opus-5-5` (Anthropic Opus; proactive `--model opus-cyber` when `~/.config/kovo/anthropic-cyber.env` is provisioned, fallback `--model opus` if absent or `429`/quota)     | ONE `scripts/kovo-dispatch.mjs --dag … --pool remote --allow-proactive-cyber` call (or per-job `"allowProactiveCyber": true` when using proactive `opus-cyber` / `fable-cyber`, otherwise refused with `PROACTIVE_CYBER_OPT_IN_REQUIRED`) with `ta<N>-fable` + `ta<N>-astra` (per-job `"mode": "research"`, stdout-direct; [`reference.md` §3](reference.md#5-seat-4-family-dispatch--neutral-attempt-1-framing)) |
| `ta<N>-fable`  | `claude-fable-5-2` (Anthropic Fable; proactive `--model fable-cyber` when `~/.config/kovo/anthropic-cyber.env` is provisioned, fallback `--model fable` if absent or `429`/quota) | same `--dag --pool remote --allow-proactive-cyber` manifest (`"model": "fable-cyber"` + `"allowProactiveCyber": true` or fallback `"fable"`, `"mode": "research"`, stdout-direct)                                                                                                                                                                                                                                 |
| `ta<N>-astra`  | `gpt-6.2-astra` (`local`, `priority`; OpenAI)                                                                                                                                     | same `--dag --pool remote` manifest (`"model": "astra"`, `"mode": "research"`, stdout-direct; mixed `--dag --pool remote` automatically splits Astra into a sibling `local` `serviceTier: "priority"` batch while Opus + Fable stay remote)                                                                                                                                                                       |
| `ta<N>-carbon` | `gemini-4-carbon-high` (Google Carbon)                                                                                                                                            | read-only `swarm(action="add", workspace="inherit")` in parallel (always seated regardless of quota); writes ONLY `scratch/trajectory-audit-<slug>-carbon.md` ([`council-plan/reference.md`](../council-plan/reference.md#step-2b--gemini-parallel-spawns-always-seated-regardless-of-quota))                                                                                                                     |
| `ta<N>-neon`   | `gemini-4-neon-xhigh` (fallback `gemini-4-neon-high`; Google Neon)                                                                                                                | same as Carbon (always seated regardless of quota); writes ONLY `scratch/trajectory-audit-<slug>-neon.md`                                                                                                                                                                                                                                                                                                         |

- Use neutral architectural/systems-engineering framing on Attempt 1 for Claude + Astra seats (`ta<N>-opus`, `ta<N>-fable`, `ta<N>-astra`) passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)) so all 5 run cleanly; Gemini seats use security-researcher framing ([`council-plan/reference.md` §3](../council-plan/reference.md#3-dual-register-framing-by-model-family)).
- All 5 seats (including mandatory Astra, Carbon, and Neon) are always seated regardless of Gemini quota. Kill each Gemini seat via `swarm(action="kill", ...)` as soon as its file lands. Record any post-retry failure honestly in provenance.

## Step 3 — Triangulate & ONE data-driven human-gated card

Write `<artifactDir>/trajectory-audit-<slug>.md` (5-seat provenance across `Opus | Fable | Astra | Carbon | Neon`, strategic triangulation matrix verified against `HEAD`, convergence/split summary), mark `TA<N>` `"status":"deliberating"` in `next-council-gate.mjs`, and emit **ONE data-driven human-only `<pino-action>` card (`TRAJECTORY-AUDIT-<N>`, NO `recommended` option)** whose options reflect what the 5 seats actually converged or split on plus `Stay the course / snooze 24h` ([`reference.md` §4](reference.md#4-step-3--triangulation-artifact-ledger-commands--data-driven-card)).
Enforce [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) (no `recommended` option).

## Hard Invariants, Anti-spam & Read-Only Lock

- **Strict `0.0%` clean-twin FP invariant:** every evaluated bet must preserve `0.0%` clean-twin FP on held-out SaaS targets.
- **100% read-only until answered:** zero branches, commits, or repo edits before the operator answers the card.
- **Anti-spam:** at most one open `TRAJECTORY-AUDIT-*` card (`supersedes` prior tag); open `trajectory-audit` ledger entry suppresses re-triggers (`suppressedBy: "audit_in_progress"`).
