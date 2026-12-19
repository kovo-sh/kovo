---
name: trajectory-audit
description: >-
  Break local-optimum incrementalism when councils stop moving live warm-farm
  `confirmed` at 0.0% clean-twin FP. Use when `next-council-gate.mjs` returns
  `RECOMMEND_TRAJECTORY_AUDIT` or the operator says "run trajectory-audit"; runs
  a $0 raw-facts brief, a read-only 5-seat consultation, and ONE human-gated
  `<pino-action>` card.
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

- `YIELD` guards ([`next-council` Step 2](../next-council/SKILL.md#step-2--branch-strictly-on-action)) and `REFRESH_DATA_FIRST` always win.
- When `RECOMMEND_TRAJECTORY_AUDIT` fires, hold incremental `next-council` candidates until this audit card is answered. A completed audit resets the plateau window.

## Step 1 — `$0` raw-facts brief

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md`: uncensored north-star facts plus `HEAD` / git-history pointers, zero secrets or raw probe strings ([`reference.md` §2](reference.md#2-step-1--0-raw-facts-brief-contents)).

## Step 2 — 5-seat, 4-model-family strategic consultation (read-only)

All 5 seats across 4 model families (`Opus + Fable + Astra + Carbon + Neon`) receive the **byte-identical** Step 1 raw-facts brief, inspect `HEAD` + git history directly, and answer the single open strategic question in [`reference.md` §3](reference.md#3-step-2--open-strategic-question--5-seat-dispatch) (seats may challenge any assumption).

| Seat                               | Model                                                    | Dispatch                                                                                                                                                                                                                          |
| :--------------------------------- | :------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ta<N>-opus` / `-fable` / `-astra` | `claude-opus-5-5` / `claude-fable-5-2` / `gpt-6.3-astra` | one `--dag --pool remote --allow-proactive-cyber` manifest, research, stdout-direct (Astra on its `codexAttested` node, `local` by default; [`reference.md` §3](reference.md#3-step-2--open-strategic-question--5-seat-dispatch)) |
| `ta<N>-carbon` / `-neon`           | `gemini-4-carbon-high` / `gemini-4-neon-xhigh`           | read-only `swarm` ([Step 2b](../council-plan/reference.md#step-2b--gemini-parallel-spawns-always-seated-regardless-of-quota)), writes ONLY `scratch/trajectory-audit-<slug>-{carbon,neon}.md`                                     |

## Step 3 — Triangulate & ONE data-driven human-gated card

Write `<artifactDir>/trajectory-audit-<slug>.md` (5-seat provenance across `Opus | Fable | Astra | Carbon | Neon`, strategic triangulation matrix verified against `HEAD`, convergence/split summary), mark `TA<N>` `"status":"deliberating"` in `next-council-gate.mjs`, and emit **ONE data-driven [human-only](../room-manager/rules/human-only-decisions.md) `<pino-action>` card (`TRAJECTORY-AUDIT-<N>`, NO `recommended` option)** whose options reflect what the 5 seats actually converged or split on plus `Stay the course / snooze 24h` ([`reference.md` §4](reference.md#4-step-3--triangulation-artifact-ledger-commands--data-driven-card)).

## Friction-Fix Contract

Every factory-queued agent-friction fix follows three rules:

1. **Verbatim evidence:** cite `overview.json` fields (`sdkFriction` / `topRejectReasons`, produced by `scripts/bench-trajectory-digest.mts`).
2. **Universal host/SDK fix:** strengthen host diagnostics or SDK ergonomics (e.g. `src/server/verify/coding-prove/**` settlement slots, SDK copy) with zero target-app heuristics and no Harness Design Law violations (no static turn cages, no KV-prefix mutation; see [harness-design-laws.md](../../rules/harness-design-laws.md)).
3. **Regression pin:** ship a `<5s` regression test pinning the repeated-loop sequence.

## Hard Invariants, Anti-spam & Read-Only Lock

- **Strict `0.0%` clean-twin FP invariant:** every evaluated bet must preserve `0.0%` clean-twin FP on held-out SaaS targets.
- **100% read-only until answered:** zero branches, commits, or repo edits before the operator answers the card.
- **Anti-spam:** at most one open `TRAJECTORY-AUDIT-*` card (`supersedes` prior tag); open `trajectory-audit` ledger entry suppresses re-triggers (`suppressedBy: "audit_in_progress"`).
