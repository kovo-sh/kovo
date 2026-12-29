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

North star: live warm-farm `confirmed` findings on held-out real-world SaaS targets at strict **`0.0%` clean-twin FP**.

> Raw-facts brief contents, strategic question, 5-seat dispatch, triangulation template & ledger commands: **[`reference.md`](reference.md)**.

## When It Runs

| Trigger                                                                           | Condition                                                                                                                                    |
| :-------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| `RECOMMEND_TRAJECTORY_AUDIT` · `recall_plateau_across_councils`                   | last `--plateau-councils` (default `2`) completed councils recorded pairwise non-increasing `recallPct`                                      |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_flat_recall`                | `netLocDelta > 0` or `ARCH_DEBT_TRIPWIRE` while live `recallPct <=` window baseline                                                          |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_zero_non_authz`             | rising LOC / arch debt while every core non-AuthZ class stays at `0` live confirmations across the window and latest sweep                   |
| Reflex #23 ([proactive-reflexes.md](../room-manager/rules/proactive-reflexes.md)) | 2 consecutive pulses with flat recall plus net positive LOC or > 30% pre-kernel `setupGap` attrition, or `ANTI_ACCRETION_TRIPWIRE=TRIGGERED` |
| On demand                                                                         | operator says `"run trajectory-audit"`                                                                                                       |

- Every `YIELD` guard except `no_triggers_fired`, and `REFRESH_DATA_FIRST`, outrank this audit (code order in [`next-council` Step 2](../next-council/SKILL.md#step-2--branch-strictly-on-action)).
- When `RECOMMEND_TRAJECTORY_AUDIT` fires, hold incremental `next-council` candidates until this audit card is answered. A completed audit resets the plateau window.

## Step 1 — `$0` raw-facts brief

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md`: uncensored north-star facts plus `HEAD` / git-history pointers, zero secrets or raw probe strings ([`reference.md` §2](reference.md#2-step-1--0-raw-facts-brief-contents)).

## Step 2 — 5-seat, 4-model-family strategic consultation (read-only)

All 5 seats across 4 model families (`Opus + Fable + Astra + Carbon + Neon`) receive the **byte-identical** Step 1 raw-facts brief, inspect `HEAD` + git history directly, and answer the single open strategic question in [`reference.md` §3](reference.md#3-step-2--open-strategic-question--5-seat-dispatch) (seats may challenge any assumption).

## Step 3 — Triangulate & ONE data-driven card

Write `<artifactDir>/trajectory-audit-<slug>.md`, record `TA<N>` as `deliberating`, and emit ONE `TRAJECTORY-AUDIT-<N>` card built from what the seats actually converged or split on, plus `Stay the course / snooze 24h`, per [`reference.md` §4](reference.md#4-step-3--triangulation-artifact-ledger-commands--data-driven-card). Whether the `lean=take` option carries `recommended` follows [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md):

- **May carry it:** `Stay the course`, or a pure-deletion or bugfix track that the seats converged on across model families, that keeps strict `0.0%` clean-twin FP and triggers none of items 1–5.
- **Never carries it:** a clean-slate challenger, a major swarm or kernel architecture pivot, or anything else that triggers items 1–5. Give it a `Lean:` line that cites the exact item. When unsure whether a track is pure deletion or a pivot, treat it as a pivot.

## E2E Chain Mode (recall audit across the 7 links)

Use when live recall drops and the broken link is unknown. Walk one missed finding along its path through 7 boundaries:

1. **Turn-0 orientation:** what the agent saw and chose to investigate first.
2. **Prompt / SDK:** whether the prompt and SDK surface let it express the probe.
3. **Swarm route ledger:** whether the route was found, assigned and kept.
4. **Fork / sandbox universe:** whether the forked sandbox held the right state and personas.
5. **`kovo.probe` auto-choreography:** whether the host ran the differential arms it needed.
6. **Rejection cards:** whether a rejection told the agent how to recover.
7. **Over-strict kernel vetoes:** whether a sound claim died in the kernel.

- **Localize first:** when recorded artifacts already show the broken link, audit only that link; never run all 7 lenses blind. Spawn read-only Opus lenses only for links still unlocalized, one per link, per [`audit-fanout.md`](../room-manager/rules/audit-fanout.md).
- **Delete the cage first:** every lens opens with the Subsystem Deletion Check from [proactive reflex #23](../room-manager/rules/proactive-reflexes.md).
- **Cross-family falsification before code:** a fresh Gemini Neon High pass re-checks every proposed fix against live `HEAD` and the strict `0.0%` FP bar before any coding DAG starts. Live-run discipline stays in [`benchmark-discipline/SKILL.md`](../../skills/benchmark-discipline/SKILL.md).

## Pre-Dispatch Adversarial Falsification Loop

Run before dispatching any multi-PR recall or architecture pivot, and on a 2-pulse flat-recall streak or a live flash-gauntlet drop below 50%. Skip it for small single-PR fixes.

1. **Cheap live probe:** run `node scripts/flash-gauntlet.mts --mode live --preset nasty --json` to tell discovery misses apart from proving attrition (found but never confirmed).
2. **Two independent critics:** one read-only `--model opus-cyber-56 --mode research --allow-proactive-cyber` call and one fresh Gemini Neon High pass each try to falsify every pillar of the plan: live `file:line` evidence, clean-twin FP counterexamples, half-wired existing subsystems and Bitter-Lesson violations. Code starts only after both answer; fold their surviving objections into the plan.

## Friction-Fix Contract

Every factory-queued agent-friction fix follows three rules:

1. **Verbatim evidence:** cite `overview.json` fields (`sdkFriction` / `topRejectReasons`, produced by `scripts/bench-trajectory-digest.mts`).
2. **Universal host/SDK fix:** strengthen host diagnostics or SDK ergonomics (e.g. `src/server/verify/coding-prove/**` settlement slots, SDK copy) with zero target-app heuristics and no Harness Design Law violations (no static turn cages, no KV-prefix mutation; see [harness-design-laws.md](../../rules/harness-design-laws.md)).
3. **Regression pin:** ship a `<5s` regression test pinning the repeated-loop sequence.

## Hard Invariants, Anti-spam & Read-Only Lock

- **Strict `0.0%` clean-twin FP invariant:** every evaluated bet must preserve `0.0%` clean-twin FP on held-out SaaS targets.
- **100% read-only until answered:** zero branches, commits, or repo edits before the operator answers the card.
- **Anti-spam:** at most one open `TRAJECTORY-AUDIT-*` card (`supersedes` prior tag); open `trajectory-audit` ledger entry suppresses re-triggers (`suppressedBy: "audit_in_progress"`).
