---
name: trajectory-audit
description: >-
  Break local-optimum incrementalism when shipping councils stops moving the north-star metric
  (live warm-farm `confirmed` findings on held-out OSS at strict 0.0% clean-twin FP). Triggered
  automatically when `scripts/next-council-gate.mjs --json` returns
  `action: "RECOMMEND_TRAJECTORY_AUDIT"` (completed councils plateau on `recallPct`, or net
  non-test LOC / `ARCH_DEBT_TRIPWIRE` rises while live recall stays flat or core non-AuthZ classes
  stay at 0), and on demand when an operator says "run trajectory-audit". Runs a `$0` outside-view
  snapshot, a read-only 5-seat, 4-model-family clean-slate consultation (Opus + Fable + Astra +
  Carbon + Neon), and ends in ONE human-gated `<pino-action>` card: launch a challenger experiment
  vs. stay the course.
---

# Trajectory Audit Skill

Breaks local-optimum incrementalism when patching seams stops moving the **north-star**: live warm-farm
`confirmed` findings on held-out OSS at strict **`0.0%` clean-twin FP** (for both `--no-llm` floor and `agentic`).
Never proposes another incremental seam patch.

> Snapshot LOC script, the 4 clean-slate questions, artifact template, ledger commands & card XML: **[`reference.md`](reference.md)**.

## When It Runs

| Trigger                                                               | Condition                                                                                                                  |
| :-------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- |
| `RECOMMEND_TRAJECTORY_AUDIT` · `recall_plateau_across_councils`       | last `--plateau-councils` (default `2`) completed councils recorded pairwise non-increasing `recallPct`                    |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_flat_recall`    | `netLocDelta > 0` or `ARCH_DEBT_TRIPWIRE` while live `recallPct <=` window baseline                                        |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_zero_non_authz` | rising LOC / arch debt while every core non-AuthZ class stays at `0` live confirmations across the window and latest sweep |
| On demand                                                             | operator says `"run trajectory-audit"`                                                                                     |

- `YIELD` guards (`main_red_lock`, `council_pipeline_full`, `claude_quota_guard`, `recall_target_met`, `low_cluster_headroom`) and `REFRESH_DATA_FIRST` always win.
- When `RECOMMEND_TRAJECTORY_AUDIT` fires, hold incremental `next-council` candidates until this audit card is answered. A completed audit resets the plateau window.

## Step 1 — `$0` outside-view reality snapshot

Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` using **macro metrics ONLY** (north-star recall/FP
trend, `$/FINDING` & `WALL_S`, kernel/middle/boundary non-test TS LOC split, recently merged councils; [`reference.md` §2](reference.md#2-step-1--0-outside-view-snapshot-contents)).
Deliberately exclude granular seam reject counters, per-op funnels, and `top_rejected_attempts` (they pull seats back
into the local optimum). Zero secrets, raw probes, or logs.

## Step 2 — 5-seat, 4-model-family clean-slate consultation (read-only)

All 5 seats across 4 model families (`Opus + Fable + Astra + Carbon + Neon`) read the **byte-identical** Step 1 snapshot and answer the exact 4 questions in [`reference.md` §3](reference.md#3-step-2--the-4-mandatory-clean-slate-questions-every-seat) (local optimum? · 10× simpler challenger over untouched R3-05 Confirmation Kernel + `KovoScanRuntime` (`src/server/core/ports/kovo-scan-runtime.ts`) · cheapest quarantined falsifying experiment under `src/server/experiments/<name>/` gated by `experiment-smoke.ts` + `arena-race.ts` · deletion plan):

| Seat           | Model                                                              | Dispatch                                                                                                                                                                                                                                                                                      |
| :------------- | :----------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ta<N>-opus`   | `claude-opus-5-5` (Anthropic Opus)                                 | ONE `scripts/kovo-dispatch.mjs --dag … --pool remote` call with `ta<N>-fable` + `ta<N>-astra` (per-job `"mode": "research"` in manifest, stdout-direct; [`reference.md` §3](reference.md#5-seat-4-family-dispatch--dual-register-framing))                                                    |
| `ta<N>-fable`  | `claude-fable-5-2` (Anthropic Fable)                               | same `--dag --pool remote` manifest (`"model": "fable"`, `"mode": "research"`, stdout-direct)                                                                                                                                                                                                 |
| `ta<N>-astra`  | `gpt-6.2-astra` (`local`, `priority`; OpenAI)                      | same `--dag --pool remote` manifest (`"model": "astra"`, `"mode": "research"`, stdout-direct; mixed `--dag --pool remote` automatically splits Astra into a sibling `local` `serviceTier: "priority"` batch while Opus + Fable stay remote)                                                   |
| `ta<N>-carbon` | `gemini-4-carbon-high` (Google Carbon)                             | read-only `swarm(action="add", workspace="inherit")` in parallel (always seated regardless of quota); writes ONLY `scratch/trajectory-audit-<slug>-carbon.md` ([`council-plan/reference.md`](../council-plan/reference.md#step-2b--gemini-parallel-spawns-always-seated-regardless-of-quota)) |
| `ta<N>-neon`   | `gemini-4-neon-xhigh` (fallback `gemini-4-neon-high`; Google Neon) | same as Carbon (always seated regardless of quota); writes ONLY `scratch/trajectory-audit-<slug>-neon.md`                                                                                                                                                                                     |

- Follow [`council-plan/reference.md` §3](../council-plan/reference.md#3-dual-register-framing-by-model-family) dual-register framing: Gemini seats use security-researcher framing; Claude + Astra seats (`ta<N>-opus`, `ta<N>-fable`, `ta<N>-astra`) use neutral systems-engineering/QA framing with anonymized fixture names passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)).
- All 5 seats (including mandatory Astra, Carbon, and Neon) are always seated regardless of Gemini quota. Kill each Gemini seat via `swarm(action="kill", ...)` as soon as its file lands. Record any post-retry failure honestly in provenance.

## Step 3 — Triangulate & ONE human-gated card

Write `<artifactDir>/trajectory-audit-<slug>.md` (5-seat provenance across `Opus | Fable | Astra | Carbon | Neon`, Q1–Q4 triangulation matrix, challenger shortlist, deletion map), mark `TA<N>` `"status":"deliberating"` in `next-council-gate.mjs`, and emit **ONE human-only `<pino-action>` card (`TRAJECTORY-AUDIT-<N>`, NO `recommended` option)** offering challenger launch vs. stay-the-course + 24h snooze ([`reference.md` §4](reference.md#4-step-3--artifact-template-ledger-commands--human-gated-card)).
Enforce [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) (no `recommended` option) and the arena fairness gate ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)) before any challenger promotion.

## Anti-spam & Read-Only Lock

- At most one open `TRAJECTORY-AUDIT-*` card (`supersedes` prior tag); open `trajectory-audit` ledger entry suppresses re-triggers (`suppressedBy: "audit_in_progress"`).
- **100% read-only until answered:** zero branches, commits, or experiment scaffolding before the operator picks an option.
