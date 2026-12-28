---
name: benchmark-discipline
description: >-
  4-Gate warm-farm benchmark protocol (Gate 0 $0 proof feasibility, Gate 1 paired sweep at strict 0.0% clean-twin FP, Gate 2 $0 trajectory autopsy, Gate 3 ~/foundry-only 3-arm ablation). Use before any warm-farm cohort spend, after any 0-confirmed PROVABLE_0FP run, or before seating a recall council.
---

# Benchmark Discipline (4-Gate Warm-Farm Practice)

Canonical protocol for warm-farm sweeps, recall forensics, and ablations. Every gate separates proof-stack feasibility from LLM discovery before spending live tokens or editing production code.

## The 4 Gates

### Gate 0 — Pre-Sweep Direct GT Proof-Feasibility (`$0` Flash)

- **When:** mandatory **before** spending live LLM tokens on any warm-farm cohort (plus Hard Invariants 7–9).
- **Command:** run `~/foundry/scripts/bench-proof-feasibility-gate.mjs`
  (`oracle-upper-bound.ts --mode farm` against `<app>` + `<app>-clean`).
- **Pass bar:** every scored app must classify `PROVABLE_0FP`
  (`target=CONFIRMED`, `clean_twin=REJECTED 0 FP`).
- **Failure routing:**
  - Rejected target → file immediately as an SDK/host/kernel blocker in
    `@coordinator`; **never** misattribute a failing proof stack to LLM discovery.
  - Confirmed clean twin → halt-the-line `FP_P0` (stop the cohort immediately).
- **Latest-release OSS verification audits:** before
  spending DeepSeek Flash live-scan tokens on a new OSS app, run a `$0`
  read-only Opus white-box audit plus seeding-gap verification and record it in
  `~/runs/diagnostic-reports/CENSUS.md`; fix seeding gaps first, auto-promote
  the Top-3 ranked missing verification primitives into the next oracle council
  and `cve-distilled-v1` micro-app pairs (keeping distilled pairs strictly off
  scored benchmarks and frozen blind exam targets), and then prove through Gate
  0 above and Gate 1.
- **Triage escalation:** in `CENSUS.md` and judge triage packs, file kernel-oracle requests only for gaps meeting the [kernel severity floor](../../rules/r3-05-kernel-review.md); track the rest separately.

### Gate 1 — Unassisted Paired Sweep (Production North Star)

- **When:** only on `PROVABLE_0FP` apps cleared by Gate 0.
- **Command:** `@foundry-warm-farm-ops` runs `node scripts/preflight-provider-canary.mjs`
  followed by paired `<app>` + `<app>-clean` sweeps wrapped in
  `node scripts/run-babysitter.mjs`; warm-farm pulses launch only through
  `~/foundry/scripts/bench-pulse-run.mjs` (Hard Invariant 9).
- **North star:** **unassisted recall at strict `0.0%` Tier 1 clean-twin FP** is the
  sole production metric; any Tier 1 clean-twin confirmation is an immediate veto.
  Score Tier 2 separately against its own bar ([FP bar by tier](../../../AGENTS.md#engineering-defaults)).

### Gate 2 — Automatic Post-Wave Transcript Trajectory Autopsy (`$0` Flash)

- **When:** fires automatically whenever any `PROVABLE_0FP` app finishes with
  `0` confirmed findings (or low proof conversion) — **before** editing prompts,
  changing models, seating a recall council, or running another wave.
- **Step 2a (digest):** extract compact, secret-free `overview.json` and
  `<app>-timeline.md`:
  ```bash
  node scripts/bench-trajectory-digest.mts --runs-dir <dir> --out-dir <out>
  ```
- **Step 2b (parallel lenses + 1-hop delivery):** `@foundry-warm-farm-ops` fans
  out parallel read-only Opus `--mode research` trajectory-closeness lenses as
  soon as any `0`-confirmed app finishes, scoring each failing app as
  **`CLOSE`** / **`PARTIAL`** / **`LOST`**, pinpointing the exact derailment
  turn, `file:line`, and structural root cause (universal primitive gap vs.
  discovery gap vs. prompt/runtime drift), and sends **ONE consolidated
  scorecard + `file:line` action pack straight to `@coordinator` in 1 hop**.
  The room that finds a structural cluster runs the 5-seat recall council ([`audit-fanout.md`](../../room-skills/room-manager/rules/audit-fanout.md)) — never for routine per-app Gate-2 forensics.
  Gate 2 lenses default to Opus; optional Neon spillover uses the summed-≥100% check (`node scripts/lib/agy-node-registry.mts spillover --min-sum 100 --json`), else Opus.
- **Step 2b-neon (every live multi-app Flash wave):** in parallel with the Step 2b autopsy, `@foundry-warm-farm-ops` runs one dedicated read-only Gemini Neon (High) auditor per app (`node scripts/kovo-dispatch.mjs --model neon --mode research --allow-gemini-research`). Each auditor checks whether the app's ground truth is valid (never assume it is), the highest proof tier the case can reach, and the exact Guardian `file:line`, SDK-doc or kernel blockers. Fold every auditor result and the autopsy into the one consolidated scorecard before launching the next wave. Proof tiers: Tier 1 (wire-proven) confirms from host-attested wire facts and negative controls alone at strict 0.0% FP and blocks CI; Tier 2 (judged) confirms wire evidence that the blinded DeepSeek Flash Defense-Attorney pass corroborates against source code and sibling guards at `<= 5%` held-out decoy FP, as advisory output that does not block CI by default, for cases such as intra-tenant RBAC or visibility where wire facts alone cannot tell a missing guard from an intentionally open route; out of scope are cases that need out-of-band channels, blind or timing inference, or a contested design-policy call that neither tier can settle within its bar, and Tier 3 source-only claims with no effect witnessed on the wire (retired) ([FP bar by tier](../../../AGENTS.md#engineering-defaults)).
- **Step 2c:** apply the `>= 1`-cell Engine-Resilience Trigger (Hard Invariant 6) before any live re-run.
- **`$0` replay pre-sweep (< 10s):** before re-running a live sweep after a kernel or verifier change, replay the last run's saved kernel-input snapshots against current code: `node scripts/replay-gate2-transcripts.mts --run-dir <dir> [--apps a,b] --fail-on-regression` (`--json` for machine output). Any regression or clean-twin false positive blocks the live sweep.

### Gate 3 — Controlled 3-Arm Ablation (`~/foundry`-Only, Zero `~/guardian` Contamination)

- **When:** a `PROVABLE_0FP` app remains `PARTIAL` or `LOST` after Gate 2 and
  you must separate discovery gaps from proof-ergonomics gaps.
- **Protocol:** run strictly inside `~/foundry` via `--variant-leads`
  (`KOVO_VARIANT_LEADS_PATH`), keeping target and clean-twin handling symmetric:
  1. **`Arm 1` (Unassisted):** baseline production path (no hints).
  2. **`Arm CS` (Code-Only Cheat Sheet):** Opus code-only structural notes.
  3. **`Arm GT` (Exact Target Hint):** exact differential target lead, applied
     clean-twin symmetrically.
- **Isolation:** Hard Invariant 4.

## Room Ownership

- `@foundry-warm-farm-ops`: owns Gates 0–3 end to end (above).
- `@coordinator`: owns post-gate `~/guardian` coding DAGs, disjoint leases, SDK/host/kernel blockers, and cross-stream integration (zero inline edits).

## Hard Invariants

1. **`0.0%` clean-twin FP veto:** any Tier 1 clean-twin or decoy confirmation in Gate 0, 1, or 3
   is an immediate halt-the-line `FP_P0`. A Tier 2 hit counts toward its separate `<= 5%` held-out decoy bar instead.
2. **Scorecard-only main thread:** `@coordinator` and main threads consume only
   numeric scorecards, `PROVABLE_0FP` status, `CLOSE`/`PARTIAL`/`LOST` ratings,
   and `file:line` + mechanism class summaries — never raw logs, traces, probe bodies, or finding titles.
3. **Never skip Gate 0 or Gate 2:** no live LLM cohort spend without Gate 0
   `PROVABLE_0FP`, and no prompt/model edit, recall council, or follow-on wave
   after a `0`-confirmed `PROVABLE_0FP` run without Gate 2 trajectory evidence.
4. **Zero `~/guardian` GT contamination:** Gate 3 `--variant-leads`
   (`KOVO_VARIANT_LEADS_PATH`) and cheat sheets live exclusively in `~/foundry`;
   never leak ground truth, target hints, or app-specific wordlists into
   `~/guardian` code, prompts, or fixtures; production fixes in `~/guardian`
   must remain framework-agnostic (Bitter Lesson).
5. **Mandatory `SANDBOX-RULE`** ([AGENTS.md](../../../AGENTS.md)) for every target app, clean twin, and benchmark artifact.
6. **`>= 1`-cell Engine-Resilience Trigger:** any live cell exiting `root_failed`, `origin_liveness_lost`, or `PREMATURE_NON_BUDGET_STOP` fires [`proactive-reflexes.md`](../../room-skills/room-manager/rules/proactive-reflexes.md) #19: `@foundry-warm-farm-ops` attaches that Engine Resilience Audit + `$0 / <30s` fault-injection test to its 1-hop `@coordinator` pack; no live re-run until the test passes.
7. **`$0` live-smoke before done:** any newly shipped recall primitive (e.g. `DbPlant`, Turn-0 tools, new oracles) must pass a `$0` single-app live lab smoke check showing its production counter `> 0` (e.g. `rowsPlanted > 0` and the Turn-0 hint rendered) before it is marked done or any multi-app paid sweep launches.
8. **Pre-pulse smoke ladder (before any 30-minute warm-farm pulse):** run `node scripts/check-kis-flips.mts --runs-dir <retained pulse runs> --fail-on-regression` (`$0`, under 5 seconds), then a ~60-second single-app live-activation smoke showing every newly wired plane or primitive firing (counter `> 0`, as in item 7; `~/foundry/scripts/recall-primitive-live-smoke.mjs`). The preflight inside `bench-pulse-run.mjs` is enforced and cannot be skipped as a whole (`--skip-preflight` is deleted): it runs the KIS flip check, the real-container Postgres reset test, the sim loopback scenarios, a live flash gauntlet and the smoke, reports every failure in one pass (`preflight_multi_failed`), and fails on any `fork_peers_unattested` refusal, or unless at least one app that needs forks cleanly opens 2 or more explore forks (`explore_forks_unproven`). Only its Docker tests and warm activation smoke may be skipped (logged as `skipped_unchanged_infra`), and only when no lab, VM, container-image, fork-checkout or seed file changed in either repo since the last pulse that ran them; if that is not certain, pass `--force-full-preflight`. The KIS, sim and gauntlet checks and their strict false-positive bars always run. Never use `--gauntlet-cases` to drop a failing case. **New gates start in shadow:** before any new preflight gate may block, it passes a `$0` harness contract check (its grace period outlasts the Tier 2 wall, exit codes parse correctly, FP and recall are counted the same way for Tier 1 and Tier 2, each against its own bar) and runs one pulse as advisory only. Gates that already block stay fail-closed; never move one back to shadow to get a pulse out. Before a pulse relies on a newly shipped agent-facing CLI or prompt feature, also run a ~2-minute `node scripts/flash-dx-eval.mts --spec <spec>` live DX eval. Fix any wiring failure these find before the pulse launches. A paid 30-minute pulse runs only after new flips in the fast loops (activation counter `> 0`, `0%` Tier 1 FP; [`test-ladder.md`](../../rules/test-ladder.md) Rung 3) or as a `>= 2h` or milestone soak on a changed `HEAD`; never repeat it blind on an unchanged `HEAD` (the free `scripts/parallel-pulse.sh` is unaffected).
9. **Single pulse front door:** launch every warm-farm pulse with `node ~/foundry/scripts/bench-pulse-run.mjs --sha <guardian-sha> --tag <tag> --prev-pulse-dir <dir> [--apps <app-a,app-b>] [--nodes <node,...>] [--dry-run]`, never a hand-written `run-p<N>.sh` script. It syncs Foundry, rebuilds `kovo-worker:v4` with rootless `podman build` when `kovo.worker.source_hash` drifts, runs the activation preflight, launches one app per node at once under `warm-node-lock` plus a 1-minute load check, runs Autopsy v2 and writes `pulse-scorecard.json`. Before any LLM lens, read the two `$0` facts Autopsy v2 derives itself: the leaf reject causes, and the three-stage funnel at the top of `consolidated.md` (coverage and prover dispatch, witness and Tier 1 settlement, Tier 2 conviction). Assign every missed case to one of those stages until 100% are accounted for, then dispatch one lease-disjoint pack per unowned stage in parallel and recheck each pack in its matching fast loop. A deadline hit with unproved live `2xx` routes or unsent source operations and budget left is a P0 coverage blocker ([Recall velocity](../../../AGENTS.md#engineering-defaults)).
10. **Scorecard headline:** every pulse scorecard and result card shows these three together, never one flat ratio:
    - **Ground-truth recall** against the fixed answer key: hits / total for Critical+High, Medium and Low. Low sits below the floor and stays outside the headline ratio. Never change a denominator between pulses.
    - **Total real vulnerabilities confirmed:** ground-truth hits plus verified real bugs the key does not list, split by severity and by Tier 1 / Tier 2. Say how many unlisted bugs have a recorded `real_unlisted` adjudication and how many only the autopsy judged real; leave out unreviewed findings. This total is never recall, and unlisted bugs never enter a recall ratio.
    - **False positives:** Tier 1 against its strict `0.0%` bar, the Tier 2 pooled decoy rate against `<= 5%`, and any unmatched Tier 2 finding judged false.
