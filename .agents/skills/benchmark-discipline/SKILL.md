---
name: benchmark-discipline
description: >-
  4-Gate warm-farm benchmark protocol (Gate 0 $0 proof feasibility, Gate 1 paired sweep at strict 0.0% clean-twin FP, Gate 2 $0 trajectory autopsy, Gate 3 ~/foundry-only 3-arm ablation). Use before any warm-farm cohort spend, after any 0-confirmed PROVABLE_0FP run, or before seating a recall council.
---

# Benchmark Discipline (4-Gate Warm-Farm Practice)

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
  `~/runs/diagnostic-reports/CENSUS.md`; fix seeding gaps first, send the Top-3 ranked missing verification primitives to the next council (a
  new kernel rule also needs a recorded miss: [AGENTS.md](../../../AGENTS.md#engineering-defaults))
  and into `cve-distilled-v1` micro-app pairs (keeping distilled pairs strictly off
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
- **`$0` replay pre-sweep:** before re-running a live sweep after a kernel or verifier change, replay the last run's saved kernel-input snapshots against current code: `node scripts/check-kis-flips.mts --runs-dir <dir> --require-complete --fail-on-fp --fail-on-regression` (`--json` for machine output). Any regression, clean-twin false positive or incomplete replay blocks the live sweep.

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
6. **`>= 1`-cell Engine-Resilience Trigger:** any live cell exiting `root_failed`, `origin_liveness_lost`, or `PREMATURE_NON_BUDGET_STOP` fires [`proactive-reflexes.md`](../../room-skills/room-manager/rules/proactive-reflexes.md) #19: `@foundry-warm-farm-ops` attaches that Engine Resilience Audit + `$0 / <5s` fault-injection test to its 1-hop `@coordinator` pack; no live re-run until the test passes.
7. **`$0` live-smoke before done:** any newly shipped recall primitive (e.g. `DbPlant`, Turn-0 tools, new oracles) must pass a `$0` single-app live lab smoke check showing its production counter `> 0` (e.g. `rowsPlanted > 0` and the Turn-0 hint rendered) before it is marked done or any multi-app paid sweep launches.
8. **Pre-pulse smoke ladder (before any 30-minute warm-farm pulse):** run `node scripts/check-kis-flips.mts --runs-dir <retained pulse runs> --fail-on-regression` (`$0`), then a ~60-second single-app live smoke showing every newly wired primitive firing (item 7; `~/foundry/scripts/recall-primitive-live-smoke.mjs`), and fix what they find before launching. The preflight inside `bench-pulse-run.mjs` cannot be skipped as a whole, and its KIS, sim and live gauntlet checks always run at their strict false-positive bars; never use `--gauntlet-cases` to drop a failing case. Only its Docker tests and warm activation smoke may be skipped (`skipped_unchanged_infra`), when no lab, VM, container-image, fork-checkout or seed file changed in either repo since the last pulse that ran them; if unsure, pass `--force-full-preflight`. **New gates start in shadow:** a new preflight gate first passes a `$0` harness contract check (its grace period outlasts the Tier 2 wall, exit codes parse, each tier is counted against its own bar) and one advisory pulse; a gate that already blocks never goes back to shadow to get a pulse out. Before a pulse relies on a new agent-facing CLI or prompt feature, run a ~2-minute `node scripts/flash-dx-eval.mts --spec <spec>`. A paid 30-minute pulse needs new flips in the fast loops (activation counter `> 0`, `0%` Tier 1 FP; [`test-ladder.md`](../../rules/test-ladder.md) Rung 3), or a `>= 2h` or milestone soak on a changed `HEAD`; never repeat it on an unchanged `HEAD`.
9. **Single pulse front door:** launch every warm-farm pulse with `node ~/foundry/scripts/bench-pulse-run.mjs --sha <guardian-sha> --tag <tag> --prev-pulse-dir <dir> [--apps <app-a,app-b>] [--nodes <node,...>] [--dry-run]`, never a hand-written `run-p<N>.sh` script. It syncs Foundry, rebuilds the worker image on drift, runs the preflight, launches one app per node and writes Autopsy v2 plus `pulse-scorecard.json`. Before any LLM lens, read Autopsy v2's own `$0` facts (leaf reject causes, and the three-stage funnel at the top of `consolidated.md`), place 100% of missed cases in a stage, send one lease-disjoint pack per unowned stage in parallel, and recheck each in its matching fast loop ([Operating mindset](../../../AGENTS.md#engineering-defaults)).
10. **Scorecard headline:** every pulse scorecard and result card shows these three together, never one flat ratio:
    - **Ground-truth recall** against the fixed answer key: hits / total for Critical+High, Medium and Low. Low sits below the floor and stays outside the headline ratio. Never change a denominator between pulses.
    - **Total real vulnerabilities confirmed:** ground-truth hits plus verified real bugs the key does not list, split by severity and by Tier 1 / Tier 2. Say how many unlisted bugs have a recorded `real_unlisted` adjudication and how many only the autopsy judged real; leave out unreviewed findings. This total is never recall, and unlisted bugs never enter a recall ratio.
    - **False positives:** Tier 1 against its strict `0.0%` bar, the Tier 2 pooled decoy rate against `<= 5%`, and any unmatched Tier 2 finding judged false. With fewer than 3 judged decoys, report the Tier 2 rate as `UNMEASURED`, never as a pass.
11. **Measured recall before more waves:**
    - **Paired check:** after every major (multi-PR) recall fix wave, re-run apps that have an earlier recorded run and compare Critical+High before and after on the same apps and answer key. The next multi-PR seam wave is approved only after this check is reported. Fresh unseen apps alone never count as the check.
    - **Sniper first, one full run after:** pick between competing fixes with the [5-minute live sniper](../../rules/test-ladder.md), then run the full paired check on the merged winner only. That check is also the live Core-3 proof of the fixes in it, so cancel a separate Core-3 run of the same commit.
    - **Recall lock:** three consecutive runs with flat or falling Critical+High recall stop the line. Broad seam waves pause, and recall slots go only to the top 1–3 measured Critical+High bottlenecks, until a paired re-run shows that Critical+High went up. False-positive P0s, red `main`, read-only audits and non-recall rooms go on.
