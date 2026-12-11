---
name: benchmark-discipline
description: >-
  Permanent 4-Gate Warm-Farm Benchmark Practice across @coordinator (including
  fresh ephemeral Gemini council subagents for structural-cluster 5-seat recall
  councils) and @foundry-warm-farm-ops (owns Gates 0–3 end-to-end). Enforces
  Gate 0 ($0 pre-sweep direct-GT proof-feasibility), Gate 1 (unassisted paired
  sweep at strict 0.0% clean-twin FP), Gate 2 ($0 automatic post-wave trajectory
  autopsy via bench-trajectory-digest.mts + parallel read-only Opus --mode
  research CLOSE/PARTIAL/LOST lenses in @foundry-warm-farm-ops with 1-hop
  scorecard + file:line action pack to @coordinator), and Gate 3 (~/foundry-only
  controlled 3-arm ablation with zero ~/guardian GT contamination). Use before
  any warm-farm cohort spend, after any 0-confirmed PROVABLE_0FP run, or before
  seating a recall council.
---

# Benchmark Discipline (4-Gate Warm-Farm Practice)

Canonical operating protocol for warm-farm benchmark sweeps, recall forensics,
and ablations across `@coordinator` (plus its fresh ephemeral Gemini council
subagents) and `@foundry-warm-farm-ops`. Every gate separates proof-stack feasibility
from LLM discovery before spending live tokens or editing production code.

## The 4 Gates

### Gate 0 — Pre-Sweep Direct GT Proof-Feasibility (`$0` Flash)

- **When:** mandatory **before** spending live LLM tokens on any warm-farm cohort.
- **Command:** run `~/foundry/scripts/bench-proof-feasibility-gate.mjs`
  (`oracle-upper-bound.ts --mode farm` against `<app>` + `<app>-clean`).
- **Pass bar:** every scored app must classify `PROVABLE_0FP`
  (`target=CONFIRMED`, `clean_twin=REJECTED 0 FP`).
- **Failure routing:**
  - Rejected target → file immediately as an SDK/host/kernel blocker in
    `@coordinator`; **never** misattribute a failing proof stack to LLM discovery.
  - Confirmed clean twin → halt-the-line `FP_P0` (stop the cohort immediately).
- **Latest-release OSS hunts (Audit-First, Fix Seeding, Distill, Prove):** before
  spending DeepSeek Flash live-scan tokens on a new OSS app, run a `$0`
  read-only Opus white-box audit plus seeding-gap verification and record it in
  `~/runs/diagnostic-reports/CENSUS.md`; fix seeding gaps first, auto-promote
  the Top-3 ranked missing verification primitives into the next oracle council
  and `cve-distilled-v1` micro-app pairs (keeping distilled pairs strictly off
  scored benchmarks and frozen blind exam targets), and then prove through Gate
  0 above and Gate 1.
- **Triage escalation (kernel severity floor):** in `CENSUS.md` and judge triage
  packs, escalate only Critical or High (and clean structural Medium)
  verification gaps as kernel-oracle requests; track Low and Informational gaps
  separately and do not file kernel feature requests for them.

### Gate 1 — Unassisted Paired Sweep (Production North Star)

- **When:** only on `PROVABLE_0FP` apps cleared by Gate 0.
- **Command:** `@foundry-warm-farm-ops` runs `node scripts/preflight-provider-canary.mjs`
  followed by paired `<app>` + `<app>-clean` sweeps wrapped in
  `node scripts/run-babysitter.mjs`.
- **North star:** **unassisted recall at strict `0.0%` clean-twin FP** is the
  sole production metric; any clean-twin confirmation is an immediate veto.
- **Reporting:** return compact numeric scorecards only to main threads (never
  raw traces, probe bodies, or finding titles).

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
  `@coordinator` spawns a fresh ephemeral Gemini council subagent (0 context,
  read-only, killed immediately on completion) only when a structural cluster
  triggers a 5-seat recall council — never for routine per-app Gate-2 forensics.
- **Step 2c (`>= 1`-cell Engine-Resilience Trigger):** whenever any (`>= 1`)
  live cell exits with `root_failed`, `origin_liveness_lost`, or
  `PREMATURE_NON_BUDGET_STOP`, `@foundry-warm-farm-ops` attaches the Engine
  Resilience Audit (`src/server/engine/**`, respecting Harness Design Laws) +
  `$0 / <30s` fault-injection chaos regression test requirement directly to its
  1-hop `@coordinator` action pack alongside per-app `CLOSE`/`PARTIAL`/`LOST`
  lenses, and forbids re-running the live cohort until the `<30s / $0`
  fault-injection test passes (see
  [`proactive-reflexes.md`](../../room-skills/room-manager/rules/proactive-reflexes.md) #19).

### Gate 3 — Controlled 3-Arm Ablation (`~/foundry`-Only, Zero `~/guardian` Contamination)

- **When:** a `PROVABLE_0FP` app remains `PARTIAL` or `LOST` after Gate 2 and
  you must separate discovery gaps from proof-ergonomics gaps.
- **Protocol:** run strictly inside `~/foundry` via `--variant-leads`
  (`KOVO_VARIANT_LEADS_PATH`), keeping target and clean-twin handling symmetric:
  1. **`Arm 1` (Unassisted):** baseline production path (no hints).
  2. **`Arm CS` (Code-Only Cheat Sheet):** Opus code-only structural notes.
  3. **`Arm GT` (Exact Target Hint):** exact differential target lead, applied
     clean-twin symmetrically.
- **Isolation:** hints and ablation artifacts stay strictly in `~/foundry`;
  **never** leak ground truth, target hints, or app-specific wordlists into
  `~/guardian` production code, prompts, or fixtures.

## Room Ownership & Handoff Matrix

| Room                                       | Gates Owned     | Responsibilities & Output                                                                                                                                                                                                                                                                                                                   |
| ------------------------------------------ | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@foundry-warm-farm-ops`                   | Gate 0, 1, 2, 3 | End-to-end owner: pre-sweep `PROVABLE_0FP` gate, canary + babysitter paired sweeps, Gate-2 `bench-trajectory-digest.mts` + parallel read-only Opus `--mode research` `CLOSE`/`PARTIAL`/`LOST` lenses, and `~/foundry`-only 3-arm ablations; sends ONE consolidated scorecard + `file:line` action pack straight to `@coordinator` in 1 hop. |
| `@coordinator` (ephemeral Gemini subagent) | Recall Councils | Spawned fresh at 0 context (read-only, killed immediately on completion) only when a structural cluster triggers a 5-seat recall council (never for routine per-app Gate-2 forensics).                                                                                                                                                      |
| `@coordinator`                             | Post-Gate Fixes | Owns resulting `~/guardian` coding DAGs, disjoint file leases, SDK/host/kernel blockers, and cross-stream integration (zero inline edits).                                                                                                                                                                                                  |

## Hard Invariants

1. **`0.0%` clean-twin FP veto:** any clean-twin confirmation in Gate 0, 1, or 3
   is an immediate halt-the-line `FP_P0`.
2. **Scorecard-only main thread:** `@coordinator` and main threads consume only
   numeric scorecards, `PROVABLE_0FP` status, `CLOSE`/`PARTIAL`/`LOST` ratings,
   and `file:line` + mechanism class summaries — never raw logs or probe bodies.
3. **Never skip Gate 0 or Gate 2:** no live LLM cohort spend without Gate 0
   `PROVABLE_0FP`, and no prompt/model edit, recall council, or follow-on wave
   after a `0`-confirmed `PROVABLE_0FP` run without Gate 2 trajectory evidence.
4. **Zero `~/guardian` GT contamination:** Gate 3 `--variant-leads`
   (`KOVO_VARIANT_LEADS_PATH`) and cheat sheets live exclusively in `~/foundry`;
   production fixes in `~/guardian` must remain framework-agnostic (Bitter Lesson).
5. **Mandatory `SANDBOX-RULE`:** every target app, clean twin, and benchmark
   artifact runs exclusively inside an unprivileged container or VM/microVM —
   never directly on the host.
6. **`>= 1`-cell Engine-Resilience Trigger:** whenever any (`>= 1`) live cell
   exits with `root_failed`, `origin_liveness_lost`, or
   `PREMATURE_NON_BUDGET_STOP`, `@foundry-warm-farm-ops` attaches the Engine
   Resilience Audit (`src/server/engine/**`, respecting Harness Design Laws) +
   `$0 / <30s` fault-injection chaos regression test requirement to its 1-hop
   `@coordinator` action pack alongside per-app `CLOSE`/`PARTIAL`/`LOST` lenses,
   and no live cohort re-run is permitted until the `<30s / $0` fault-injection
   test passes ([`proactive-reflexes.md`](../../room-skills/room-manager/rules/proactive-reflexes.md)
   #19).
