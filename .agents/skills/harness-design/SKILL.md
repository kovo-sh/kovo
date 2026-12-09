---
name: harness-design
description: >-
  Canonical single-owner doctrine for designing, reviewing, and modifying Kovo's
  LLM agent harness (`src/server/engine/**`, `src/server/runtime/**`,
  `src/server/verify/coding-prove/**`). Defines the 6 first-principles Harness
  Design Laws (preserve KV cache prefix and verbatim memory, depth over
  fragmentation, raw host facts over cages, universal tools over crippled
  fallbacks, fix structural causes over metric symptoms, monotonic compute
  scaling), the Anti-Patterns Checklist, and the mandatory operator sign-off
  governance rule (`HARNESS-DESIGN-LAW-SIGN-OFF`): any change to the Harness
  Design Laws or to compaction, KV-prefix mutating middleware, concurrency
  architecture, or turn/phase gating ALWAYS requires explicit human sign-off via
  a `<pino-action>` card with NO `recommended` option.
---

# Harness Design Doctrine (Canonical Owner)

> **HARD GOVERNANCE (`HARNESS-DESIGN-LAW-SIGN-OFF`):**
> Any modification to the **Harness Design Laws themselves** (this skill or the
> `AGENTS.md` _Harness Design Laws_ sub-section) — **OR** any harness change
> touching **conversation/tool-output compaction**, **KV-prefix mutating
> middleware**, **concurrency architecture**, or **turn/phase gating** — **MUST
> ALWAYS require explicit operator sign-off via a human-only `<pino-action>`
> card with NO `recommended` option**.
> **NEVER auto-picked. NEVER changed autonomously. NEVER shipped with a
> `recommended` option EVER.** (See [`pino-protocol.md` §4](../room-manager/pino-protocol.md#4-short-tagged-decisions-pino-action).)

Single-owner design and review standard for Kovo's LLM agent harness across
`src/server/engine/**`, `src/server/runtime/**`, and
`src/server/verify/coding-prove/**`. Load this skill before proposing,
implementing, or reviewing any harness, engine, runtime-spine, or proof-loop
change. It works alongside `AGENTS.md` _Bitter-Lesson Engineering Doctrine_
(`BITTER-LESSON-PRIMITIVE-RULE: a`), _Systemic fixes over point patches_
(`NO-ARBITRARY-CAPS-PROPOSALS`), and the untouched `0`-FP Confirmation Kernel
(R3-05).

## The 6 First-Principles Harness Design Laws

### 1. Preserve the KV Cache Prefix & Verbatim Memory (`NO-AUTONOMOUS-COMPACTION`)

Prompt caching is a 5–10× cost and latency multiplier, and verbatim conversation
history is the model's working memory.

- **Never rewrite, compact, truncate, or reorder prior turns or tool outputs
  autonomously.** Mutating the message prefix invalidates cached KV states and
  destroys exact IDs, cookies, route shapes, and hypotheses the model already
  established.
- **Control context growth at call time, not retroactively.** Improve tool
  ergonomics (`rg`, `jq`, targeted line slices, clean `/kovo-scratch` spill
  pointers for large payloads) and right-size worker concurrency rather than
  lobotomizing history after the fact.
- Any proposal to add, remove, or alter compaction or KV-prefix mutating
  middleware requires explicit human sign-off via a `<pino-action>` card with
  **NO `recommended` option**.

### 2. Depth Beats Fragmentation (Resource-Aware Concurrency)

One focused warm-cache worker with real budget and time runway beats $N$
underfunded cold workers that burn cold cache warmups and die before proving.

- **Size concurrency dynamically** from operator `budgetUsd`,
  `durationSec`/`deadlineMs`, and live realized burn rate (`$/sec`), shared
  fairly across engines.
- Never hardcode static fan-out counts that starve workers on tight budgets or
  leave headroom idle on large budgets.
- Changes to concurrency architecture require explicit human sign-off via a
  `<pino-action>` card with **NO `recommended` option**.

### 3. Give Raw Host Facts, Not Cages

Feed the model honest, lightweight per-turn host telemetry so the model decides
when to deepen, pivot, or prove:

- Surface live host facts (`spend/budget`, `elapsed/deadline`, `turns`,
  `explores_since_prove`) rather than rigid state machines, brittle
  phase-transition gates, or invented turn/count caps
  (`NO-ARBITRARY-CAPS-PROPOSALS`).
- Keep hard limits strictly to operator spend/time budgets and registered
  OOM/DoS ceilings in `src/server/run-safety-budgets.ts`.
- Any turn or phase gating change requires explicit human sign-off via a
  `<pino-action>` card with **NO `recommended` option**.

### 4. Universal Tools Over Crippled Fallbacks

Maintain **one shared runtime spine** across arena and production:

- Wire `openWorkspace`, real container `rg`/`jq`/`ast-grep`, untruncated
  `/kovo-scratch`, real `kovo.browser`, universal wire codecs, and unified
  `kovo-run --prove` through the same production path
  (`src/server/engine/coding-swarm/seam-runtime-bridge.ts` and sibling runtime
  modules).
- **Never ship stripped-down fallback stubs** that silently drop tools
  (`exit 127`) or create hidden arena-vs-production drift. Engines differ only
  in coordination topology (`tests/engine-surface-parity-contract.test.ts`).

### 5. Fix the Structural Cause, Not the Metric Symptom

Before patching a bad telemetry number (`high tokens`, `0 proofs`, `budget hit`,
`low cache hit rate`), trace which architectural layer produced it:

- Diagnose the earliest broken hop (e.g., 6 cold workers spawned on `$0.35`,
  missing `conversation` cache key, unwired `openWorkspace`, dropped auth
  cookie, mismatched wire codec) using retained `kovo.sqlite` metrics.
- Fix that structural cause at the shared primitive instead of bolting on a
  compensating heuristic or cap.

### 6. Monotonic Compute Scaling Is the Judge

Every harness change is judged empirically by scaling recall without false
positives:

- Preserve or steepen
  `confirmed(4x) > confirmed(2x) > confirmed(1x) > confirmed(--no-llm)` at
  strict `0.0%` clean-twin FP (with green arena fairness,
  `ARENA-FAIRNESS-GATE: a`).
- Anything that flattens or inverts that scaling curve — or adds net complexity
  without moving live recall at `0` FP — gets deleted in the same cutover.

## Anti-Patterns Checklist (Reject on Sight)

| Anti-Pattern                                | Failure Mode                                                                     | Required Alternative                                                                                                |
| :------------------------------------------ | :------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------ |
| **Mid-history compaction**                  | Breaks KV-cache prefix (5–10× cost/latency spike) and erases working memory      | Fix call-time tool ergonomics (`rg`, `jq`, `/kovo-scratch` spill pointers); never mutate history autonomously       |
| **Static budget-blind concurrency**         | Spawns $N$ cold workers on small budgets that die before reaching `prove`        | Scale concurrency dynamically from `budgetUsd`, `durationSec`/`deadlineMs`, and live `$/sec` burn rate              |
| **Hardcoded framework / phase cages**       | Rigid turn cutoffs or framework-specific loops override LLM reasoning            | Surface raw host facts (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`) and let the LLM decide |
| **Crippled sandbox fallbacks**              | Degraded tool stubs fail with `exit 127` or silently lose browser/scratch access | Use the real universal container toolchain (`openWorkspace`, `rg`/`jq`/`ast-grep`, `/kovo-scratch`, `kovo.browser`) |
| **Unshared arena-vs-prod runtime adapters** | Arena benchmarks pass while production `Execution` drifts (or vice versa)        | Route arena and production through the one shared runtime spine                                                     |
| **Unmeasured speculative heuristics**       | Symptom patches inflate LOC and flatten compute scaling                          | Trace the structural layer first; prove monotonic scaling at `0.0%` clean-twin FP or delete                         |

## Pre-Change Harness Review Gate

Before merging or proposing a harness change in `src/server/engine/**`,
`src/server/runtime/**`, or `src/server/verify/coding-prove/**`:

1. **Governance check:** Does the diff touch the Harness Design Laws,
   compaction, KV-prefix middleware, concurrency architecture, or turn/phase
   gating? If yes, stop and emit a human-only `<pino-action>` card with **NO
   `recommended` option** — wait for explicit operator sign-off.
2. **Prefix check:** Does the request prefix remain byte-identical across turns
   (no mid-history rewrites, unstable prompt injections, or missing cache keys)?
3. **Spine parity check:** Are arena and production exercising the exact same
   workspace, tool, codec, and `kovo-run --prove` wiring?
4. **Root-cause check:** Is this fixing the earliest structural layer rather
   than masking a metric symptom?
5. **Scaling check:** Does Rung 1–3 verification confirm `0.0%` clean-twin FP
   and preserve or steepen monotonic compute scaling?
