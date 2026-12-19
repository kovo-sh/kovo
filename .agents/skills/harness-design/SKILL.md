---
name: harness-design
description: >-
  Canonical single-owner doctrine for designing, reviewing, and modifying Kovo's
  LLM agent harness (`src/server/engine/**`, `src/server/runtime/**`,
  `src/server/verify/coding-prove/**`). Expands the 6 Harness Design Laws
  (preserve KV cache prefix and verbatim memory, depth over fragmentation, raw
  host facts over cages, universal tools over crippled fallbacks, fix structural
  causes over metric symptoms, monotonic compute scaling) with the Anti-Patterns
  Checklist and Pre-Change Harness Review Gate.
---

# Harness Design Doctrine (Canonical Owner)

Load this skill before proposing, implementing, or reviewing any harness, engine, runtime-spine, or proof-loop change across `src/server/engine/**`, `src/server/runtime/**`, and `src/server/verify/coding-prove/**`. Compact worker-injected rules: [`.agents/rules/harness-design-laws.md`](../../rules/harness-design-laws.md) and [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md).

## The 6 First-Principles Harness Design Laws

### 1. Preserve the KV Cache Prefix & Verbatim Memory

Prompt caching is a 5–10× cost and latency multiplier, and verbatim conversation history is the model's working memory.

- **Never rewrite, compact, truncate, or reorder prior turns or tool outputs autonomously.** Mutating the message prefix invalidates cached KV states and destroys exact IDs, cookies, route shapes, and hypotheses the model already established.
- **Control context growth at call time, not retroactively.** Improve tool ergonomics (`rg`, `jq`, targeted line slices, clean `/kovo-scratch` spill pointers for large payloads) and right-size worker concurrency rather than lobotomizing history after the fact.

### 2. Depth Beats Fragmentation (Resource-Aware Concurrency)

One focused warm-cache worker with real budget and time runway beats $N$ underfunded cold workers that burn cold cache warmups and die before proving.

- **Size concurrency dynamically** from operator `budgetUsd`, `durationSec`/`deadlineMs`, and live realized burn rate (`$/sec`), shared fairly across engines.
- Never hardcode static fan-out counts that starve workers on tight budgets or leave headroom idle on large budgets.

### 3. Give Raw Host Facts, Not Cages

Feed the model honest, lightweight per-turn host telemetry so the model decides when to deepen, pivot, or prove:

- Surface live host facts (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`) rather than rigid state machines, brittle phase-transition gates, or invented turn/count caps ([`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md)).

### 4. Universal Tools Over Crippled Fallbacks

Maintain **one shared runtime spine** across arena and production:

- Wire `openWorkspace`, real container `rg`/`jq`/`ast-grep`, untruncated `/kovo-scratch`, real `kovo.browser`, universal wire codecs, and unified `kovo-run --prove` through the same production path (`src/server/engine/coding-swarm/seam-runtime-bridge.ts` and sibling runtime modules).
- **Never ship stripped-down fallback stubs** that silently drop tools (`exit 127`) or create hidden arena-vs-production drift. Engines differ only in coordination topology (`tests/engine-surface-parity-contract.test.ts`).

### 5. Fix the Structural Cause, Not the Metric Symptom

Before patching a bad telemetry number (`high tokens`, `0 proofs`, `budget hit`, `low cache hit rate`), trace which architectural layer produced it:

- Diagnose the earliest broken hop (e.g., 6 cold workers spawned on `$0.35`, missing `conversation` cache key, unwired `openWorkspace`, dropped auth cookie, mismatched wire codec) using retained `kovo.sqlite` metrics.
- Fix that structural cause at the shared primitive instead of bolting on a compensating heuristic or cap.

### 6. Monotonic Compute Scaling Is the Judge

Every harness change is judged empirically by scaling recall without false positives:

- Preserve or steepen `confirmed(4x) > confirmed(2x) > confirmed(1x) > confirmed(--no-llm)` at strict `0.0%` clean-twin FP with green arena fairness ([`landing-and-cutover.md`](../../room-skills/room-manager/rules/landing-and-cutover.md)).
- Anything that flattens or inverts that scaling curve — or adds net complexity without moving live recall at `0` FP — gets deleted in the same cutover.

## Anti-Patterns Checklist (Reject on Sight)

| Anti-Pattern                                | Failure Mode                                                                                                                                        | Required Alternative                                                                                                                                                                                                    |
| :------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Mid-history compaction**                  | Breaks KV-cache prefix (5–10× cost/latency spike) and erases working memory                                                                         | Fix call-time tool ergonomics (`rg`, `jq`, `/kovo-scratch` spill pointers); never mutate history autonomously                                                                                                           |
| **Static budget-blind concurrency**         | Spawns $N$ cold workers on small budgets that die before reaching `prove`                                                                           | Scale concurrency dynamically from `budgetUsd`, `durationSec`/`deadlineMs`, and live `$/sec` burn rate                                                                                                                  |
| **Hardcoded framework / phase cages**       | Rigid turn cutoffs or framework-specific loops override LLM reasoning                                                                               | Surface raw host facts (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`) and let the LLM decide                                                                                                     |
| **Crippled sandbox fallbacks**              | Degraded tool stubs fail with `exit 127` or silently lose browser/scratch access                                                                    | Use the real universal container toolchain (`openWorkspace`, `rg`/`jq`/`ast-grep`, `/kovo-scratch`, `kovo.browser`)                                                                                                     |
| **Unshared arena-vs-prod runtime adapters** | Arena benchmarks pass while production `Execution` drifts (or vice versa)                                                                           | Route arena and production through the one shared runtime spine                                                                                                                                                         |
| **Unmeasured speculative heuristics**       | Symptom patches inflate LOC and flatten compute scaling                                                                                             | Trace the structural layer first; prove monotonic scaling at `0.0%` clean-twin FP or delete                                                                                                                             |
| **Host repo/route partitioners**            | Host code bin-packs repos or routes into worker shards by file counts, path prefixes or size caps, splitting features the model would keep together | Publish the raw compressed repo tree (`repoTree` / `repo-tree.md`, `src/server/discovery/repo-topology.ts`) and coverage facts (`coverageFacts`: open frontier, module progress) and let the LLM partition semantically |

## Pre-Change Harness Review Gate

Before merging or proposing a harness change in `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**`:

1. **Governance check:** does the diff edit the Harness Design Laws themselves, or introduce, expand, or weaken mid-history compaction/context rewriting, KV-prefix mutation, static concurrency cages, or rigid turn/phase gating? If yes, stop and emit a human-only `<pino-action>` card (no `recommended`; `Lean:` line + per-option `lean=`, per [`human-only-decisions.md`](../../room-skills/room-manager/rules/human-only-decisions.md)); bug fixes and Law-enforcing cleanups that keep all six Laws intact proceed autonomously.
2. **Prefix check:** does the request prefix remain byte-identical across turns (no mid-history rewrites, unstable prompt injections, or missing cache keys)?
3. **Spine parity check:** are arena and production exercising the exact same workspace, tool, codec, and `kovo-run --prove` wiring?
4. **Root-cause check:** is this fixing the earliest structural layer rather than masking a metric symptom?
5. **Scaling check:** do Rungs 1–3 ([`.agents/rules/test-ladder.md`](../../rules/test-ladder.md)) confirm `0.0%` clean-twin FP and preserve or steepen monotonic compute scaling?
