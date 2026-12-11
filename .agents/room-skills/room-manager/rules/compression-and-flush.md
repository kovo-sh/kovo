# Compression & Flush Laws (Concrete If/Then Operating Triggers)

Hard operating triggers for squeezing feedback loops down to seconds, flushing whole failure classes at once, and maximizing wall-clock velocity (not penny-pinching — compute, Claude Code, Gemini, and DeepSeek Flash are abundant). Complement to [`.agents/rules/test-ladder.md`](../../../rules/test-ladder.md), [`parallelism-and-merging.md`](parallelism-and-merging.md), and [`proactive-reflexes.md`](proactive-reflexes.md).

## 1. 4-Rung Compression Ladder

**Invariant (wall-clock velocity, not rationing):** never debug on a `20m` live run what you can flush in `<20s` at `$0`. Climb strictly in order so iteration stays sub-minute, while running continuous DeepSeek Flash SaaS sweeps across `w2`/`w3` in parallel without hoarding fixes:

| Rung  | Cost / Time   | Primitive                                                                  | Gate / Exit Rule                                                 |
| ----- | ------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| **1** | `$0` / `<5s`  | Kernel property fuzzer (`worker-gate` guards)                              | Pass + pin a `<5s` guard for every new bug                       |
| **2** | `$0` / `<20s` | Composable real-seam web-quirk matrix (wire seams, codecs, `$0` cassettes) | Flush protocol/auth/seam quirks before any live LLM spend        |
| **3** | Cheap / `<2m` | Paired micro-apps (`vuln` + clean `twin`) with `--frontier-only`           | **Graduate-on-Green:** drop passing pairs from inner-loop reruns |
| **4** | Live / `~20m` | Real-world SaaS (`--skip-smoke`)                                           | Run **ONLY** after Rungs 1–3 are green                           |

- **If** a recall drop, false reject, or seam bug can be reproduced in a kernel property test (`<5s`) or the composable web-quirk matrix (`<20s`), **then** reproduce and fix it at Rung 1–2 — **never** iterate on a `20m` SaaS run.
- **If** verifying a fix on Rung 3 paired micro-apps, **then** pass `--frontier-only` and apply **Graduate-on-Green** (never keep re-running already-green micro-apps in the inner loop; re-run only ungraduated frontier pairs or pairs directly coupled to the touched seam).
- **If** Rungs 1–3 are green and real-world confirmation is required, **then** run Rung 4 real-world SaaS with `--skip-smoke` (never re-run smoke on a lower-rung-verified build).

## 2. "1 Structural Bug = Flush the Whole Class"

- **If** `>= 2` P0/P1 findings land in the same failure class within 24h, **OR** `1` structural seam, infra, or kernel recall blocker hits, **then** stop discovering bugs 1-by-1 and immediately dispatch a **12–16 lens read-only Opus whole-repo sweep** (`~3m`, one `kovo-dispatch.mjs --dag <jobs.json> --pool auto` batch with per-job `"mode": "research"` per [`audit-fanout.md`](audit-fanout.md)) scoped to the entire failure class.
- **If** the sweep returns clustered hits across modules, **then** carve disjoint fix leases plus `<5s` Rung-1 property/static guards to flush the entire class in one parallel wave rather than serial point patches.

## 3. Ship v1 at `t=0`, Council-Boost to v2 in Parallel

- **If** an obvious, additive v1 harness, tool, or verification primitive is unblocked and does not cross a human-only boundary ([`human-only-decisions.md`](human-only-decisions.md)), **then** launch v1 implementation immediately at `t=0` — **never** stall v1 waiting for a council to conclude.
- **If** v1 can be elevated into a cleaner or more general v2 architecture, **then** spawn a parallel **5-seat, 4-family frontier council** (Opus + Fable + Astra + Carbon + Neon per [`council-plan/SKILL.md`](../../council-plan/SKILL.md)) while v1 builds, and land the triangulated v2 upgrade post-hoc as a pipelined follow-on PR.

## 4. First-Principles Dual-Path Challenge ("Why do two of these exist?")

- **If** a proposed fix patches a seam bridging two parallel modes, loops, runners, or allowlists (for example: `solo-lead` vs `coordinator`, `arena` vs `prod`, static regex vs behavioral ablation), **then** stop before writing the bridge patch and ask: **"Why do two of these exist?"**
- **If** deleting the split or fusing both paths into one universal primitive fixes the bug structurally (passing the Bitter-Lesson gate in `AGENTS.md`), **then** ship the deletion/unification plus a static guard in the same change instead of another bridge patch.
- **If** both paths genuinely must coexist, **then** state the concrete invariant that justifies the split in the worker brief before patching the seam.

## 5. Stream-First Auto-Diagnose & Fast-Failover Verification Economics

- **If** a micro-app sweep or live SaaS run is in flight, **then**:
  1. **Stream mid-run confirmations** as they occur instead of waiting for end-of-batch scorecards, and run continuous DeepSeek Flash SaaS sweeps across `w2`/`w3` without hoarding fixes.
  2. **Early-exit `vuln` twins on first confirm** (never burn extra turns/minutes after first confirmation).
  3. **Auto-diagnose the first completed `FN`** immediately via read-only forensics (`file:line` + failure class) without waiting for a wave barrier.
- **If** selecting a model/provider tier for verification, **then** prefer healthy free endpoints first and fail over immediately onto cheap OpenRouter DeepSeek Flash rather than burning wall-clock on stalled free endpoints (preserving `0.0%` clean-twin FP, R3-05, Bitter-Lesson, and off-`local` benchmarks):
  1. `$0` (Rung 1 kernel fuzzer, Rung 2 web-quirk matrix, cassette playback) — for `<20s` wall-clock speed
  2. Healthy free-tier priority pool (`Azure -> OpenScale -> ...`, DeepSeek Flash)
  3. Immediate failover to cheap OpenRouter DeepSeek Flash (never stall waiting on degraded free endpoints)
  4. Hold frontier/paid models (`ergo`) until DeepSeek is consistently confirming on the target class.
- **If** a provider stalls or times out mid-run, **then** trigger fast provider stall failover onto healthy free endpoints → OpenRouter DeepSeek Flash and apply deadline credit so upstream stall wait never consumes execution budget.
- **If** launching micro-apps or benchmark sweeps, **then** **never run them on `local`** — always schedule off-`local` onto headless remote pool workers (`kovo-worker-1..3` via `scripts/run-micro-exercises.ts --remote auto` / `scripts/pool-scheduler.mjs`).

## 6. Spin Off Deep Design Debates Early

- **If** a subtle architecture or ops question requires multi-turn human/agent iteration while the main room is executing active waves, **then** propose a `<pino-room>` spin-off immediately (auto-starts in 60s per [`room-spinoffs.md`](room-spinoffs.md)) instead of blocking the main room's execution cadence.
- **If** emitting the `<pino-room>` brief, **then** include a clean handoff contract back to `@coordinator`: exact goal, paths/SHAs/constraints, and `Done when` deliverable so the spin-off returns one actionable `@coordinator` handoff summary.

## Quick Trigger Reference

| Signal                                                    | Immediate Trigger                                                                          |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Need to debug a live-run miss                             | Drop to Rung 1 (`<5s` fuzzer) or Rung 2 (`<20s` quirk matrix) first                        |
| Re-running Rung 3 micro-apps                              | Pass `--frontier-only`; skip Graduate-on-Green pairs; run off-`local` (`kovo-worker-1..3`) |
| `>= 2` same-class P0/P1s in 24h or `1` structural blocker | Launch 12–16 lens read-only Opus sweep (`~3m`) to flush whole class                        |
| Clear additive v1 tool/harness                            | Ship v1 at `t=0` + run 5-seat 4-family council in parallel for v2                          |
| Patching a dual-path bridge                               | Run "Why do two of these exist?" — delete/fuse first if structural                         |
| First `vuln` confirm / first `FN` / provider stall        | Early-exit `vuln` / auto-diagnose `FN` immediately / fast failover + deadline credit       |
| Multi-turn architecture debate during active waves        | Propose `<pino-room>` spin-off (60s auto-start) with `@coordinator` return contract        |
