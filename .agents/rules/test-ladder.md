---
trigger: glob
globs:
  - 'src/server/engine/**'
  - 'src/server/verify/**'
  - 'src/server/core/coverage/**'
  - 'scripts/**'
description: 'Canonical 4-rung verification ladder, 5-hop funnel check, product-first metrics, and shared runtime spine.'
---

# Verification Ladder & Shared Runtime Spine

## Product-first inner loop

1. **Product-only recall work:** freeze harness-only recall work; land detection and verification in `src/server/` and score through real `Execution`.
2. **Product metrics:** report `agentic` recall on dev and held-out/clean twins (`0.0%` Tier 1 FP). `--no-llm` runs are retired and fail closed (`NO_LLM_RETIRED`). Keep contract-test parity for `sdlOperations`, static route enrichment, and other shared capabilities.
3. **One merged-tree gate:** workers prove branches with one `bash scripts/worker-self-check.sh --fix` run (includes typecheck and impacted tests), not `scripts/sim-gate.sh`, which the merge gate covers. A job that edits a file under `tests/sim`, `tests/kernel-prop` or `tests/chaos`, or a `tests/stateful-sim-*` file, also runs that file with `node --test`. Never loop full `scripts/worker-gate.sh` inside workers. `scripts/merge-stream.sh <branch>` runs `scripts/worker-gate.sh` once on the merged tree.

## Canonical 4-rung verification ladder (never skip a rung)

A live run is never the first test; never test on a higher rung what a lower rung can prove:

1. **Rung 1 (`<5s`, `$0`, `worker-gate`):** real-process loopback over real wire seams (`arena-race` → engine → `prove-host` → untouched kernel → `recall-canary-collect`). Every live-run bug fix adds a Rung 1 guard before the next live run; post-pulse recall fixes also land a sim scenario, plus a runtime contract when host state broke ([`runtime-contracts.md`](runtime-contracts.md)). New kernel oracles, effects and modes (`src/server/kernel/**`) and wire-codec or egress PRs (`src/server/engine/live-egress*`, `src/server/protocol/**`) ship at least one unmocked integration test that drives `CodingProveHost` → live egress → sealed host facts → kernel; kernel-only or mock-egress-only tests never sign them off. For a kernel oracle, effect or mode, that test runs a vulnerable target and its clean twin, and shows that the production host settles the effect instead of refusing it. If the host wiring lands separately, the kernel PR cites its ticket, and the effect stays unproven until the test lands. Every new recall or host-producer PR ships a `<5s` unmocked real-entrypoint test asserting its new activation counter is `> 0` with `0` clean-twin FP. PRs touching CLI lifecycle or shutdown (`scripts/cli.ts`, `src/server/orchestration/run-session-close.ts`), shell pools (`src/server/engine/worker-shell-pool.ts`, `src/server/engine/coding-swarm/seam-workspace.ts`), DB snapshot or fork digests (`src/server/runtime/lab/db-row-snapshot.ts`, `src/server/verify/coding-prove/prove-fork-checkout.ts`) or post-loop Tier 2 review (`src/server/verify/policy-corroboration/**`, `src/server/orchestration/run-session-judged.ts`) must test the real entrypoint under fault (deadline or `SIGKILL`), at scale (`> 512` rows) or with noisy multi-round state; helper-only unit tests never pass [design-jam Gate A](../room-skills/design-jam/SKILL.md).
2. **Rung 2 (`~3s`, `$0`):** record live runs (`--record-cassettes <dir>` on the persistent warm target farm, `~/foundry/scripts/warm-oss-farm.sh` with `<5s` DB reset) and prove host/engine fixes via wire-level Synth-LLM cassette replay (`scripts/warm-farm-cassette-replay.mjs` / `arena-race.ts --playback-cassettes <dir>`) before spending another live LLM/SSH round. Promote only trimmed, secret-free samples into `tests/sim/cassettes/`.
3. **Rung 3 (`~2m`, 1 engine × 1 target):** verify target ground truth (air-gapped foundry manifest), then prove `>= 1` finding at `0` FP / `0` twin FP on the `default` arm (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter`, keeping `kovo.sqlite`), or run a single-target warm-farm E2E (`$15–$25` / app, re-recording cassettes with live multi-provider failover and stall circuit breaker).
   - **Pick the fast loop that matches the fix** (before any full pulse):
     - Kernel or DB-row fix: `node ~/foundry/scripts/replay-core3-loop.mjs --mode kis --pulse-dir <dir> --guardian-dir <checkout>` replays recorded pulses offline (`$0`, under 30 seconds) and fails on any regression or decoy FP.
     - Tier 2 fix: the same command with `--mode tier2 --draws 3` (2–3 minutes, about $0.80). Judge the average and per-case stability, never one draw.
     - Tier 2 fix, checked across more apps: three replays of recorded real-app runs, whose data is only on worker 1. None of them fails on a worse result, so compare each report with one from `main`:
       - Intake: `node ~/foundry/scripts/replay-tier2-intake-bank.mjs --guardian-dir <checkout>` (`$0`, about 70 seconds). Look for real bugs that no longer reach review and for newly released decoys.
       - Review verdicts: `node ~/foundry/scripts/eval-tier2-real-bank.mjs --live --guardian-dir <checkout>` (real leads and decoys; capped at $0.80 and 6 minutes by default). Without `--live` it reviews nothing.
     - Any change that lets more leads reach or pass Tier 2: also run `node scripts/eval-tier2-stratified-live.mts --live --arms basis_enum --real-corpus <root>` (worker 1, `~/runs/tier2-real-corpus`). It needs 100 or more real-app decoys at `<= 5%` false positives; also read the false positives of the live sniper. For progress, count the settled lines in its `trials.jsonl`.
       - Fact-check system prompt: `node ~/foundry/scripts/replay-fact-check-bank.mjs --live --system-override <prompt.txt>` (about $0.37). It sends recorded prompts, so it cannot test any other code change. Without `--live` it only repeats the recorded verdicts.
     - Exploration or proving fix: `node ~/foundry/scripts/repro-focused-routes.mjs --app <app> --endpoints "<METHOD /path,...>" --seeds <3-5> --sha <guardian-sha>` runs about 3 minutes per seed and adds nearby decoys. Focused runs are for debugging only: never report them as recall, because Guardian marks them not benchmark-eligible.
   - **Waste split before coding** (`$0`, multi-turn loop fixes): before another fix for high proving spend or retries, run `node ~/foundry/scripts/authz-retry-census.mjs --runs-dir <dir>`. It splits the recorded access-control rounds into repeats across oracles, first attempts, retries before the seal and repeats after it. Fix the largest bucket first; never guess from a single-turn replay.
   - **5-minute live sniper** (competing recall or proving-spend fixes): run 2–3 held branches at the same time, one per idle worker, on one known trouble app: `node ~/foundry/scripts/sniper-ab.mjs --app <app> --arms "<name=ref,...>"` (workers 2–4, 5 minutes and $1.50 per arm by default; `--dry-run` shows the plan). Never test them one after another through the merge train and a full pulse. A single-turn replay proves local mechanics only, so every multi-turn frontier, settlement or proving-spend fix needs this run before a 35-minute pulse. Repeat the arms when the gap is within noise ([Operating mindset](../../AGENTS.md#engineering-defaults)), and merge only the winner, after its usual checks at both tiers' false-positive bars. It picks a branch; never report it as recall.
   - **2-minute fast recall loop** (before any longer run):
     1. Freeze each uncovered real-app failure class into a gauntlet case (`node scripts/flash-gauntlet.mts --freeze-from <summary.json>`).
     2. Run single cases in parallel (`node scripts/flash-gauntlet.mts --mode live --cases <id> --inspect-misses --json`, ~2 min and ~$0.05 each), inspect each miss, and fix the earliest broken hop with a Rung 1 activation-counter test.
     3. Fix any feature whose activation counter reads 0 on sight.
     4. Promote only after the single cases flip green at `0%` FP: first the 15-minute `--preset nasty` run, then a 30-minute warm-farm pulse.
4. **Rung 4 (multi-engine / multi-app bake-off & clean-room KVM):** only after Rungs 1–3 are green. Reserve clean-room KVM (`~/foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, async on pool) for milestone and release certification — never re-run a gauntlet or VM to debug a fix.

**No internal mocks in `tests/`:** never mock Kovo's own seams (any import resolving into `src/` or `worker/`; guard `scripts/static-invariants/no-internal-mocks.mts`). Fakes are allowed only at the 3 outer process edges: external LLM APIs, `127.0.0.1` loopback HTTP targets or the Docker exec boundary, and clocks or fault injection. Replace mock-only tests with fast (~50 ms) unmocked loopback tests of the same behavior; delete one only under [`test-assertion-integrity.md`](test-assertion-integrity.md) item 4 or 5.

## 5-hop funnel check & shared runtime spine

- **5-hop funnel check before any live-run fix:** read structured, secret-free top-rejected-attempt tuples from retained `kovo.sqlite` via `node scripts/wave-forensics-summary.mjs --db <kovo.sqlite> --json` (never raw logs/bodies). Fix the earliest broken hop in order: `1 target truth` → `2 surface/protocol capture` → `3 route/exploration selection` → `4 prove choreography` → `5 kernel verdict`.
- **One shared runtime spine:** discovery, asset filtering, protocol classification, LLM route triage, and `prove-host` choreography live in shared `src/server/` modules (`core/coverage/`, `verify/coding-prove/`), never engine wrappers — Harness Law 4 ([`harness-design-laws.md`](harness-design-laws.md)); `opus-diff-review.mjs` reports wrapper forks as R5/P0 (open post-merge P0s block release cuts only).
