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
2. **Product metrics and agentic dominance:** report `--no-llm` floor and `agentic` increment on dev and held-out/clean twins (`0.0%` FP); `agentic` must strictly beat `--no-llm`. Keep contract-test parity for `sdlOperations`, `policyLeads`, static route enrichment, and other shared capabilities.
3. **One merged-tree gate:** workers prove branches with targeted tests, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, `bash scripts/worker-gate.sh --preflight`, and `bash scripts/sim-gate.sh` — never loop full `scripts/worker-gate.sh` inside workers. `scripts/merge-stream.sh <branch>` runs `scripts/worker-gate.sh` once on the merged tree.

## Canonical 4-rung verification ladder (never skip a rung)

A live run is never the first test. Climb in order — never jump up a rung to test a fix a lower rung can prove:

1. **Rung 1 (`<10s`, `$0`, `worker-gate`):** real-process loopback over real wire seams (`arena-race` → engine → `prove-host` → untouched kernel → `recall-canary-collect`). Every live-run bug fix adds a Rung 1 guard before the next live run.
2. **Rung 2 (`~3s`, `$0`):** record live runs (`--record-cassettes <dir>` on the persistent warm target farm, `foundry/scripts/warm-oss-farm.sh` with `<5s` DB reset) and prove host/engine fixes via `--playback-cassettes <dir>` / `KOVO_LLM_CASSETTE_PLAYBACK` (plus optional `<60s` stage ablation `--seed-surface --seed-surface-only` when available) before spending another live LLM/SSH round. Promote only trimmed samples (`<= 8` / `<= 100 KB` in `tests/sim/cassettes/`).
3. **Rung 3 (`~2m`, 1 engine × 1 target):** verify target ground truth (air-gapped foundry manifest), then prove `>= 1` finding at `0` FP / `0` twin FP with `--engine minimal` (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter`, keeping `kovo.sqlite`), or run a single-target warm-farm E2E (`$15–$25` / app, re-recording cassettes with live multi-provider failover and stall circuit breaker).
4. **Rung 4 (multi-engine / multi-app bake-off & clean-room KVM):** only after Rungs 1–3 are green. Reserve clean-room KVM (`foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, async on pool) for milestone and release certification — never re-run a gauntlet or VM to debug a fix.

## 5-hop funnel check & shared runtime spine

- **5-hop funnel check before any live-run fix:** read structured, secret-free `top_rejected_attempts` tuples from retained `kovo.sqlite` via `node -e` (never raw logs/bodies). Fix the earliest broken hop in order: `1 target truth` → `2 surface/protocol capture` → `3 route/exploration selection` → `4 prove choreography` → `5 kernel verdict`.
- **One shared runtime spine:** discovery, asset filtering, protocol classification (`next-action`/GraphQL/tRPC/REST), LLM route triage, and `prove-host` choreography live in shared `src/server/` modules (`core/coverage/`, `verify/coding-prove/`, `engine/coding-swarm/seam-runtime-bridge.ts`), never engine wrappers. Engines differ only in coordination topology (`tests/engine-surface-parity-contract.test.ts`; `opus-diff-review.mjs` blocks wrapper forks as a P0 failure).
