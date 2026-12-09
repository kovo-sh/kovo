---
trigger: glob
globs:
  - 'scripts/**'
  - 'src/server/engine/**'
  - 'src/server/verify/**'
  - 'docker-compose*'
description: '4-Rung Vertical Verification Ladder, 5-Hop Funnel Check, One Shared Runtime Spine, Live Public + UI Dogfood Gate, Zero Pipeline Feature Flags, and Zero Mock-Only Script Tests.'
---

# Verification, Dogfood & Runtime Spine Rules

## Meta-process: product-first and the inner loop

1. **Product-only recall work.** Freeze harness-only recall work; land detection and verification in `src/server/` and score through real `Execution`.
2. **Product metrics and agentic dominance.** Report `--no-llm` floor and `agentic` increment on dev and held-out/clean twins (`0` FP); agentic must strictly beat the floor. Keep contract-test parity for `sdlOperations`, `policyLeads`, static route enrichment, and other shared capabilities.
3. **One merged-tree gate.** Workers run targeted tests, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, and `scripts/sim-gate.sh`. `scripts/merge-stream.sh <branch>` runs `scripts/worker-gate.sh` once on the merged tree.
4. **4-Rung Vertical Verification Ladder (`SHIFT-LEFT-VERTICAL-LADDER: a`) — never skip a rung; a live run is never the first test:**
   - **Rung 1 (`<10s`, `$0`, `worker-gate`):** real-process loopback over real wire seams (`arena-race` → engine → `prove-host` → untouched kernel → `recall-canary-collect`). Every live-run bug fix adds a Rung 1 guard before the next live run.
   - **Rung 2 (`~3s`, `$0`):** record live runs (`--record-cassettes <dir>`), prove host/engine fixes via `--playback-cassettes <dir>` before spending another live LLM/SSH round. Promote only trimmed samples (`<= 8` / `<= 100 KB` in `tests/sim/cassettes/`).
   - **Rung 3 (`~2m`, 1 engine × 1 target):** verify target ground truth (air-gapped foundry manifest), then `>= 1` finding at `0` FP / `0` twin FP with `--engine minimal` (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter`, keep `kovo.sqlite`).
   - **Rung 4 (multi-engine / multi-app bake-off):** only after Rungs 1–3 are green (KVM cert: `cadence-and-autonomy.md` §3); never re-run a gauntlet to debug a fix.
5. **5-Hop Funnel Check before any live-run fix.** Read the secret-free `top_rejected_attempts` tuple from retained `kovo.sqlite` via `node -e`. Fix the earliest broken hop in order: target truth → surface/protocol capture → route/exploration selection → prove choreography → kernel verdict.
6. **One shared runtime spine.** Discovery, asset filtering, protocol classification (next-action/GraphQL/tRPC/REST), LLM route triage, and `prove-host` choreography share `src/server/` code in `core/coverage/`, `verify/coding-prove/`, and `engine/coding-swarm/seam-runtime-bridge.ts`. Engines differ only in coordination topology (`tests/engine-surface-parity-contract.test.ts`).

## Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)

Never flip an engine, planner, or pipeline stage ON by default (default flag/env/profile change, dual-path deletion making it sole path, or new default stage) until BOTH layers pass on the merged tree. Toy fixtures, harness-only scores, and single-origin happy paths are not acceptance.

1. **Layer 1 — hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E:** `turnsUsed > 0 => durableTranscriptTurns > 0` (in `agent-sessions/<session_id>.sqlite`) with zero `"no durable transcript was recorded"` in UI or run events; `phase0CompletedAt != null` on black-box scans; multi-origin coverage across all in-scope origins; tarpit host quarantine (slow/hostile origin never stalls the run).
2. **Layer 2 — real `docker-compose` + `docker-proxy` (`EXEC: "0"`) Web-RPC smoke:** the README compose topology (no `docker.sock` on `kovo`, workers spawned only through `docker-proxy`) drives the flipped path end to end over Web-RPC.
3. **Proof & release parity:** the flip PR links both merged-tree results (otherwise stay on an integration branch). Releases enforce the same invariants through Layer 4 (`scripts/release-smoke-vm.sh`, plus `browserSandboxOk`, `zeroInternalProviderStrings`, `workerImageHandshakeOk` via `docker-proxy`).

**Zero Pipeline Feature Flags.** Never add a pipeline/stage flag (`KOVO_V<n>_*`, `KOVO_ENABLE_*`, `KOVO_*_V<n>`) to `main`; certify on an integration branch (Layers 1–2), then merge ON as the only path. `scripts/check-seam-reachability.ts` (`worker-gate`) enforces the down-only `scripts/pipeline-flags-baseline.json` (already `[]`), static tool-schema/dispatch parity (`CODING_SWARM_TOOLS`), unified `kovo-run --prove` verdict wiring, and zero orphan skills or resurrected legacy builtins.

## Zero Mock-Only Script & Harness Tests (`< 5s` Real-Process Loopback Standard)

- **Real-process E2E for every `scripts/**` CLI/harness:** every new/modified CLI, runner, watchdog, or orchestrator under `scripts/**` needs `>= 1` test spawning the real script end to end (never `--dry-run`/stub-only tests bypassing `main()`).
- **Fast `< 5s` loopback boundary:** stub only external wire boundaries (`127.0.0.1` HTTP/SSE server, `ssh` shim on `PATH`); never Docker, real SSH/LLMs, or multi-second sleeps.
- **Real timeouts, `SIGTERM`, lock contention:** scripts wrapping timeouts, subprocesses, or `kovo.sqlite` test a real `1–2s` timeout/`SIGTERM` (clean artifact flush) and concurrent `process-lock.sqlite` contention.
- **Real producer/consumer contracts on ALL engines:** watchers (`run-babysitter.mjs`, `recall-canary.mjs`, `velocity-watchdog.mjs`) import the real producer formatter or test real sibling output on `minimal` + `high-coord` + `accelerated`, never paraphrases (`opus-diff-review.mjs` blocks violations as `R6` P0).
