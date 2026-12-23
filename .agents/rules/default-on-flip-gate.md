---
trigger: glob
globs:
  - 'src/server/engine/**'
  - 'src/server/orchestration/**'
  - 'src/server/core/config/**'
  - 'src/server/app/config/**'
  - 'docker-compose*'
description: 'Live Public + UI Dogfood Gate for default-ON flips and zero pipeline feature flags on main.'
---

# Default-ON Flip Gate & Zero Pipeline Feature Flags

## Live Public + UI Dogfood Gate (zero toy-fixture flips)

Never flip an engine, planner, or pipeline stage ON by default (default flag/env/profile change, dual-path deletion making it the sole path, or new default stage) until BOTH layers pass on the merged tree (`scripts/verify-flip-gates.sh`). Toy fixtures, harness-only scores, and single-origin happy paths are not acceptance.

1. **Layer 1 — hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E:** `turnsUsed > 0 => durableTranscriptTurns > 0` (in `agent-sessions/<session_id>.sqlite`) with zero `"no durable transcript was recorded"` in UI or run events; `phase0CompletedAt != null` on black-box scans; multi-origin coverage across all in-scope origins; tarpit host quarantine (a slow/hostile origin never stalls the run).
2. **Layer 2 — real `docker-compose` + `docker-proxy` (`EXEC: "0"`) Web-RPC smoke:** the README compose topology (no `docker.sock` on `kovo`, workers spawned only through `docker-proxy`) drives the flipped path end to end over Web-RPC.
3. **Proof & release parity:** link both merged-tree results on the flip PR (otherwise stay on the thin cutover branch). Open post-merge reviews and P0s do not block a flip; they block release cuts only. Releases enforce the same invariants through `scripts/release-smoke-vm.sh` (`browserSandboxOk`, `zeroInternalProviderStrings`, `workerImageHandshakeOk` via `docker-proxy`).

## Zero pipeline feature flags

Never add a pipeline or stage feature flag (`KOVO_V<n>_*`, `KOVO_ENABLE_*`, `KOVO_*_V<n>`) to `main`. Certify on a thin cutover branch (Layers 1–2 + live warm-farm `0.0%` clean-twin FP), then merge ON unconditionally as the sole path with replaced legacy dual paths deleted in the same merge.

`scripts/check-seam-reachability.ts` (`worker-gate`) enforces the down-only `scripts/pipeline-flags-baseline.json` (already `[]`), static tool-schema/dispatch parity (`CODING_SWARM_TOOLS`), unified `kovo-run --prove` verdict wiring, and zero orphan skills or resurrected legacy builtins.
