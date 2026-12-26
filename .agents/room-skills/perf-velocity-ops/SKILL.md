---
name: perf-velocity-ops
description: >-
  Use in `@perf-velocity-ops` when the 3h `kovo-perf-telemetry-digest` timer refreshes
  `~/runs/perf-telemetry-latest.json`. Wakes only on breaches or a verified bottleneck over 15%,
  ships at most 1–2 measured host-only speedup PRs per cycle within 20% of pool slots, and sends
  gate or timeout-cap changes to Will and kernel changes to `@coordinator`.
---

# Perf Velocity Ops

## Wake rule

- `scripts/perf-telemetry-digest.mts` runs every 3h (`kovo-perf-telemetry-digest` timer in `scripts/host-control-plane.json`; `$0`, no LLM) and writes `~/runs/perf-telemetry-latest.{md,json}` (`layers`: worker, r305, preEnqueue, mergeTrain, warmFarm; plus `status` and `breaches`).
- Wake only when that JSON has `breaches.length > 0` (sources: `PERF_THRESHOLDS` in `scripts/lib/perf-telemetry-layers.mts`, `CONFLICT_HOTSPOT_THRESHOLD` in `scripts/lib/conflict-hotspots.mts`, cost regressions in `scripts/lib/cost-regression.mts`) or a verified bottleneck costs more than 15%; otherwise stay silent ([`quiet-turns-and-memory.md`](../room-manager/rules/quiet-turns-and-memory.md)).
- Read digests only; never load raw logs. For a sign-off, run a fresh one: `node scripts/perf-telemetry-digest.mts --window-hours <n> --out-md <scratch.md> --out-json <scratch.json>` (separate outputs keep the timer's latest files intact).
- The room wakes via Pino routine perf-digest-wake (`~/dev-aux/routines/perf-velocity-ops.json`); never rely on a session-bound shell watcher.

## Capacity guard

- Use at most 20% of pool slots, inside the 30% non-Proof-GT ring-fence. Never preempt Proof-GT or P0 false-positive work.

## Each cycle

1. Pick the top breach or bottleneck and record its measured number (before).
2. Ship at most 1–2 host-only speedup PRs (scripts, CLI, gate plumbing; no kernel files) via `scripts/kovo-dispatch.mjs`, each with a `<5s` worker-gate guard test ([sprint defaults](../room-manager/rules/parallelism-and-merging.md#sprint-velocity-defaults)).
3. Re-measure on the next digest; revert or iterate when the gain is not there.

## Escalate, never change here

- Kernel changes go to `@coordinator` for the R3-05 `--kernel-review` lane. Gate-scope and timeout-cap changes go to Will as a `<pino-action>` card: caps and timeouts cite [`human-only-decisions.md#3`](../room-manager/rules/human-only-decisions.md) with no `recommended`; other cards follow [`pino-action-cards.md`](../room-manager/rules/pino-action-cards.md).
- Agent-doc changes go to `@meta-agent-docs-skills`.

## Perf sign-off replies

- When a room sends a perf `signoff` ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md#perf-sign-off-performance-landings)), measure each expected metric change once it has about 20 events after the landing (checks and gates run about 50 per hour, so about 30 minutes); never wait for the next digest.
- Reply `<pino-msg to="<shipping room>" kind="reply">` with `ACCEPTED`, `GAPS FOUND` listing each metric that missed and its measured value, or `TOO FEW SAMPLES` giving n and the wait still needed when a claim has under 20 events.

## Report

- Report each landed win as one `<pino-result>` card (metric before → after, sourced from the digest).
