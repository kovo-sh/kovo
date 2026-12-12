---
name: shift-left-factory
description: >-
  Use when running the daily 05:00 local diff-gated shift-left sweep over `main`
  (`scripts/shift-left-gate.mts --json`) or an on-demand Round-N convergence sweep.
  A `$0` diff-gate yields silently when nothing meaningful changed or `main` is red,
  or launches a 12–16 lens read-only Opus fan-out hunting shift-left debt across
  every subsystem; confirmed P0/P1 findings are deduplicated in a persistent ledger
  and auto-fixed with `<5s` Rung-1 loopback guards while enforcing active file
  leases, R3-05 `--kernel-review`, human-only harness sign-off, and Neon-only
  agent-doc authorship.
---

# Shift-Left Factory Skill

Recurring (daily **05:00 local**) and on-demand **Round-N convergence** audit loop hunting shift-left debt — defects
that only surface in slow remote/Docker/live runs instead of `<5s` hermetic loopback tests. **100% silent on green.**

> State (outside repo, atomic write; corrupt ledger exits `2`, never overwritten): `KOVO_STATE_DIR` / `KOVO_GATE_STATE_DIR`
> (default `~/.config/kovo`). Full 12–16 failure surfaces, debt targets, lens schema & CLI recipes: **[`reference.md`](reference.md)**.

## Step 1 — `$0` diff-gate

```bash
node scripts/shift-left-gate.mts --json
```

| `action`    | Fires when                                                                          | Do                                                                                                                 |
| :---------- | :---------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------- |
| `YIELD`     | `main-red.lock` exists, P0/release wave busy, or non-test delta is below threshold  | Stop **100% silent**. Zero LLM calls, no ledger write, no chat message.                                            |
| `RUN_SWEEP` | initial run, unreachable `lastAuditedSha`, delta met, or on-demand Round-N override | Run Steps 2–4 using `headSha`, `range`, `activeLeaseFiles`, `knownOpenFingerprints`, and `knownFixedFingerprints`. |

## Step 2 — 12–16 lens Opus fan-out

Per [`audit-fanout.md`](../room-manager/rules/audit-fanout.md), launch **12–16 disjoint read-only Opus lenses** (`--mode research`) in ONE cluster batch across `local` + `kovo-worker-1..3` (never cap to 3–4 lenses; never mix models across sharded subsystems; cover all 12 core surfaces in [`reference.md` §1](reference.md#1-the-12-core-failure-surfaces-expand-to-16-on-wide--round-n-sweeps)):

```bash
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/shift-left-lenses.json" --pool auto
```

## Step 3 — Triangulate, dedup & governed auto-fix

1. **Dedup & confirm:** fingerprint (`file:symbol:class`), drop `knownOpenFingerprints` / `knownFixedFingerprints`,
   verify exact code path (drop P2s & speculative items), record via `shift-left-gate.mts --record-finding`
   ([`reference.md` §3](reference.md#3-ledger-recording--sweep-closing-commands)).
2. **Active leases & `<5s` Rung-1 guard:** re-run `shift-left-gate.mts --json` right before dispatch if fan-out took
   long; NEVER touch `activeLeaseFiles` (leave `open` for Step 4). Every auto-fix brief requires a `<5s` Rung-1
   real-process loopback guard in `worker-gate` (over `127.0.0.1`, never mock-only stubs), `0.0%` clean-twin FP,
   targeted tests, and `bash scripts/worker-gate.sh --preflight`.
3. **Hard governance & routing boundaries:**
   - **Standard non-kernel, non-agent-doc fixes (including Law-preserving harness bug fixes):**
     `node scripts/kovo-dispatch.mjs --stream sl-fix-<slug> --prompt-file <brief> --model opus --auto-repair 2` (auto-merges by default; pass `--hold` for staged or held branches).
   - **Confirmation kernel (`scripts/kernel-manifest.json` / `src/server/kernel/**`):** NEVER blind-land; route strictly through R3-05 `--allow-kernel --kernel-review` (or stage with `--hold --allow-kernel`) per [`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md).
   - **Human-only governance ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)):** NEVER auto-edit or auto-dispatch edits to the Harness Design Laws themselves, changes that introduce/expand/weaken mid-history compaction/context rewriting, KV-prefix mutation, static concurrency cages, or rigid turn/phase gating, or proposed non-budget caps; record `open` and emit ONE human-only `<pino-action>` card with no `recommended` option. Bug fixes, governor/parser fixes, and deleting dead KV middleware/cages that keep all six Laws intact may auto-dispatch normally.
   - **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** route ONLY to a dedicated Gemini Neon worker ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
   - **Telemetry privacy boundary ([`.agents/rules/telemetry-privacy.md`](../../rules/telemetry-privacy.md)):** report-only unless routed to the telemetry owner with `tests/telemetry-privacy.test.ts` green.
   - **Priority lane:** fix streams run in lane P3 (`low`), except a confirmed false positive or red `main` (P0) ([`routing-ladder.md`](../room-manager/rules/routing-ladder.md#priority-lanes-p0p3)).

## Step 4 — Close, quiet-on-green & Round-N convergence

Close via `shift-left-gate.mts --mark-audited <headSha> --summary …` using Step 1's `headSha` only after every lens
succeeds ([`reference.md` §3](reference.md#3-ledger-recording--sweep-closing-commands)).

- **Quiet-on-green:** `0` new confirmed P0/P1 → **100% silent**.
- **Non-zero findings:** post ONE concise update (folding human-only harness/cap items into one `<pino-action>` card with no `recommended` option) listing fingerprint, severity, summary, Rung-1 guard, and status (`dispatched`, `landed <sha>`, `awaiting R3-05 --kernel-review`, `routed -> Neon agent-docs`, `needs human sign-off`, or `deferred: overlaps activeLeaseFiles`); zero raw diffs/probes/transcripts.
- **On-demand Round-N convergence:** after Round-N fixes merge, re-run Steps 1–4 as Round `N+1` until a full 12–16 lens
  pass reports `0` new confirmed P0/P1.
