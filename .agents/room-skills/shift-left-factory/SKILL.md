---
name: shift-left-factory
description: >-
  Use when running the daily 05:00 diff-gated shift-left sweep over `main` (`scripts/shift-left-gate.mts --json`) or an on-demand Round-N convergence sweep: `$0` gate, read-only Opus lens fan-out, governed `<5s` Rung-1 auto-fixes. Silent on green.
---

# Shift-Left Factory Skill

Recurring (daily **05:00 local**) and on-demand **Round-N convergence** audit loop hunting shift-left debt — defects
that only surface in slow remote/Docker/live runs instead of `<5s` hermetic loopback tests. **100% silent on green.**

> State (outside repo, atomic write; corrupt ledger exits `2`, never overwritten): `KOVO_STATE_DIR` / `KOVO_GATE_STATE_DIR`
> (default `~/.config/kovo`). Lens set, debt targets, brief schema & CLI recipes: **[`reference.md`](reference.md)**.

## Step 1 — `$0` diff-gate

```bash
node scripts/shift-left-gate.mts --json
```

| `action`    | Fires when                                                                                                                                                                   | Do                                                                                                                                      |
| :---------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| `YIELD`     | `main-red.lock`, below threshold (<5 non-test commits and <`--min-loc` LOC), active P0 wave, unreadable registry/pool, Claude quota >=90%, or headroom <25% (`reason` field) | Stop **100% silent**. Zero LLM calls, no ledger write, no chat message.                                                                 |
| `RUN_SWEEP` | initial run, unreachable `lastAuditedSha`, or delta met (Round-N: run Steps 2–4 directly)                                                                                    | Run Steps 2–4 using `headSha`, `range`, `recommendedLenses`, `activeLeaseFiles`, `knownOpenFingerprints`, and `knownFixedFingerprints`. |

**Flash gauntlet (`RUN_SWEEP` only, same 05:00 run, no new cron):** run `node scripts/flash-gauntlet.mts --mode live --preset fast --json` (5 cases; `--budget-usd` defaults to 0.05 per scan). It makes live LLM calls, so never wire it into a merge gate (`scripts/static-invariants/no-live-llm-in-merge-gate.mts`). On any live miss or open post-merge review P0, write its `kovo.gauntlet-freeze.live-miss/v1` or `review-p0/v1` summary and run `node scripts/flash-gauntlet.mts --freeze-from <summary.json> --dry-run`; when that passes, dispatch a worker to freeze the paired vulnerable / clean-twin case and land it only with a green `--mode smoke --json` run.

## Step 2 — Opus lens fan-out

Per [`audit-fanout.md`](../room-manager/rules/audit-fanout.md), launch one disjoint read-only Opus lens (`--mode research`) per gate `recommendedLenses` entry in ONE cluster batch ([`reference.md` §1](reference.md#1-lens-set)):

```bash
node scripts/kovo-dispatch.mjs --dag "$SCRATCH/shift-left-lenses.json" --pool auto
```

## Step 3 — Triangulate, dedup & governed auto-fix

1. **Dedup & confirm:** fingerprint (`file:symbol:class`), drop `knownOpenFingerprints` / `knownFixedFingerprints`,
   verify exact code path (drop speculative items and all but [serious bugs](../bug-hunt-factory/SKILL.md#step-3b--prosecutor-pass)), have one Gemini Neon High seat (`--model neon --mode research --allow-gemini-research`) check every P0/P1 row against live code ([cross-family check](../room-manager/rules/review-models.md)), record confirmed rows via `shift-left-gate.mts --record-finding`
   ([`reference.md` §3](reference.md#3-ledger-recording--sweep-closing-commands)).
2. **Active leases & `<5s` Rung-1 guard:** re-run `shift-left-gate.mts --json` right before dispatch if fan-out took
   long; NEVER touch `activeLeaseFiles` (leave `open` for Step 4). Every auto-fix brief requires a `<5s` Rung-1
   real-process loopback guard in `worker-gate` (over `127.0.0.1`, never mock-only stubs), `0.0%` clean-twin FP,
   and `bash scripts/worker-self-check.sh --fix`.
3. **Hard governance & routing boundaries:**
   - **Standard non-kernel, non-agent-doc fixes (including Law-preserving harness bug fixes):**
     `node scripts/kovo-dispatch.mjs --stream sl-fix-<slug> --prompt-file <brief> --model opus --priority p2` (priorities as in [bug-hunt Step 4](../bug-hunt-factory/SKILL.md#step-4--triangulate-dedup--auto-fix-guardrails)).
   - **Confirmation kernel (`scripts/kernel-manifest.json` / `src/server/kernel/**`):** NEVER blind-land; route strictly through R3-05 `--allow-kernel --kernel-review` (or stage with `--hold --allow-kernel`) per [`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md).
   - Human-only items ([#2–#3](../room-manager/rules/human-only-decisions.md)): record `open`, one card per that rule (no `recommended`; `Lean:` + per-option `lean=`).
   - **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** hand off to `@meta-agent-docs-skills` ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
   - **Telemetry privacy boundary ([`.agents/rules/telemetry-privacy.md`](../../rules/telemetry-privacy.md)):** report-only unless routed to the telemetry owner with `tests/telemetry-privacy.test.ts` green.

## Step 4 — Close, quiet-on-green & Round-N convergence

Close via `shift-left-gate.mts --mark-audited <headSha> --summary …` using Step 1's `headSha` only after every lens
succeeds ([`reference.md` §3](reference.md#3-ledger-recording--sweep-closing-commands)).

- **Quiet-on-green:** `0` new confirmed P0/P1 → **100% silent**.
- **Non-zero findings:** post ONE concise update (folding human-only harness/cap items into one card per Step 3) listing fingerprint, severity, summary, Rung-1 guard, and status (`dispatched`, `landed <sha>`, `awaiting R3-05 --kernel-review`, `routed -> @meta-agent-docs-skills`, `needs human sign-off`, or `deferred: overlaps activeLeaseFiles`); zero raw diffs/probes/transcripts.
- **On-demand Round-N convergence:** after Round-N fixes merge, re-run Steps 1–4 as Round `N+1` until a full
  pass reports `0` new confirmed P0/P1.
