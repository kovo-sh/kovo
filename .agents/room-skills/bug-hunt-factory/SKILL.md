---
name: bug-hunt-factory
description: >-
  Use when running the recurring (~2h) diff-gated defensive QA bug-hunt over `main` or an operator-requested milestone sweep: `$0` gate (`scripts/bug-hunt-gate.mjs`), multi-lens Opus audit, fingerprint-ledger dedup, and governed P0/P1 auto-fixes. Silent on green.
---

# Bug-Hunt Factory Skill

Recurring (~2h) and on-demand diff-gated defensive QA bug-hunt over `kovo-sh/kovo`. Spends `$0` LLM when nothing
meaningful changed and stays **100% silent on green**.

> State (outside repo, atomic write; corrupt ledger exits `2`, never overwritten):
> `~/.config/kovo/bug-hunt-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) & `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`).
> Full manifest JSON, lens contracts, proof-lens & CLI commands: **[`reference.md`](reference.md)**.

## Step 1 — `$0` diff-gate

```bash
node scripts/bug-hunt-gate.mjs --json
```

| `action`         | Fires when                                                                          | Do                                                                                                                                                   |
| :--------------- | :---------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------- |
| `YIELD_RED_MAIN` | `main-red.lock` exists                                                              | Stop **100% silent** — no audit, no soak, no ledger write.                                                                                           |
| `SOAK_ONLY`      | `< 3` non-test commits **and** `< 250` non-test LOC since `lastAuditedSha`          | Run Lens D soak only (Step 2). Green → silent, do NOT `--mark-audited`. Red → treat soak violations as candidates.                                   |
| `RUN_FULL`       | initial run, unreachable `lastAuditedSha`, `>= 3` non-test commits, or `>= 250` LOC | Run Steps 2, 3b, 3c, 3d, 4, 5 using `headSha`, `range`, `lenses`, `deltaShards`, `hotspotLenses`, `siblingSweeps`, `activeLeaseFiles`, fingerprints. |

## Step 2 — Wide fan-out cadence dispatch (`RUN_FULL`)

All audit lenses, prosecutor seats (Step 3b) and proofs (Step 3c) run `--model opus` at the default effort, lenses in `--mode research` ([effort policy](../room-manager/rules/routing-ladder.md#opus-reasoning-effort-policy---effort-lowmediumhigh)). Research jobs never auto-escalate, so re-dispatch a lens that refuses (exit 42) with `--model opus-cyber`.

Before Step 3c, one Gemini Neon High seat (`--model neon --mode research --allow-gemini-research`) checks every Opus 5.6 P1 row line by line against live code ([cross-family check](../room-manager/rules/review-models.md)); only rows it confirms go to proofs. No other Gemini runs on the recurring cadence.

First precompute the delta files on the **host** (`--mode research` has no shell; [`reference.md` §2](reference.md#2-batch-manifest--lens-prompt-contract)):

```bash
SCRATCH="scratch/bug-hunt/<short-sha>" && mkdir -p "$SCRATCH"
git log --no-merges --format='%h %s' <range> -- src scripts packages worker > "$SCRATCH/delta-commits.txt"
# One diff file per shard in gate output `deltaShards`:
git diff -w <range> -- <each quoted entry of the shard's `pathspec`> > "$SCRATCH/delta-shard-<id>.diff"
```

**Wave limit:** never submit the whole wave at once. First run `node scripts/pool-scheduler.mjs status`, then keep about 8 readers waiting or running (fewer when the pool is full) and start the next when one ends. Separate dispatches do not share pool checks, so a bigger wave overloads the pool; jobs of one `--dag` share them (`scripts/lib/shared-pool-probe.mts`).

Dispatch per the Pool column below ([`reference.md` §2](reference.md#2-batch-manifest--lens-prompt-contract)); each Lens A job sets `"attach": ["$SCRATCH/delta-commits.txt", "$SCRATCH/delta-shard-<id>.diff"]` because remote workers cannot see untracked scratch files.

| Lens                 | Pool                         | Scope                                                                                                                              |
| :------------------- | :--------------------------- | :--------------------------------------------------------------------------------------------------------------------------------- |
| A (`delta`)          | `--pool remote` + `"attach"` | One seat per `deltaShards` entry                                                                                                   |
| Subsystem (`lenses`) | `--pool auto`                | Every lens in `LENSES` (whole subsystem; inline changed-file summary in brief)                                                     |
| Hotspots             | `--pool auto`                | Dedicated read-only lenses from `hotspotLenses` (top-2 P0/P1-density dirs from the ledger)                                         |
| Sibling sweep        | `--pool auto`                | Covers `siblingSweeps` — every P0/P1 fixed since the last audit gets a whole-repo sweep for the same defect shape on its first hit |
| D (soaks)            | `$0` CLI                     | 50-seed Synth-LLM soak (`chaos-fuzzer` + `adversarial-liar`, 25 seeds each)                                                        |

- **False-negative rows** (Lens A `delta`): every delta also reports the recall it may lose: class `over-veto` (a new or tightened veto or reject path rejects a realistic true positive) or `recall-drop` (a silent fail-closed drop, a narrowed matcher, or a dropped header, signal or param), each with its TP twin and clean twin ([`reference.md` §2](reference.md#2-batch-manifest--lens-prompt-contract)); every such row goes to Step 3c.
- **Kernel files (`scripts/kernel-manifest.json`, plus all of `src/server/kernel/` and `src/server/proof-kernel/`): changed code and real cases only.** Only Lens A reports on them; the subsystem, hotspot and sibling-sweep lenses leave them out, because live runs and the fuzzers cover unchanged kernel code. File a kernel `over-veto` or `recall-drop` row only with a recorded live-app or benchmark miss (cite the run) or a regression (it confirmed before the audited change and does not now). File a kernel false positive only with a test that fails today ([New kernel rules need a real miss](../../../AGENTS.md#engineering-defaults)).
- **`golden-arch` lens** (in `LENSES`): audits the 9 [AGENTS.md](../../../AGENTS.md#golden-architecture) tenets; rows use class `golden-arch-t<N>-*` with an AST, `rg`, or failing-test repro; the gate attaches `adtDebtHotspots` (the worst raw-string and loose-type clusters outside kernel files; may be empty, and `adtDebtUnavailable` means the scan gave no answer, not zero debt) as its starting points; proven rows → coord-backlog `systemic`; recurring classes → Step 3d.

```bash
node scripts/synth-llm.ts soak --seeds 25 --policy chaos-fuzzer --out "$SCRATCH/soak-chaos.json"
node scripts/synth-llm.ts soak --seeds 25 --policy adversarial-liar --out "$SCRATCH/soak-liar.json"
```

Inspect soak output with a short `node -e` over `ok`, `invariantViolations`, and `top_rejected_attempts` only (never raw bodies/logs).

## Step 3 — On-demand milestone sweep

After an accepted recall council the drainer runs this sweep by itself ([proactive reflex #27](../room-manager/rules/proactive-reflexes.md)). To run it by hand (its **When** line says when), run [dual-model-recall-audit](../dual-model-recall-audit/SKILL.md) (blind `opus-cyber` and Neon High lenses, then a fresh Neon High falsifier) and a 100-seed soak (`--seeds 50` per policy) on a pool node (`--pool remote --mode ops`).

## Step 3b — Prosecutor pass

For each cluster of high-confidence P2s from Step 2, dispatch one regular `opus` `--mode research` seat tasked to build a
concrete failing scenario, then promote it to P1 if it is serious (record it, route to Step 3c), else drop it unrecorded.
**Serious (P0/P1)** means only a false report, an exposed secret, lost data, a broken scan, or a missed bug with a real case. Everything else is P2.

## Step 3c — Proof-carrying lens

For each P1 candidate, dispatch one `opus` `--mode implement` job with `--hold` on a throwaway `bh-proof-<sha>` branch to
write a failing test or a base-vs-head harness. Its result decides confirmation, the test is reused by the fix stream, and
the throwaway branch never merges ([`reference.md` §3c](reference.md#3c-proof-carrying-lens)).
Every `over-veto` or `recall-drop` row gets a TP-twin proof; only a real case with a `CONFIRMED` verdict makes it P1. A kernel false-positive row needs its failing test here too; without one, drop it unrecorded.

## Step 3d — Recurring-class escalation

- **Trigger:** the gate `--json` output lists the class in `structuralEscalations`, with reason `burst` (≥ 3 P1s within 24 h), `recurred_after_fix` (a guard leaked), or `consecutive_cycles`.
- **Action:** open no new point-fix streams for that class. Write a brief at `scratch/structural/<class>.md` (ledger rows, existing primitives, which guards leaked, proposed structural move) and hand it to `@coordinator` (via `council-plan` when cross-cutting); for a 2nd-hit representation bug class, follow [seam-port-adts.md](../../rules/seam-port-adts.md) items 5–6 and cite any matching `adtDebtHotspots` cluster. Record the findings as open with the brief path; the coordinator folds them into its slices.
- **Exception:** a live clean-twin false positive (P0) still gets an immediate point fix.

## Step 4 — Triangulate, dedup & auto-fix guardrails

1. **Dedup & verify:** fingerprint (`file:symbol:class`), drop `knownOpenFingerprints` / `knownFixedFingerprints`,
   confirm exact code path (Steps 3b–3c), record confirmed P0/P1 via
   `bug-hunt-gate.mjs --record-finding` ([`reference.md` §4](reference.md#4-ledger-recording--closing-commands)).
2. **Disjoint auto-fix (re-check `activeLeaseFiles` first):** only indisputable P0/P1 bugs not intersecting
   `activeLeaseFiles`; one branch per fix, disjoint lease, `<5s` class regression guard, `0.0%` clean-twin FP:
   - **Non-kernel / non-agent-doc (including Law-preserving harness bug fixes):**
     `node scripts/kovo-dispatch.mjs --stream bh-fix-<slug> --prompt-file <brief> --model opus --priority p2` (normal lane, serious bugs only; `p3` for anything else; `p0 --critical-reason p0` for a confirmed FP, or `main-red` for red `main`).
   - **Confirmation kernel (`src/server/kernel/**` / `scripts/kernel-manifest.json`):** **NEVER blind-land.** Route strictly through R3-05 `--allow-kernel --kernel-review` (or `--hold --allow-kernel`) per [`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md) rules 2 and 6. Default fix for a false positive: delete the rule or let it stay silent, never a new exception, and check each deletion against the benchmark. It is P0 only when it reproduces from recorded real-app traffic.
   - Human-only items ([#2–#3](../room-manager/rules/human-only-decisions.md)): record `open`, one card per that rule (no `recommended`; `Lean:` + per-option `lean=`).
   - **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** hand off to `@meta-agent-docs-skills` ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
   - Overlapping lease, ambiguous, or design-level → keep `open` and report in Step 5.
   - Queue deferred P1s with `coord-backlog.mts add` ([command and start rules](../room-manager/rules/cross-room-handoffs.md)); file a C60-held one as `p2`, because a `p1` `pull` row starts by itself, and name the hold in `--summary`.
3. **Close:** run `bug-hunt-gate.mjs --mark-audited <headSha> --summary …` using Step 1's `headSha` only after every lens succeeds.

## Step 5 — Quiet-on-green reporting

- `0` new confirmed P0/P1 and soak green → **say nothing**.
- Otherwise post ONE update: per bug its fingerprint, severity, summary and status (`dispatched`,
  `landed <sha>`, `awaiting R3-05 review`, or `needs operator: overlaps active lease`); zero raw diffs/probes/transcripts.
- Red soak with no attributable code bug → report once with invariant IDs only.
