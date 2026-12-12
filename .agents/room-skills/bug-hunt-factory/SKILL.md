---
name: bug-hunt-factory
description: >-
  Use when running the recurring (every ~2 hours) diff-gated defensive QA bug-hunt over `main`, or
  when an operator asks for a full milestone bug sweep. A `$0` diff-gate
  (`scripts/bug-hunt-gate.mjs`) decides between yielding to a red main, a `$0` Synth-LLM soak only,
  or a wide multi-lens Opus audit of `lastAuditedSha..HEAD`; findings are deduplicated against
  a persistent fingerprint ledger, indisputable P0/P1 bugs get disjoint auto-fix dispatches that
  respect active file leases and the R3-05 kernel review lane, and the factory stays silent on green.
---

# Bug-Hunt Factory Skill

Recurring (~2h) and on-demand diff-gated defensive QA bug-hunt over `kovo-sh/kovo`. Spends `$0` LLM when nothing
meaningful changed and stays **100% silent on green**.

> State (outside repo, atomic write; corrupt ledger exits `2`, never overwritten):
> `~/.config/kovo/bug-hunt-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) & `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`).
> Full manifest JSON, lens contracts, prosecutor/proof passes & CLI commands: **[`reference.md`](reference.md)**.

## Step 1 — `$0` diff-gate

```bash
node scripts/bug-hunt-gate.mjs --json
```

| `action`         | Fires when                                                                          | Do                                                                                                                                               |
| :--------------- | :---------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- |
| `YIELD_RED_MAIN` | `main-red.lock` exists                                                              | Stop **100% silent** — no audit, no soak, no ledger write.                                                                                       |
| `SOAK_ONLY`      | `< 3` non-test commits **and** `< 250` non-test LOC since `lastAuditedSha`          | Run Lens D soak only (Step 2). Green → silent, do NOT `--mark-audited`. Red → treat soak violations as candidates.                               |
| `RUN_FULL`       | initial run, unreachable `lastAuditedSha`, `>= 3` non-test commits, or `>= 250` LOC | Run Steps 2, 3b, 3c, 4, 5 using `headSha`, `range`, `lenses`, `deltaShards`, `hotspotLenses`, `siblingSweeps`, `activeLeaseFiles`, fingerprints. |

## Step 2 — Wide fan-out cadence dispatch (`RUN_FULL`)

All audit lenses run on **regular `--model opus`, `--mode research`, `--effort high`** (Fable removed per the routine-audit
rule in `routing-ladder.md`; automatic reactive Tier-1.5 `opus-cyber` fallback on genuine `exit=42`; zero Gemini burn on
recurring cadence; ~15–20 regular `opus` sessions per 2-hour cycle).

First precompute the delta files on the **host** before dispatching — `--mode research` is strictly read-only
(`Read`/`Grep`/`Glob`, **no shell**), so lenses can never run `git log`/`git diff`:

```bash
SCRATCH="scratch/bug-hunt/<short-sha>" && mkdir -p "$SCRATCH"
git log --no-merges --format='%h %s' <range> -- src scripts packages worker > "$SCRATCH/delta-commits.txt"
# One diff file per shard in gate output `deltaShards`:
git diff -w <range> -- <shard-paths> ':!**/*.test.*' ':!tests' > "$SCRATCH/delta-shard-<id>.diff"
```

Dispatch **Lens A (`deltaShards`) with `--pool local`** (remote pool workers cannot see untracked local scratch files;
`--pool` is a CLI flag, not a per-job DAG JSON field) alongside the `--pool auto` `--dag` batch
([`reference.md` §2](reference.md#2-batch-manifest--lens-prompt-contract)) while running Lens D locally (`$0`). Never
instruct any `--mode research` lens to run shell commands.

| Lens          | Seat                                                       | Scope                                                                                                                              |
| :------------ | :--------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------- |
| A (`delta`)   | `opus`, `--mode research`, `--effort high`, `--pool local` | One seat per `deltaShards` entry — reads host-precomputed `$SCRATCH/delta-commits.txt` & `$SCRATCH/delta-shard-<id>.diff`          |
| Rotating      | `opus`, `--mode research`, `--effort high`, `--pool auto`  | Every rotating lens in `LENSES` runs every cycle (whole subsystem; inline changed-file summary in brief)                           |
| Hotspots      | `opus`, `--mode research`, `--effort high`, `--pool auto`  | Dedicated read-only lenses from `hotspotLenses` (currently `src/server/verify` and `scripts/lib`)                                  |
| Sibling sweep | `opus`, `--mode research`, `--effort high`, `--pool auto`  | Covers `siblingSweeps` — every P0/P1 fixed since the last audit gets a whole-repo sweep for the same defect shape on its first hit |
| D (soaks)     | `$0` CLI                                                   | 50-seed Synth-LLM soak (`chaos-fuzzer` + `adversarial-liar`, 25 seeds each)                                                        |

```bash
node scripts/synth-llm.ts soak --seeds 25 --policy chaos-fuzzer --out "$SCRATCH/soak-chaos.json"
node scripts/synth-llm.ts soak --seeds 25 --policy adversarial-liar --out "$SCRATCH/soak-liar.json"
```

Inspect soak output with a short `node -e` over `ok`, `invariantViolations`, and `top_rejected_attempts` only (never raw bodies/logs).

## Step 3 — On-demand milestone sweep

Only on explicit operator ask or post-council landing: wide fan-out already runs all rotating lenses on regular `opus`
every cycle; milestone adds the 2 cross-family read-only Gemini seats (`gemini-4-carbon-high` + `gemini-4-neon-xhigh`) +
100-seed soak, closed with `--advance-rotation 0` ([`reference.md` §3](reference.md#3-on-demand-milestone-sweep)).

## Step 3b — Prosecutor pass

For each cluster of high-confidence P2s from Step 2, dispatch one regular `opus` `--mode research` seat tasked to build a
concrete failing scenario, then either promote to P1 (record it) or drop ([`reference.md` §3b](reference.md#3b-prosecutor-pass)).

## Step 3c — Proof-carrying lens

For each P1 candidate, dispatch one `opus` `--mode implement` job with `--hold` on a throwaway `bh-proof-<sha>` branch to
write a failing test or a base-vs-head harness. Its result decides confirmation, the test is reused by the fix stream, and
the throwaway branch never merges ([`reference.md` §3c](reference.md#3c-proof-carrying-lens)).

## Step 3d — Recurring-class escalation

- **Trigger:** the gate `--json` output lists the class in `structuralEscalations`, with reason `burst` (≥ 3 P1s within 24 h), `recurred_after_fix` (a guard leaked), or `consecutive_cycles`.
- **Action:** open no new point-fix streams for that class. Write a brief of at most 1.5 KB at `scratch/structural/<class>.md` (ledger rows, existing primitives, which guards leaked, proposed structural move) and hand it to `@coordinator` (via `council-plan` when cross-cutting). Record the findings as open with the brief path; the coordinator folds them into its slices.
- **Exception:** a live clean-twin false positive (P0) still gets an immediate point fix.

## Step 4 — Triangulate, dedup & auto-fix guardrails

1. **Dedup & verify:** fingerprint (`file:symbol:class`), drop `knownOpenFingerprints` / `knownFixedFingerprints`,
   confirm exact code path (using Steps 3b–3c for P2 promotions and P1 proofs), record confirmed P0/P1 via
   `bug-hunt-gate.mjs --record-finding` ([`reference.md` §4](reference.md#4-ledger-recording--closing-commands)).
2. **Disjoint auto-fix (re-check `activeLeaseFiles` first):** only indisputable P0/P1 bugs not intersecting
   `activeLeaseFiles`; one branch per fix, disjoint lease, `<5s` class regression guard, `0.0%` clean-twin FP:
   - **Non-kernel / non-agent-doc (including Law-preserving harness bug fixes):**
     `node scripts/kovo-dispatch.mjs --stream bh-fix-<slug> --prompt-file <brief> --model opus --preflight-review --auto-repair 2` (fresh Opus reviews the fix diff before it lands; auto-merges by default; pass `--hold` for staged or held branches).
   - **Confirmation kernel (`src/server/kernel/**` / `scripts/kernel-manifest.json`):** **NEVER blind-land.** Route strictly through R3-05 `--allow-kernel --kernel-review` (or `--hold --allow-kernel`) and follow [`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md) (`Reviewed-by: claude-opus-5-5 <bypass-case-id>`, rejecting FP bypass pin, `node scripts/check-kernel-review.ts --fail-on-pending` clean before `scripts/merge-stream.sh`).
   - **Human-only governance ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)):** NEVER auto-dispatch edits to the Harness Design Laws themselves, changes that introduce/expand/weaken mid-history compaction/context rewriting, KV-prefix mutation, static concurrency cages, or rigid turn/phase gating, or proposed non-budget caps; record `open` and emit a human-only `<pino-action>` card with no `recommended` option. Bug fixes, governor/parser fixes, and deleting dead KV middleware/cages that keep all six Laws intact may auto-dispatch normally.
   - **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** route ONLY to Gemini Neon ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
   - **Priority lane:** fix streams run in lane P3 (`low`), except a confirmed false positive or red `main` (P0) ([`routing-ladder.md`](../room-manager/rules/routing-ladder.md#priority-lanes-p0p3)).
   - Overlapping lease, ambiguous, or design-level → keep `open` and report in Step 5.
3. **Close:** run `bug-hunt-gate.mjs --mark-audited <headSha> --advance-rotation 0 --summary …` (since all lenses run each
   cycle) using Step 1's `headSha` only after every lens succeeds.

## Step 5 — Quiet-on-green reporting

- `0` new confirmed P0/P1 and soak green → **say nothing**.
- Otherwise post ONE concise update: per bug list fingerprint, severity, one-line summary, and status (`dispatched`,
  `landed <sha>`, `awaiting R3-05 review`, or `needs operator: overlaps active lease`); zero raw diffs/probes/transcripts.
- Red soak with no attributable code bug → report once with invariant IDs only.
