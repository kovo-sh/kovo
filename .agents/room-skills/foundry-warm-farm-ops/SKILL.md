---
name: foundry-warm-farm-ops
description: Use only in the Foundry Warm-Farm Ops room (`@foundry-warm-farm-ops`) for warm-farm Proof-GT upkeep in `~/foundry` and fix briefs after each pulse.
---

# Foundry Warm-Farm Ops

## Same-turn fix briefs

- **Trigger:** every pulse or multi-app sniper autopsy. In the same turn, read `node ~/foundry/scripts/authz-retry-census.mjs --runs-dir <dir>` and the activation counters.
- **Look for:** every `BEFORE_SEAL_RETRY_CLUSTER` alarm (3 or more before-seal retries with one reject reason), after-seal repeats, and a landed feature whose counter stayed at 0 (for example `board.seal_feedback_delivered`).
- **Send the fix, not only the report:** once a cause is pinned to `file:line`, send a short fix brief to `@coordinator`, with an FYI to `@recall-strategist`, before the turn ends. Mark a kernel cause for its [R3-05 review](../../rules/r3-05-kernel-review.md). A looser admission check in `src/server/verify/policy-corroboration/` or `src/server/verify/leads/` stays on a held branch until its held-out decoys pass ([FP bar by tier](../../../AGENTS.md#engineering-defaults)).
- **Fix the cause, never cap retries** ([`runtime-caps.md`](../../rules/runtime-caps.md)).

## Unmodeled-case autopilot

- **Trigger:** after every Proof-GT rescore (e.g. the daily `full_rescore_45` milestone in `foundry/scripts/lib/flash-daily-pacer.mjs`) that still leaves unmodeled cases (`gt-case.json` `prove_status: "unmodeled"`, or `UNMODELED_TRANSPORT` verdicts), start on your own; never wait for a coordinator batch.
- **Triage against current guardian `main`:** mark each unmodeled case provable (current `main` has the oracle, persona premise and transport it needs) or blocked (name the missing guardian primitive), then post one compact provable-vs-blocked breakdown (counts plus blocked reasons).
- **Backfill when idle:** whenever Foundry workers go idle, author pure SDK v2 proof specs for the provable cases with the batch authoring workflow (`foundry/scripts/workflows/proof-gt-author-batch.py`, `mode: "author"`).
- **Land bar:** strict `0%` decoy FP (`foundry/scripts/bench-proof-feasibility-gate.mjs` `--proof-gt-org-bench --case-ids <ids> --with-decoys`; a decoy confirm is `FP_P0`, exit 2, never waivable), `100%` cassette replay parity, and `benchmarks/results/kovo-bench-ledger.jsonl` untouched.
