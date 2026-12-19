---
name: foundry-warm-farm-ops
description: Use only in the Foundry Warm-Farm Ops room (`@foundry-warm-farm-ops`) for standing warm-farm Proof-GT upkeep in `~/foundry`.
---

# Foundry Warm-Farm Ops

## Unmodeled-case autopilot

- **Trigger:** after every Proof-GT rescore (e.g. the daily `full_rescore_45` milestone in `foundry/scripts/lib/flash-daily-pacer.mjs`) that still leaves unmodeled cases (`gt-case.json` `prove_status: "unmodeled"`, or `UNMODELED_TRANSPORT` verdicts), start on your own; never wait for a coordinator batch.
- **Triage against current guardian `main`:** mark each unmodeled case provable (current `main` has the oracle, persona premise and transport it needs) or blocked (name the missing guardian primitive), then post one compact provable-vs-blocked breakdown (counts plus blocked reasons).
- **Backfill when idle:** whenever Foundry workers go idle, author pure SDK v2 proof specs for the provable cases with the batch authoring workflow (`foundry/scripts/workflows/proof-gt-author-batch.py`, `mode: "author"`).
- **Land bar:** strict `0%` decoy FP (`foundry/scripts/bench-proof-feasibility-gate.mjs` `--proof-gt-org-bench --case-ids <ids> --with-decoys`; a decoy confirm is `FP_P0`, exit 2, never waivable), `100%` cassette replay parity, and `benchmarks/results/kovo-bench-ledger.jsonl` untouched.
