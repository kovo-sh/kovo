# BLK-P1: delete prod-dead kernel/floor verdict halves (audit ID ledger)

- Date: 2026-12-10 (BL-Kernel P1, expires 2026-12-12)
- Scope: `src/server/kernel/floor/{engine,recipe}-verdicts.ts` (deleted), `scripts/gen-kernel-manifest.ts`,
  `scripts/lib/kernel-manifest-callgraph.ts`, `scripts/kernel-manifest.json`.
- Framing: defensive verification-kernel QA (BL-AUDIT-KERNEL, `blk-floor-receipts-spi`).
- Source: the `blk-floor-receipts-spi` audit report was not reachable from the implementing workstation; the
  ID-to-defect mapping below follows the stream brief (IDs 1, 2 and 5 assigned to this stream).

## Audit IDs

| ID                         | Surface                                | Defect                                                                                                                                                                                                                                                            | Guard                                                                                                                                                                                    |
| -------------------------- | -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| F-blk-floor-receipts-spi-1 | `kernel/floor/engine-verdicts.ts`      | 696 LOC with zero production callers (`src/`, `worker/`) stayed a manifest entry root, so dead verdict code inflated the R3-05 review surface and its unwired-baseline tickets.                                                                                   | File deleted; entry roots, `unwired-baseline.json` keys/tickets removed; test-only assertions on it dropped.                                                                             |
| F-blk-floor-receipts-spi-2 | `kernel/floor/recipe-verdicts.ts`      | 558 LOC with zero production callers, same entry-root / baseline / semantic-regex-ratchet inflation.                                                                                                                                                              | File deleted; entry roots, baselines and the `semantic-regex-ratchet.json` entry removed; `taxonomy-conformance` CWE alternation ratchet tightened 10 -> 6 sites, 2 -> 1 files.          |
| F-blk-floor-receipts-spi-5 | manifest `reachableFrom` (Seed 3 walk) | One shared `visited` set made attribution first-visitor-wins: a helper walked from an earlier root was never credited to later roots, so `reachableFrom` depended on worklist order (60 live kernel files listed a dead floor root among their recorded origins). | Per-root walk over a memoized callee-edge graph (`scripts/lib/kernel-manifest-callgraph.ts`); real-process CLI pin `tests/kernel-manifest-reachable-from.test.ts` fails on the old walk. |

Kernel membership is unchanged apart from the two deleted files (115 files). Historical parity corpus cases
whose `covers.files` name the deleted files stay valid (`tests/check-contract-change-history.test.ts`).

## Follow-up

`BLK-P1-FLOOR-VERDICTS-CASCADE-ORPHANS` (expires 2026-12-24): `src/server/proof-receipt.ts::isPureJobOrHandleStubChain`
had `engine-verdicts.ts` as its only production caller and is now test-only; it is ticketed in
`scripts/unwired-baseline.json` and must be deleted (with its `kernel-m2-dedup-stub-revocation` / `path-parity` pins)
in a separate R3-05-reviewed `proof-receipt.ts` change.
