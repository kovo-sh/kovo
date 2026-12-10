# BH32 bug hunt: conserved-balance readback object binding (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `verifyConservedBalanceReceipt` (`src/server/proof-receipt.ts`, C-5 binding checks).
- Framing: defensive verification-kernel QA. A conserved_balance proof compares one balance before and after a
  host race burst. Readbacks of different query-selected resources must never compare as one balance (`0` FP on clean
  twins).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| BH32-CONSERVED-BALANCE-QUERY-BINDING | `verifyConservedBalanceReceipt` (fingerprint `src/server/proof-receipt.ts:verifyConservedBalanceReceipt:control-not-bound-to-object`) | C-5 claimed that the baseline, post-burst and serial pre/post readbacks "read the exact same resource route and actor". It compared them with `routeOf`, and `normalizePath` strips the query. The host fact log sets `route` to the path only and keeps the query in `pathAndQuery`. So `GET /api/balance?account=A` (100) and `GET /api/balance?account=B` (95) compared as one balance. A correctly debiting server then confirmed `under_debit` (actual 5 < expected 20). | New `resourceOf(step)` = `routeOf` path + the query parsed with `URLSearchParams` (percent/`+` decoded, fragment dropped), stored as a sorted multiset of `[key, value]` pairs (order-insensitive, duplicate keys preserved, keys and values case-sensitive). One `readKey` (resource + actor) binds baseline, post-burst, serial pre and serial post. The burst-to-burst and serial-mutation-to-burst checks carry the same C-5 "exact same route" object-binding claim, so they use `resourceOf` too. Pins: corpus `bh32-conserved-balance-cross-query-readback-fp` (confirms on main via `path-parity` proofReceipt; rejects after) and `tests/proof-receipt-conserved-balance-object-binding.test.ts` (FP replay, clean-twin under_debit TP on the same `?account=A`, canonicalization edges, serial/burst/serial-mutation query variants). |

## Callers left on `routeOf` (no object-binding claim)

- `burstRoute` vs `receipt.target.pathAndQuery`: the receipt target is worker-supplied, so this check only names the
  target endpoint. Object binding is enforced between host exchanges.
- Redirect, auth-bypass, signed-URL, boolean-differential and route-family `routeOf` callers pair a control with a
  probe of the same endpoint. Their query or params legitimately differ (parameter differentials), and each oracle
  binds parameters through its own checks.

## Notes

- `tests/kernel-parity-pin.test.ts`'s offline proof-receipt harness does not forward `op` / `raceBatchId` / host
  timestamps. Every conserved_balance FP there pins at `proof_receipt/conserved_balance:oracle_disagreement` on the
  raceBatchId gate. The new FP case joins that signature. The binding behavior is pinned by `path-parity`, which
  stamps the race fields, and by the dedicated unit test. For that reason the clean-twin TP lives in the unit test and
  not in the corpus.

## Review

R3-05 independent review: see the commit trailers (`Reviewed-by:`).
