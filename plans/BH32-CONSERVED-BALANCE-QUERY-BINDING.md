# BH32 bug hunt: conserved-balance readback object binding (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `verifyConservedBalanceReceipt` (`src/server/proof-receipt.ts`, C-5 binding checks).
- Framing: defensive verification-kernel QA. A conserved_balance proof compares one balance before and after a
  host race burst. Readbacks of different query-selected resources must never compare as one balance (`0` FP on clean
  twins).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| BH32-CONSERVED-BALANCE-QUERY-BINDING | `verifyConservedBalanceReceipt` (fingerprint `src/server/proof-receipt.ts:verifyConservedBalanceReceipt:control-not-bound-to-object`) | C-5 claimed that the baseline, post-burst and serial pre/post readbacks "read the exact same resource route and actor". It compared them with `routeOf`, and `normalizePath` strips the query. The host fact log sets `route` to the path only and keeps the query in `pathAndQuery`. So `GET /api/balance?account=A` (100) and `GET /api/balance?account=B` (95) compared as one balance. A correctly debiting server then confirmed `under_debit` (actual 5 < expected 20). | New kernel leaf `kernel/support/resource-identity.ts` `exactResourceKey` (imported as `resourceOf`). The path keeps its case; only the fragment and trailing slashes are stripped. The query is split into `&` pairs and form-decoded; a pair whose decoding is lossy keeps its raw segment. Pairs are stably sorted by a coarse base key (lowercased leading alphanumerics). As a result, only parameters that no common parser merges can reorder, and duplicate or merged parameters (`k`, `k[]`, `k.x`, `k_x`, case variants) keep their value order. A `;` in the query turns reordering off. One `readKey` (resource + actor) binds baseline, post-burst, serial pre and serial post. The burst-to-burst and serial-mutation-to-burst checks carry the same C-5 "exact same route" object-binding claim, so they use `resourceOf` too. Pins: corpus `bh32-conserved-balance-cross-query-readback-fp` (confirms on main via `path-parity` proofReceipt; rejects after) and `tests/proof-receipt-conserved-balance-object-binding.test.ts` (FP replay, clean-twin under_debit TP on the same `?account=A`, canonicalization edges, serial/burst/serial-mutation query variants), plus the reviewer pins `r305-bh32-duplicate-key-collapse-readback-fp` and `r305-bh32-bracket-key-reorder-readback-fp`. |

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

R3-05 independent review (`claude-opus-5-5`, fresh session) found two problems in the first cut:

- D1: the first cut sorted whole `[key, value]` pairs, which discarded the order of values under a duplicate key.
  `?account=A&account=B` and `?account=B&account=A` resolve to different accounts on first-value and last-value
  frameworks but compared as one resource, so the false positive stayed open. The first cut's unit test even pinned
  that pair as equal.
- D2: the path was case-folded through `normalizePath`, so case-sensitive object IDs in path segments compared equal.

Fix: stable key-only sort and a case-preserved path. The unit test flipped to reject the reordered pair and adds path
case pins. Rejecting pin: `r305-bh32-duplicate-key-collapse-readback-fp` (duplicate-key baseline vs a single-key
post-burst read). It confirms on main and under a naive last-value-wins query map, and it rejects after the fix.

Round 2 (fresh `claude-opus-5-5` session) found another problem. The key-only sort still reordered parameters that
qs, PHP and Rack merge (`account` vs `account[]`), so the duplicate-key FP stayed open through bracket keys. It also
flagged `;` as a pair separator (old Rack) and lossy U+FFFD decoding that made `%FF` equal `%FE`.

Fix: the canonicalization moved into the leaf above, with a coarse base-key grouping, no reordering when a `;` is
present, and the raw segment kept on lossy decoding. Rejecting pin: `r305-bh32-bracket-key-reorder-readback-fp`. It
confirms on main and on round 1, and it rejects after the fix. Unit pins cover `%5B%5D`, `k.x` vs `k_x`, case variants,
`;` and lossy-decode variants.

Open residual (pre-existing on main, outside this query-binding scope; same object-binding failure class): the
burst-to-burst and serial-to-burst checks do not compare object identity carried in the request body. Bursts of
`{from: A}` and `{from: B}`, with readbacks on A, still confirm under_debit on a correct server. The next fix
belongs in the C-5 burst/serial binding of `verifyConservedBalanceReceipt`: bind host-recorded request-body object
fields while ignoring per-request nonces. It needs its own stream.
