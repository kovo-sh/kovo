# BH32 bug hunt: conserved-balance readback object binding (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `verifyConservedBalanceReceipt` (`src/server/proof-receipt.ts`, C-5 binding checks).
- Framing: defensive verification-kernel QA. A conserved_balance proof compares one balance before and after a
  host race burst. Readbacks of different query-selected resources must never compare as one balance (`0` FP on clean
  twins).

## Audit IDs

| ID                                   | Kernel surface                                                                                                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH32-CONSERVED-BALANCE-QUERY-BINDING | `verifyConservedBalanceReceipt` (fingerprint `src/server/proof-receipt.ts:verifyConservedBalanceReceipt:control-not-bound-to-object`) | C-5 claimed that the baseline, post-burst and serial pre/post readbacks "read the exact same resource route and actor". It compared them with `routeOf`, and `normalizePath` strips the query. The host fact log sets `route` to the path only and keeps the query in `pathAndQuery`. So `GET /api/balance?account=A` (100) and `GET /api/balance?account=B` (95) compared as one balance. A correctly debiting server then confirmed `under_debit` (actual 5 < expected 20). | New kernel leaf `kernel/support/resource-identity.ts` `exactResourceKey` (imported as `resourceOf`). The path is compared byte-exact; only the fragment is dropped. The query takes the canonical form ONLY when every `&` pair has a plain raw key (`[A-Za-z0-9_-]`), no raw `;`, only well-formed `%XX` escapes, and a lossless form-decoded value. Pairs are then stably sorted by lowercased key: distinct parameters may reorder, duplicate or case-variant keys keep their value order, and `k` and `k=` stay distinct. Any other query is compared verbatim, with no decoding and no reordering. This is an allowlist, so it fails closed. One `readKey` (resource + actor) binds baseline, post-burst, serial pre and serial post. The burst-to-burst and serial-mutation-to-burst checks carry the same C-5 "exact same route" object-binding claim, so they use `resourceOf` too. Pins: corpus `bh32-conserved-balance-cross-query-readback-fp` (confirms on main via `path-parity` proofReceipt; rejects after) and `tests/proof-receipt-conserved-balance-object-binding.test.ts` (FP replay, clean-twin under_debit TP on the same `?account=A`, canonicalization edges, serial/burst/serial-mutation query variants), plus the reviewer pins `r305-bh32-duplicate-key-collapse-readback-fp`, `r305-bh32-bracket-key-reorder-readback-fp`, `r305-bh32-leading-space-key-alias-readback-fp`, `r305-bh32-encoded-semicolon-separator-readback-fp`, `r305-bh32-invalid-percent-escape-readback-fp` and `r305-bh32-case-variant-duplicate-key-reorder-readback-fp`. |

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

Fix (superseded in round 3): canonicalization moved into the leaf, with a coarse base-key grouping, no reordering
when a `;` is present, and the raw segment kept on lossy decoding. Rejecting pin: `r305-bh32-bracket-key-reorder-readback-fp`. It
confirms on main and on round 1, and it rejects after the fix. Unit pins cover `%5B%5D`, `k.x` vs `k_x`, case variants,
`;` and lossy-decode variants.

Round 3 (fresh `claude-opus-5-5` session) found two more problems. (1) A decoded `%3B` equalled a raw `;` separator,
which Rack 2, `CGI.parse` and older Go and Django split on. (2) Parsers that strip a leading space or `[` from keys
(PHP, Rack, qs) aliased ` account` / `[account]` to `account`. Both cases confirm on main and on round 2. Instead of
patching parser quirks one at a time, the canonical form became an allowlist (above). Anything outside the plain
grammar compares verbatim, so the cost is only false negatives on exotic encodings, never false positives. Round 3 also
noted that trailing-slash folding was pre-existing; the path is now byte-exact. Rejecting pins:
`r305-bh32-leading-space-key-alias-readback-fp`, `r305-bh32-encoded-semicolon-separator-readback-fp`.

Round 4 (fresh `claude-opus-5-5` session) found one more gap. The allowlist accepted malformed `%` escapes, which
`URLSearchParams` leaves untouched, so `%zz` equalled `%25zz` (and `%u0037` equalled `%25u0037`). Go and Tomcat drop
such a pair, Rack rejects it, and Python and Node keep it literal. Fix: the value grammar admits only well-formed
`%XX` escapes. The reviewer tested this exact patch, and their pins `r305-bh32-invalid-percent-escape-readback-fp`
(confirms on main) and `r305-bh32-case-variant-duplicate-key-reorder-readback-fp` (ASP.NET case-insensitive keys;
confirms on main) reject.

Round 5 (fresh `claude-opus-5-5` session) found two more equivalences in the allowlist. (1) A raw `+` was form-decoded
to a space, so `account=A+1` equalled `account=A%201`. RFC 3986 decoders (plain `decodeURIComponent`, UriUtils-style
query decoding) keep `+` literal and read two different accounts. (2) The key sort folded case only, so alias keys that
camel/snake/kebab query-key middlewares merge (`accountId` / `account_id` / `account-id`) sorted into separate groups.
That reordered their duplicate values into equality. Fix: the value grammar excludes raw `+` (that query compares
verbatim), and the sort key is alias-folded (lowercase with `_` and `-` dropped), so alias keys keep their relative
value order. Rejecting pins: `r305-bh32-camel-snake-alias-key-reorder-readback-fp` and
`r305-bh32-plus-vs-pct20-space-value-readback-fp`. Both confirm on the round-4 leaf and reject after the fix.

Open residual (pre-existing on main, outside this query-binding scope; same object-binding failure class): the
burst-to-burst and serial-to-burst checks do not compare object identity carried in the request body. Bursts of
`{from: A}` and `{from: B}`, with readbacks on A, still confirm under_debit on a correct server. The next fix
belongs in the C-5 burst/serial binding of `verifyConservedBalanceReceipt`: bind host-recorded request-body object
fields while ignoring per-request nonces. It needs its own stream.

Final: the round-4 reviewer re-ran their harness on the applied fix and APPROVED. All 7 bh32 FP pins reject on HEAD
and confirm on main. Identical-URL clean twins confirm. Non-blocking note: a fragment that precedes the query
(`/b#?x=1`) keys as `/b`. The host fact log never records fragments.
