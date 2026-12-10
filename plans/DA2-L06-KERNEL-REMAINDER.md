# DA2-L06: Deep Audit R2 L06 kernel remainder soundness (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/kernel/fact-graph/{text-codecs,predicates}.ts`, `src/server/kernel/oracles/tenancy-peer-unauth.ts`,
  `src/server/kernel/receipts/composite-script.ts` (+ `src/server/verify/script/verify-runner.ts`),
  `src/server/kernel/support/signed-url-{exchange,mint}.ts`.
- Framing: defensive verification-kernel QA. Tightening only: no previously rejected input can now confirm.
- Pins: `tests/kernel-oracle-remainder-soundness.test.ts` (each FP shape rejects, each clean twin confirms) and
  `tests/parity/corpus/peer-isolation-relay-truncated-baseline-fp.json`.

## Audit IDs

| ID            | Surface                                  | Defect                                                                                                                                                                                                         | Guard                                                                                                                                                                                                                     |
| ------------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DA2-L06-P1-2  | fact-graph base64 decoding               | `decodeBase64Ascii` spread every decoded byte into one `String.fromCharCode` call, so a large base64 / data-URL upload threw `RangeError` out of `buildEvidenceFactGraph`.                                     | Decode in `0x8000`-byte chunks (same as `flow-canary.ts`).                                                                                                                                                                |
| DA2-L06-P1-3  | fact-graph request reflection            | Canonicalization scans only the first 64 KiB of each request part, so a plain canary placed past that offset escaped `canary_reflected_from_request` / `canary_provenance_tainted`.                            | `hasReflectionInRequest` also matches the case-folded needle against the untruncated raw request parts.                                                                                                                   |
| DA2-L06-P1-7  | tenancy peer-isolation baseline          | Pagination truncation was read only at the response root and depth 1, so Relay `data.<conn>.pageInfo.hasNextPage` and REST `data.meta.pagination.has_more` (depth 3) baselines passed as complete collections. | `isTruncatedPage` walks every nested object level up to `MAX_PAGINATION_DEPTH` (row arrays are never descended into).                                                                                                     |
| DA2-L06-P1-9  | composite script clean-session gate      | When the claim oracle also failed, the verify runner kept the oracle's `rejectedBy`, so an unhandled 5xx was invisible to `evaluateCompositeScriptVerdict` and a composite could confirm over it.              | The runner always records `rejectedBy: server_error` + `non_5xx_clean_response` on a 5xx; the kernel clean-session gate rejects any attempt carrying that marker.                                                         |
| DA2-L06-P1-10 | signed-URL `unauth_write_mint` Variant B | Only `Authorization` / `Cookie` were checked, so `POST /upload-url` (401) vs `POST /upload-url?api_key=K` (200) or a probe-only `x-api-key` header confirmed as unauthenticated minting.                       | Request-plane parity: identical query pairs, and every non-transport probe header must appear with the same value in the denied control, else `signed_url_control_request_plane_mismatch` (structural, no key wordlists). |

## R3-05 review follow-ups

| ID             | Surface                                  | Defect                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                |
| -------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DA2-L06-R305-1 | tenancy peer-isolation baseline          | The P1-7 nested walk also counted every deep array as listed rows, so an auxiliary facet array (depth 3) out-counted a root `total` and a truncated baseline confirmed (base rejected it). | A `total` is compared only against depth<=1 row arrays plus its own sibling arrays; pinned by `v10-tenancy-canary-r305-peer-baseline-nested-aux-array-masks-total-fp`.                                                                               |
| DA2-L06-R305-2 | signed-URL `unauth_write_mint` Variant B | P1-10 collapsed probe headers into a Map after case-folding, so a case-variant duplicate key could hide a probe-only credential value behind a control-matching empty value.               | Probe header pairs are iterated un-collapsed against the control map.                                                                                                                                                                                |
| DA2-L06-R305-3 | tenancy peer-isolation baseline          | The P1-7 nested walk stopped at an unregistered local depth of 8 with no telemetry, so a has-next-page marker nested deeper was unseen and the baseline read as a complete page.           | The walk is bounded by the pinned kernel mirrors of `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` / `WITNESS_RESPONSE_MAX_JSON_LEAVES` and treats a ceiling hit as truncated; pinned by `v10-tenancy-canary-r305c-peer-baseline-pagination-past-depth-ceiling-fp`. |

## Independent R3-05 review (second pass)

Verdict: every kernel change is tightening-only (no new accept path); pinned by
`v10-tenancy-canary-r305b-peer-baseline-deep-totalcount-sibling-rows-fp` (a depth-2 `totalCount` above its sibling rows, with
no has-more flag and a longer non-sibling facet array, rejects; main confirmed it; the totalCount-1 twin confirms).

Open residuals (pre-existing on main, not widened by this diff):

- Peer baseline `total` vs listed rows still takes the max over candidate arrays, so an auxiliary array that is a sibling of the
  total (or at depth <= 1) and at least as long as the total masks a truncated page.
- Root-array baselines (tRPC batch envelopes, REST lists paginated only via `X-Total-Count`-style headers) are never read for
  truncation; only `Link: rel=next` is.
- Signed-URL `unauth_write_mint` parity is probe-subset-of-control only: a control-only non-transport header (the pinned
  "omission fail-open" TP shape) can also be an optional-auth decoy (an invalid key earning the 401 on a public endpoint).

## Independent R3-05 review (third pass, after R305-3)

Verdict: the R305-3 ceiling walk and every other kernel change stay tightening-only. The one widened predicate,
`hasReflectionInRequest`'s untruncated raw match, is also a positive requirement in `field-scope-rls` (mint carries the canary)
and `dual-principal-binding` (callback carries state). That widening is sound: it matches only a needle that is literally in the
raw request, case-folded like the existing decoded comparison. Pinned by
`v10-tenancy-canary-r305d-peer-baseline-jsonapi-meta-page-total-fp`: a JSON:API `meta.page.total` two levels down, above the root
`data` rows, with no sibling arrays. It rejects on HEAD and confirmed on main; the total-1 twin confirms.
