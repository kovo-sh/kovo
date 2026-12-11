# BH79 bug hunt: boolean differential request shape keeps repeated-key order (audit ID ledger)

- Date: 2026-12-11
- Scope: the confirmation-kernel boolean triangle binding (`proof-kernel/boolean-differential.ts` `sortedParams`,
  used by `requestShape` for the query string and by `maskBody` for url-encoded form bodies). This is a kernel byte
  change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. The baseline, tautology and contradiction arms must be the same request
  apart from the injected parameter, or the differential compares two different requests (`0` FP on clean twins).

## Audit IDs

| ID   | Surface                                                                         | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                              | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH79 | `verifyBooleanTriangleBinding` -> `requestShape` / `maskBody` -> `sortedParams` | `sortedParams` sorted whole `k=v` strings, so arms that only reorder a repeated non-param key (`id=999&id=7` vs `id=7&id=999`) got the same shape. A last-wins server reads a different value on that arm, so a clean twin's 2xx/404 (or structural) split passed the `shape` check and confirmed a boolean differential on the masked parameter. Form bodies had the same aliasing. | `sortedParams` now stably sorts pairs by key only, so distinct keys may still be reordered across arms but a repeated key's value order stays in the shape (the canonical form BH36 uses for race twins). There is one canonicaliser for both planes, so no dual path. Pins: corpus `bh79-boolean-repeated-key-reorder-fp` confirms on main through path-parity's host-minted `verifyReceipt` and rejects after the fix. Clean twin `bh79-boolean-repeated-key-order-kept-tp` still confirms. Unit pins in `tests/boolean-differential-repeated-key-order.test.ts` cover the query and form planes, plus a clean twin. |

## Notes

- `kernel-parity-pin` does not mint host boolean pairs, so it rejects the FP case on any tree (`oracle_disagreement`).
  The discriminating harness is `tests/path-parity.test.ts` `[verifyReceipt]`.
- JSON bodies are out of scope: `maskRawJsonLeaf` / `maskJson` do not sort keys.
- R3-05 review (claude-opus-5-5, APPROVE) authored `bh79-review-three-value-interleaved-reorder-fp`. That case is a
  three-value repeated key, interleaved and reversed, with a distinct key moved. It confirms with the pre-fix kernel
  through path-parity `verifyReceipt` and rejects after the fix.
- R3-05 independent review (claude-opus-5-5) found that the unencoded key-only sort introduced a new alias. A repeated value
  holding an encoded `&`/`=` (`v=1%26w%3D3`) joined to the same text as the split pairs `v=1&w=3`. The old `k=v` sort
  rejected that, so it was a regression. `sortedParams` now re-encodes each key and value, which makes the shape
  injective. A form shape still always contains `=`, so it stays disjoint from verbatim non-form bodies. Pin:
  `bh79-review-encoded-amp-pair-split-fp` confirms on the pre-review BH79 kernel through path-parity `verifyReceipt`,
  and rejects on main and after the fix.
- Residual (pre-existing, out of scope): the shape is built from `URLSearchParams`-decoded pairs. Wire-distinct
  tokens therefore alias: lossy `%FF` vs `%FE` (both decode to U+FFFD), `?v` vs `?v=`, and `+` vs `%20`. Each needs
  deliberately odd arms. The systemic follow-up is to compare raw `&`-split tokens and mask only the param token.
