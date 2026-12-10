# BLK-P1: credential-provenance soft-denial wire facts (audit ID ledger)

- Date: 2026-12-10
- Scope: `src/server/kernel/invariants/credential-provenance.ts` (synthetic-sentinel 1-hop anon root).
- Framing: defensive verification-kernel QA (BL-AUDIT-KERNEL Wave 0, `DECISION: BL-AUDIT-KERNEL -> c`).
- Pins: `tests/kern-synthetic-sentinel.test.ts` (FP Invariants 3, 5, 6, 7 and their clean twins) and the existing
  sentinel corpus cases (`kern-synthetic-sentinel-*`, `mk-c5e-sentinel-*`, `fp-composite-1hop-r305-sentinel-anon-rsc-fp`).

## Audit IDs

| ID       | Surface                          | Defect                                                                                                                                           | Guard                                                                                                                                                                                                                                         |
| -------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-P1-1 | sentinel probe soft denial       | The sentinel probe's 2xx was judged by English denial / login-page / SSO regex tables (`SENTINEL_*`) and English JSON key/value lists.           | One wire-fact path: the shared fact-graph fold must report `isSubstantiveSuccess`, the response must be a JSON document with >= 1 affirmative leaf (string, number or `true`), and its body must differ from the bound denied control's body. |
| BLK-P1-2 | anon denied control throttle/WAF | The control was screened by an English throttle/WAF body regex (`THROTTLE_OR_WAF_RES`).                                                          | Only wire headers (`Retry-After`, WAF action headers, `RateLimit-Remaining: 0`) and an unreadable body veto the control.                                                                                                                      |
| BLK-P1-3 | canonical query ordering         | `canonicalFullQuery` sorted with locale-dependent `localeCompare` (canonically-equivalent Unicode compared equal, making order input-dependent). | `codepointCmp` (shared with `state-witness.ts` / `crypto-forgery.ts`).                                                                                                                                                                        |
| BLK-P1-4 | control freshness window         | `MAX_ANON_CONTROL_AGE_MS` was an undocumented local ceiling.                                                                                     | Documented in place (value unchanged; kernel members cannot import `run-safety-budgets.ts`).                                                                                                                                                  |

## R3-05 review (claude-opus-5-5)

| ID       | Surface                          | Defect                                                                                                                                                     | Guard                                                                                                                                                                                            |
| -------- | -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLK-P1-5 | in-band envelope denial status   | `{ statusCode: 401, hint }` / `{ result: { code: 403, msg } }` 200 envelopes confirmed (main rejected them): the fact-graph fold reads metadata keys as non-substantive but never as a denial. | A metadata (non-object-id) key at the root or one object level down holding a 401 / 403 / 404 integer (number or numeric string) vetoes the probe disclosure. Pin: `blk-p1-cred-prov-sentinel-envelope-status-fp`. |
| BLK-P1-6 | control diff = exact body bytes  | A probe re-serving the control's denial envelope schema with different values (`{ errcode, errmsg }`, `{ msg }`) confirmed; byte inequality is trivially satisfied. | The probe must assert >= 1 affirmative JSON leaf path that was not already affirmative in the bound denied control (structural diff, no prose). Pin: `blk-p1-cred-prov-sentinel-same-schema-denial-fp`. |

Residual (accepted, prose-free by design): a non-JSON denied control beside a 200 JSON probe whose only affirmative
leaves are free-text strings at non-metadata keys (e.g. `{ msg: <invalid-token prose> }`) still confirms.

## Verdict flip

`json-token-hyphen-invalid-body` (anon `401` control; sentinel probe `200` with `records: [{ id }]` plus a prose note
naming the token invalid) was rejected only because the body contained the words. The server served records to a
request whose credential it says is invalid while denying the header-less twin: that is the header-presence-only
bypass this oracle confirms, so it is now pinned as a TP.

## Follow-up (manifest wave)

The approved control diff is `core/text/response-similarity.ts`. Wiring it (or `structural-diff.ts`) into this invariant adds
an `engine-verdicts::receiptCheckForResult` `reachableFrom` edge to `scripts/kernel-manifest.json`, which this lease
froze. Until a manifest-wave stream lands that edge, the control diff is exact body equality.
