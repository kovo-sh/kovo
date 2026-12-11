# BH67 bug hunt: signed-URL same-body guard binds repeated JSON keys (audit ID ledger)

- Date: 2026-12-11
- Scope: the `signed_url_mint` `unauth_write_mint` same-body negative-control guard (`kernel/support/signed-url-exchange.ts`
  `canonicalExchangeBody`, consumed by `signed-url-mint.ts` `assessUnauthWriteMintVariant`). The C-BIND-1 raw-text
  repeated-key scan (`repeatsJsonKey`) moves verbatim from `kernel/support/evidence-binding.ts` to the pure leaf
  `kernel/support/json-leaves.ts`, so the evidence binder, the host step projection (`host-fact-log.ts`
  `toImpactStep`) and the signed-URL guard share one detector.
- Framing: defensive verification-kernel QA. The anonymous 401/403 control must deny the same request the 2xx probe sent
  (`0` FP on clean twins).

## Audit IDs

| ID   | Surface                                            | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                             | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH67 | `canonicalExchangeBody` -> same-body control guard | Request bodies were canonicalised after `JSON.parse`, which keeps only the last copy of a repeated key. A probe that repeats the control's selector key (first copy a public upload kind, last copy the control's private kind) canonicalised equal to the control body. A first-wins server serves the public kind, so `signed_url_control_body_mismatch` never fired and `unauth_write_mint` confirmed CWE-306 on a public route. | Raw body text (string `requestJson` or `requestBody`) that repeats a decoded key inside one object canonicalises to `null`, the existing fail-closed value, so either arm repeating a key rejects with `signed_url_control_body_mismatch`. Escaped spellings of one key count as a repeat; an undecodable key literal fails closed. Pins: corpus `bh67-signed-url-repeated-json-key-control-fp` (confirms on main, rejects after) and `tests/signed-url-unauth-mint-duplicate-json-key-control.test.ts` (probe, string `requestJson`, escaped, nested and control-side repeats). Clean twins still confirm: corpus `bh67-signed-url-single-key-control-twin-tp` (reordered keys) plus sibling objects and array items reusing one key name. |

## Notes

- R3-05 review round 1 (claude-opus-5-5, fresh session) found the guard unreachable on the production path:
  `toImpactStep` projected every recorded request body through `JSON.parse`, so the kernel received an already-folded
  object. Round 2 rejected the first repair (raw string `requestJson`), because readers that walk a string as an
  opaque scalar got more permissive (credential-in-body veto in `credential-provenance.ts`, bare-ablation check in
  `control-legitimacy.ts`). Final shape: `requestJson` keeps its type for every reader. When the wire body repeats a
  key, the unfolded text is also projected on the step's existing `requestBody`. `entryToSignedUrlMintExchange`
  forwards it only when `requestJson` is present (round 3: a step without `requestJson` keeps its carrier-text body,
  so a step-level body cannot override the recorded wire body), and `canonicalExchangeBody` fails closed when either carrier repeats a key. Pinned end to end through
  `HostFactLog` + `verifyReceipt` in the unit test, because the parity corpus injects steps directly.
- Reviewer bypass pins: `r305-bh67-signed-url-control-repeats-escaped-key-in-array-fp`,
  `r305-bh67-review2-signed-url-probe-repeats-key-after-nested-scope-fp`,
  `r305-bh67-review2-signed-url-batch-solidus-escaped-key-fp`,
  `r305-bh67-review3-signed-url-probe-repeat-after-structural-chars-in-string-fp`,
  `r305-bh67-review3-signed-url-probe-repeats-object-valued-key-fp`,
  `r305-bh67-review4-signed-url-probe-repeats-escaped-key-across-whitespace-colon-fp`.
- R3-05 review round 4 (claude-opus-5-5, fresh session): no defect. `repeatsJsonKey` agreed with a reference
  duplicate-key parser on 200k generated valid JSON bodies (whitespace before colons, escaped keys, structural
  characters in strings, nested arrays). Readers that newly see the step-level `requestBody` only compare it for
  equality, add vetoes, or read it after `requestJson`; none gains an accept path. A byte-order-mark prefixed
  repeat is already rejected earlier by the carrier normalizer (`malformed_json_body`).
- Recall trade-off (accepted, fail closed as the BH67 direction requires): two arms that send the byte-identical
  repeated-key body no longer confirm `unauth_write_mint`.
- Follow-ups (out of scope; all of these failure classes predate BH67):
  1. The same-body guard compares `JSON.parse`-rounded numbers, so integers past 2^53, `-0`, and overflowing exponents
     fold equal.
  2. Keys that collide under case-folding (`kind` / `Kind`) in swapped order canonicalise equal, but a case-insensitive
     binder routes on one of them.
  3. `canonicalQueryPairs` sorts duplicate query pairs, so swapped `?k=a&k=b` binds. The header plane already keeps
     order (BH39).
  4. `content-type` is a transport header in `requestPlaneParityGap`; BH58 bound it for `tenancy_canary`.
  5. `verify-claims.ts` `toTranscriptStep` (no fact log) and `engine/live-role-denial-ledger.ts` still fold raw bodies.
     Neither reaches `signed_url_mint`.
  6. A recorded body that is a JSON string literal holding JSON text is decoded twice (`toImpactStep` stores the
     decoded string, then `canonicalExchangeBody` parses it again), so it binds to an equal object control.
  7. `hasDuplicateJsonKeyInRaw` in `kernel/support/v8-family-evidence.ts` duplicates `repeatsJsonKey`.
  8. The signed-URL `key_traversal` variant parses params last-wins with no repeated-key fail-closed.
  9. `reflection.ts` `extractBodyTextFromInput` reads `requestBody` instead of `requestJson`. Today only HostFactLog
     sets both, and always to matching text; pin that they agree, or merge both carriers.
