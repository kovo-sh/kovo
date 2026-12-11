# BH62 bug hunt: v8 families bind clean/denied controls and payload substance (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel `src/server/v8-oracle-families.ts` (`wireImpactError`, `wireBindingError`,
  `hasDeniedControlFor`), `src/server/v8-oracle-hydrate.ts` (`isControlDeniedAction`; the shared
  identity helpers moved to the families) and the kernel leaf `src/server/kernel/support/v8-family-evidence.ts` (new
  `stepRequestBody`, `requestHeadersBound`; origin parity moved here byte-for-byte to make line room, re-exported by the families).
- Framing: defensive verification-kernel QA. A v8 family verdict must rest on the protected payload itself and on
  controls that are the same request as the action they vouch for (`0` FP on clean twins).

## Audit IDs

| ID   | Kernel surface                                                                                                         | Defect (false positive)                                                                                                                                                                                                                                                                                                                                           | Guard                                                                                                                                                                                                                                                                                                           |
| ---- | ---------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH62 | `wireImpactError` (fingerprint `src/server/v8-oracle-families.ts:wireImpactError:digest-only-proof`)                   | A `parser_differential` read confirmed on digest inequality alone. `toOracleRecord` always filled `artifactDigest` (sha256 of the body, even of an empty one) and no hydrate path sets `unauthorizedDigest`, so the substantive-payload check never ran: a 2xx denial envelope (`{data:null,errors:[...]}`) or an empty 2xx body confirmed against a 403 control. | The read arm always requires a substantive variant body, checked with the digest and capability-handle fallbacks cleared, so the hydrated digest is never evidence. Digest equality with the control still rejects.                                                                                             |
| BH62 | `wireBindingError` (fingerprint `src/server/v8-oracle-families.ts:wireBindingError:control-not-bound-to-operation`)    | `opMismatch` ran only for auth-denied controls. A `cache_primed` clean control is 2xx, and route/target binding sees only path + query, so on a single-endpoint protocol the attacker's clean control could be another operation (`ping` vs the cached `getBanner`) that never returns the victim bytes.                                                          | The decoded operation is bound for every non-path-normalization control, whatever its status.                                                                                                                                                                                                                   |
| BH62 | `hasDeniedControlFor` (fingerprint `src/server/v8-oracle-families.ts:hasDeniedControlFor:control-not-bound-to-object`) | A denied control vouched for a self-minted credential (own-scope guard) or cleared a state precondition (`state-witness.ts`) with only the same method, origin and route family: a 403 on a sibling REST object, on another GraphQL operation, by another principal or with another body counted.                                                                 | One shared predicate, `deniedControlBindsAction`: same principal, method, origin, concrete target, decoded operation (+ Next server-action header), recorded body bytes and tenant selectors. `isControlDeniedAction` (balance minting) routes through it too, so the BH56 sibling and this guard cannot drift. |

## Pins

- Corpus (`side: fp`): `bh62-parser-diff-read-denial-envelope-fp` and `bh62-self-mint-sibling-invite-control-fp`
  confirm end to end on main and reject after the fix. `bh62-cache-primed-rpc-other-method-control-fp` confirms
  on the raw terminal oracle on main (path-parity R3-C-5 cross-check) and rejects after; the composite path
  rejects it on main too, via a later terminal-impact gate.
- Review bypass cases (R3-05): `r305-bh62-self-mint-query-sibling-control-fp` is a bodiless self-mint control whose
  object rides in the query string; `concreteTarget` now unbinds it. `r305-bh62-r2-self-mint-antiforgery-one-arm-control-fp`
  is the same minting request missing the anti-forgery replay header the minting hop carries. Main confirms both.
- Unit: `tests/parser-differential-read-substantive-payload.test.ts` (denial envelope, empty, whitespace-only,
  capability-carrying empty and bare-scalar bodies),
  `tests/parser-cache-primed-control-operation-binding.test.ts`,
  `tests/own-scope-self-mint-denied-control-binding.test.ts` (REST sibling object, GraphQL other operation, other
  principal / body / tenant selector, anti-forgery header present on one arm only, narrower tenant selection,
  method-override or content-type header, carrier-only body, lossy JSON body), each with a clean twin that still confirms or binds.

## Verdict flips

- `spu-stale-invite-elevated-admin-read-tp`: its denied control redeemed another invite code than the minting hop,
  which is the sibling-object shape this ledger closes. The control now redeems the same invite with the same
  request, so the TP still confirms on a bound control. The original shape is kept as
  `bh62-self-mint-sibling-invite-control-fp`.
- `tests/a2-universal-primitives.test.ts` own-scope guard: the "denied minting control" twin now carries the
  minting request body.
- `tests/v8-oracle-families.test.ts` header-normalization read TP: its probe had no body, only an
  `artifactDigest`, which is the digest-only proof this ledger closes. It now returns the protected document.

## Review

Round 1 (fresh `claude-opus-5-5` session): CHANGES_REQUESTED, found on the raw oracle:

- A whitespace-only 2xx body still got a hashed digest.
- `hasSubstantivePayload` accepted a probe on its digest or `capabilityHandle` fallback.
- A bare JSON scalar counted as content.

Fixed:

- Hydration first hashed only a non-blank payload. Round 4 reverted this (see below).
- The read arm checks substance with the digest and capability-handle fallbacks cleared and rejects a top-level
  boolean or number.

Also taken from the round-1 residuals: the denied-control binding now requires the same custody header names (an
anti-forgery header present on one arm only unbinds) and tenant selectors that agree both ways. Header values
deliberately stay unbound, because a signature carrier is exactly what a forged-credit control is denied for.
Requiring equal request-shaping header values broke those balance-minting designs.

Round 2 (fresh `claude-opus-5-5` session): CHANGES_REQUESTED.

- Direction error: `stepRequestBody` had dropped hydrate's `carrierText` fallback. Two carrier-only bodies that name
  different objects then bound on `'' === ''`, so `isControlDeniedAction` confirmed where main did not.
- Fixed: a carrier with a body region and no recorded body field now never binds. A unit pin covers the sibling body
  together with its recorded-body twin.
- Also requested: request-shaping headers were not bound. A control refused as another effective method
  (method-override header), content type or cross-origin fetch still bound. `requestHeadersBound` now also requires
  equal non-credential shaping headers, using the existing `isNonCredentialShapingHeader` taxonomy minus volatile
  transport and anti-forgery replay headers. Credential and signature values stay unbound.
- Rejecting pin: `r305-bh62-r2-self-mint-antiforgery-one-arm-control-fp`.
- Non-blocking: a scalar wrapped in an array (`[false]`) still counts as content in the read arm.

Round 3 (fresh `claude-opus-5-5` session): CHANGES_REQUESTED.

- Direction error: the shared predicate had dropped main's raw route-family check (`entryFam(c) === entryFam(t)`)
  in favour of `concreteTarget`. `concreteTarget` decodes, resolves dot segments and strips matrix parameters, so a
  control on an encoded spelling of the minting path bound where main rejected it.
- Fixed: the family check is restored beside the concrete target.
- Pins: `r305-bh62-r3-encoded-path-control-fp` and a unit pin, both regression guards (main rejects too).
  Rejecting bypass case: `r305-bh62-r3-self-mint-cross-site-fetch-control-fp`, where the control differs from the
  minting hop only by the fetch-metadata site header. Main confirms it; the shaping-header binding rejects it.
- Non-blocking: `stepRequestBody` prefers `requestBody` over `requestJson`. The host records both from the same wire
  bytes, so a record with equal `requestBody` and different `requestJson` can't occur.

Round 4 (fresh `claude-opus-5-5` session): CHANGES_REQUESTED, three narrow direction errors plus one header gap.
None of the direction errors is reachable through `HostFactLog`, but each broke the strict-superset rule.

- The shared predicate trimmed methods. It now compares upper-cased methods untrimmed, as main did.
- A `null` `requestJson` bound as the bytes `null`. It now falls to the carrier-bodyless rule, like `undefined`.
- The `toOracleRecord` digest fallback had changed from `??` to `||`. It is reverted to main's exactly. The read arm
  no longer consults digests, so hydration needs no change.
- Header gap: shaping-header binding skipped `accept` and `host`. It now binds every shaping header.
- Rejecting bypass case: `r305-bh62-r4-self-mint-content-type-control-fp`.
- Non-blocking, left as residuals: header names outside the shaping and custody taxonomies are not bound. In
  cache_primed, an RPC whose operation lives in a body field the decoder does not know decodes to one operation
  (main behaves the same). A top-level JSON string still counts as content in the read arm.

Round 5 (fresh `claude-opus-5-5` session): verified every round-4 fix and the strict-superset check on every
touched predicate. Moved helpers are byte- or semantics-identical. It found one missed property, not a direction
error: `concreteTarget` lowercases and decodes path segments, so a control on a case-folded spelling of a path
object bound (main too). Fixed by adding an exact raw-path conjunct.

- Pins: `r305-bh62-r5-casefold-path-control-fp` and a unit pin.
- Rejecting bypass case: `r305-bh62-r5-self-mint-accept-negotiation-control-fp`, where only the control negotiates
  another media type. Main confirms both cases.

Round 6 (fresh `claude-opus-5-5` session) found a query-truncation bypass. `splitPq` splits at the second `?`, so a
query that differs only after a second `?` folded onto one concrete target (main too). The denied-control binding
now compares the exact pre-fragment path and query instead of the raw path alone.

- Rejecting bypass case: `r305-bh62-r6-self-mint-second-query-delimiter-control-fp`. Main confirms it.
- Unit pin added.

Round 7 (fresh `claude-opus-5-5` session): APPROVED. The exact-target conjunct is purely narrowing, nothing in the
final diff confirms more than main, and `r305-bh62-r6-self-mint-second-query-delimiter-control-fp` confirms on main
and rejects after the fix. Reviewed-by case: `r305-bh62-r6-self-mint-second-query-delimiter-control-fp`.

## Notes

- The denied-control binding also requires the exact pre-fragment target (path and query), beside the normalized
  concrete target and the raw route family.
- `stepRequestBody` compares recorded bytes (`requestBody`, else `requestJson`), never decoded fields. It never
  binds (`null`) in two cases: a body recorded only in the host carrier, or decoded JSON that may have lost wire
  identity (an integer past 2^53, a non-finite number). The first is the BH63 `exactReadKey` bodyless rule, but the
  carrier parser lives in `host-fact-log`, which this leaf can't import without a cycle. This trades recall for
  soundness. Form or JSON bodies that differ only in key order no longer bind a balance-minting control (BH56
  matched decoded fields), and neither do carrier-only bodies, even identical ones. `HostFactLog` always sets
  `requestJson` when a body was recorded, so production entries are unaffected.
- In the composite `hasDeniedControlFor` path, two steps whose carriers hold no body region both read as `''` and bind on that
  equal empty body. That is correct for bodiless requests, and the query and path still bind the object.
- Residual: a non-JSON soft denial (a 2xx text or HTML refusal page) still reads as substantive text in the
  parser_differential read arm. Rejecting it structurally needs a typed semantic outcome; an English wordlist is
  banned. Pre-existing on main.
- Residual (pre-existing on main): `concreteTarget` drops a query tail after a second `?`. That still affects the
  BH46 parser/cache `bindRequest` and `path_normalization` binding. `splitPq` also feeds signed-URL
  canonicalization, so fixing it at the source belongs in its own ledger.
- Residual: the cache-primed prime and probe are still bound only by origin (`originErr(prime, variant)`), not by
  decoded operation. That is outside this ledger's scope.
