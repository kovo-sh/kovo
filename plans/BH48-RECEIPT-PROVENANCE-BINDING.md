# BH48 bug hunt: generic receipt and deletion provenance bind control and readback (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/proof-receipt.ts` `verifyReceipt` (anon-control authorization guard, inline-key webhook rule) and
  `src/server/evidence-provenance.ts` (`deriveHostObservedDeletionTenant`, plus the new shared predicates
  `isBoundPeerDenial` / `sameOperationOnObject`). Both are confirmation-kernel files, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. Bug-hunt ddae33d51 class flush: a control, denied witness or readback
  counts only when it is bound to the claim's principal, operation, object and request plane (`0` FP on clean twins).

## Audit IDs

| ID                              | Surface                                                  | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                   | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------- | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH48-RECEIPT-PROVENANCE-BINDING | `verifyReceipt` anon-control guard (`hasAuthDeniedCtrl`) | The foreign-disclosure requirement was skipped when any identity-bearing denied control shared a `routeFamily` (ids folded to `:id`, parent/child prefixes accepted) with an ok probe. Actor, method and object were never compared. Member A reading their own API-key collection (200, credential-shaped value) with an anonymous 401 cited confirmed `disclosure` once A's own 404 on a bogus child key id (or A's own 403 on another verb) was cited. | One shared predicate, `isBoundPeerDenial(control, probe)`: B3 `deniedControlTenantCompatible`, plus another host persona (distinct, non-anonymous `normalizedPersonaHandle` handles on both sides, never a shared principal credential per `isPrincipalCredentialHeader`), plus a 403/404 denial (a 401 is the server authenticating nobody), plus the same operation on the same object (`sameOperationOnObject`: method, `exactResourceKey`, decoded protocol `operationKey`, and canonical arguments on structured transports). The local `controlHasIdentityAuth` and the route-family test are deleted. |
| BH48-RECEIPT-PROVENANCE-BINDING | `verifyReceipt` `webhook` rule                           | The tampered control and the accepted delivery were compared on method and `routeOf` (which drops the query) only. A control-only query parameter or request header, not the signature, could explain the 4xx.                                                                                                                                                                                                                                            | The bidirectional BH39 primitive `requestPlaneParityGap` (query pairs plus non-transport, non-`x-kovo-*` headers of both arms) over the existing `entryToSignedUrlMintExchange` adapter. The body plane stays bound by the inline-signature delivery comparison.                                                                                                                                                                                                                                                                                                                                             |
| BH48-RECEIPT-PROVENANCE-BINDING | `deriveHostObservedDeletionTenant` -> `resourceTenant`   | The victim tenant of a DELETE came from any later foreign-tenant 404/410 control on any route, plus any earlier 2xx by that tenant on any route. A tenant-one member deleting their own note, next to a tenant-two listing of tenant-two's own notes and an isolation 404 on the note id, set `resourceTenant = tenant-two`, so `assessAuthorizationImpact` reported crossTenant and confirmed a cross-tenant delete.                                     | Both the pre-delete 2xx and the post-delete 404/410 must be foreign-tenant reads (`stepReadsState`) of the deleted object itself (`exactResourceKey` equal to the DELETE target).                                                                                                                                                                                                                                                                                                                                                                                                                            |

## Pins

- Rejecting FP corpus pins. Each confirms on main through `verifyReceipt` and rejects after the fix:
  `tests/parity/corpus/bh48-disclosure-own-principal-bogus-child-denial-fp.json`,
  `tests/parity/corpus/bh48-authz-own-delete-unrelated-tenant-readback-fp.json` and
  `tests/parity/corpus/bh48-webhook-control-only-query-param-fp.json`. The webhook pin also closes the `webhook` entry of
  the R3-12 `FP_RULE_BACKFILL_RATCHET` in `tests/path-parity.test.ts`.
- Unit pins with clean twins: `tests/anon-control-guard-principal-binding.test.ts` and
  `tests/authz-deletion-tenant-readback-object-binding.test.ts`.
  - Reject: the probe principal's own bogus-child 404 and other-verb 403, a peer's sibling-object or other-verb
    denial, a same-credential alias, control-only query and header webhook gaps, an unrelated-listing deletion
    readback, a tombstone on another object, and a write used as the post-delete readback.
  - Still confirm: a peer principal denied the probe's own read of its exact object, a foreign-tenant key disclosure,
    a same-request-plane webhook pair (and corpus `webhook-inline-hmac-tp`), and a cross-tenant delete whose victim
    tenant read the object before and gets 404 after.

## Notes

- The held proof branches (`agents/bh-proof-ddae33d51-10` / `-11`) were not present locally, so the reproducing tests
  were re-authored from the item scenarios. All 9 rejecting unit cases failed on main before the fix.
- `proof-receipt.ts` and `verifyReceipt` have exact size baselines (0 lines of headroom, shrink fails too), so the
  predicates live in `evidence-provenance.ts` and the `verifyReceipt` wiring is line-neutral.
- No new reject codes: every new rejection uses the existing `oracle_disagreement` code.

## R3-05 independent review (claude-opus-5-5)

- First cut: REQUEST_CHANGES. The deletion-tenant and webhook changes are strict narrowings. The first
  `isBoundPeerDenial` was not: it treated any differing principal-credential header as another principal, so a
  persona-less 401 carrying only an unissued `x-api-key` became a peer denial (confirmed on HEAD, rejected on main).
  The same shape with an unissued bearer token already confirmed on main.
- Fix: a peer denial needs distinct, non-anonymous host persona handles on both sides. A matching credential vetoes,
  and a 401 never counts. A raw credential that no persona vouches for is no principal.
- Reviewer bypass pin: `tests/parity/corpus/r305-bh48-disclosure-unattested-api-key-401-peer-fp.json` (confirms on the
  first cut, rejects after the fix). Residual-from-main pin: `r305-bh48-disclosure-unattested-bearer-401-peer-fp.json`
  (confirms on main, rejects after the fix). Unit variants (unissued key at 401/403, unissued bearer, an anonymous-label
  handle, a persona's 401) are in `tests/anon-control-guard-principal-binding.test.ts`.
- The reviewer replayed every proof-receipt-path corpus case on HEAD and main: only the BH48 pins changed verdict.
- Residual (out of scope, ticket a follow-up): `isBoundPeerDenial` ignores ordering, so a peer's 404 recorded after
  the probe's own DELETE of the same object still binds as a peer denial. Webhook request-plane parity may also reject
  a pair whose arms carry different per-request id headers (false-negative only).

## R3-05 independent review, round 2 (claude-opus-5-5)

- Verdict: deletion-tenant and webhook changes re-confirmed as strict narrowings (a `null` `resourceTenant` only removes
  accept paths in `oracle-invariants.ts`). `isBoundPeerDenial` had two residual FP holes, both pre-existing on main
  (the route-family predicate accepted them too), fixed in place:
  - Shared-credential superset: the alias veto compared the whole principal-credential set for equality, so a control
    stamped with another persona but carrying the probe's own bearer plus one extra header (or the probe's session
    cookie among others) passed as a peer. Fix: sharing ANY principal-credential value (cookies split per pair) vetoes.
  - Post-write ordering: a peer's 404 recorded after the probe's own DELETE of the object bound as a peer denial and
    skipped the foreign-disclosure requirement (an owner deleting their own note confirmed `bola`). Fix: a peer
    denial must precede a mutating probe in host transcript order (`isBoundPeerDenial(control, probe, steps)`).
- Pins: `r305-bh48-disclosure-shared-bearer-superset-peer-fp` (Reviewed-by) and
  `r305-bh48-authz-own-delete-post-delete-peer-404-fp`, both confirm on the first-review HEAD and reject after; unit
  variants in `tests/anon-control-guard-principal-binding.test.ts`.
- Residuals (out of scope, follow-up): seq is completion-ordered, so a peer DELETE racing the probe's DELETE can still
  complete first; masked (redacted) live credential values on both sides veto the peer (false-negative only); an
  owner's own DELETE with a PRE-write peer denial on the same object still confirms through
  `assessAuthorizationImpact` (no probe-owns-object check), independent of this guard.
