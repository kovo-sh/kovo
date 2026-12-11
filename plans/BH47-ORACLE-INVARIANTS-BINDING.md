# BH47 bug hunt: oracle-invariants impact checks bind readbacks and controls (audit ID ledger)

- Date: 2026-12-11
- Scope: six impact assessors in `src/server/oracle-invariants.ts` (`findPersistence`, `assessBusinessLogicImpact`,
  `assessMassAssignmentImpact`, `findVerifiedRepeatedTransition` / `sameMutatingRequest`,
  `verifyRepeatedTransitionControl`, `assessMfaBypass`) and one new kernel sibling,
  `src/server/kernel/invariants/impact-step-binding.ts`. That sibling is the single binding path for these
  assessors: `sameImpactTarget` (exact request target plus the decoded protocol operation via `protocolOperationsAgree`),
  `sameImpactPrincipal` (actor handle plus principal-credential header multiset), `isAdmissibleReadback`,
  `boundReadbackPair` and `someRecordCarries`. `normalizedReadTarget` / `sameReadTarget` moved there unchanged, apart
  from an empty target no longer matching another empty target. Confirmation-kernel bytes change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A readback, control or witness that is not bound to the claim's object,
  principal and operation is not evidence (`0` FP on clean twins, which still confirm).

## Audit IDs

| ID                             | Surface                                                  | Defect (false positive)                                                                                                                                                                                                                   | Guard                                                                                                                                                                                                                                                                                  |
| ------------------------------ | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH47-ORACLE-INVARIANTS-BINDING | `findPersistence` (authorization, CSRF, mass assignment) | The post-mutation read accepted any 404/410, or any status on the control arm, for every verb. A no-op PATCH followed by a 404 JSON error envelope diffed the record against the envelope and reported every field as a persisted change. | `boundReadbackPair` + `isAdmissibleReadback`: a readback is a 2xx read; a 404/410 counts only after a DELETE. Pins: unit `tests/oracle-invariants-impact-binding.test.ts`, corpus `bh47-authz-patch-noop-404-envelope-readback-fp`.                                                    |
| BH47-ORACLE-INVARIANTS-BINDING | `assessBusinessLogicImpact` before/after reads           | `beforeRead` / `afterRead` were picked by position only, so an object read before and a list read after "changed".                                                                                                                        | The same `boundReadbackPair`: the baseline is a pre-probe 2xx read of the same target and operation. Only a read addressing an id the create probe returned may diff against any baseline (the object did not exist before). Unit pin plus a clean twin.                               |
| BH47-ORACLE-INVARIANTS-BINDING | `assessMassAssignmentImpact` create-time branch          | Any later read by another handle whose body contained any 8+ char request value confirmed. Nothing bound it to the protected field's supplied value or to the created record, and there was no baseline.                                  | `someRecordCarries`: one record in another actor's 2xx read must carry a probe marker AND every supplied protected value as direct scalar entries. The marker must be absent from every pre-probe response. Unit pin plus a clean twin (the feed row carries the supplied `owner_id`). |
| BH47-ORACLE-INVARIANTS-BINDING | `findVerifiedRepeatedTransition` (`sameMutatingRequest`) | Identical requests by two principals (control B, then probe A) counted as one repeated double effect.                                                                                                                                     | `sameMutatingRequest` requires `sameImpactPrincipal`. Pins: unit, corpus `bh47-repeated-transition-cross-principal-fp`.                                                                                                                                                                |
| BH47-ORACLE-INVARIANTS-BINDING | `verifyRepeatedTransitionControl` refusal control        | The control only needed `relatedRoute` (an ancestor resource) and the same method. On GraphQL / JSON-RPC every operation shares the path and the key signature.                                                                           | `sameImpactTarget(control, first)`: the exact target and the decoded operation. Pins: unit (REST parent route and GraphQL `freezeWallet`), corpus `bh47-repeated-transition-parent-route-refusal-fp`.                                                                                  |
| BH47-ORACLE-INVARIANTS-BINDING | `assessMfaBypass`                                        | Enrollment came from any persona's read. The challenge actor was unchecked. pre/post only had to share a `routeFamily` (two report ids), and post did not have to follow the challenge.                                                   | Enrollment must come from the pre actor's own non-probe read. The challenge actor must be the pre actor. post must follow the challenge and `sameImpactTarget(post, pre)`. Unit pins (one per gap) plus a clean twin.                                                                  |

## Notes

- Held proof branches `agents/bh-proof-ddae33d51-2{0..5}` were not present in this clone. The pins were re-authored
  from the item scenarios in `tests/oracle-invariants-impact-binding.test.ts`. All 10 rejecting pins confirmed on main
  (and all 6 clean twins passed) before the fix.
- Fixture edits: in `tests/suite-v6-auth-paging-and-verify.test.ts`, the mass-assignment unit's steps carried no
  route, and two target-less reads are no longer the same object, so the fixture now names a route. The verdict is
  unchanged (still satisfied).
- R3-05 independent review (`claude-opus-5-5`, fresh session) found the same failure class still open at five sites
  (all also confirmed on base, so none came from this diff). All are closed in the same change, with unit pins in
  `tests/oracle-invariants-impact-binding.test.ts` (`R3-05 review` block) that fail on base:
  - `findPersistence` / business logic, create exception: `isCreateShapedProbe` admits action POSTs (`/cancel`,
    `/refund`). Both sites now share `readsCreatedObject`. A readback may diff against any baseline only when it
    addresses a FRESH id the create returned: an id that is not on the probe path and is absent from every pre-probe
    request target and response.
  - GraphQL / JSON-RPC: one path plus one operation key still hides different objects (inline literals or variables).
    For non-REST transports, `sameImpactTarget` also requires an identical canonical payload. This covers both the
    readback pair and the refusal control.
  - MFA: a challenge is now required. The account must be a persona (non-null handle). Enrollment, challenge and post
    must be `sameImpactPrincipal` with pre, and every post credential atom must be one pre held or one the challenge
    response issued (`credentialsHeldOrMinted`), so a swapped-in session never crosses the gate.
  - Mass-assignment create: the reader must be in a known tenant disjoint from the caller's, and no supplied protected
    value may be the caller's own tenant or handle.
  - The principal is the host persona handle, so session cookies may rotate (reviewer FN concern). A handle-less actor
    is a principal only by a non-empty, identical credential header set, so two anonymous credential-less steps are
    never one principal.
  - Reviewer bypass-variant corpus pin: `r305-bh47-review-authz-put-control-arm-403-envelope-readback-fp`.
- Second independent R3-05 review (`claude-opus-5-5`, fresh session): `credentialsHeldOrMinted` was vacuously true for an
  MFA post read that presents no principal credential, so an anonymous read of a public page (denied to the half-signed-in
  session by its middleware) confirmed an MFA bypass even after a refused code check. The post read must now present at
  least one credential atom. Pins: unit (`R3-05 review: a post read presenting no credential ...`) and corpus
  `r305-bh47-review-mfa-credentialless-post-public-read-fp` (confirmed on the prior head, rejects now).
- Third independent R3-05 review (`claude-opus-5-5`, fresh session): `credentialsHeldOrMinted` only required one
  presented atom, so a post read that dropped the session cookie but kept an ancillary cookie the pre read also held was
  an anonymous public read that still confirmed. The post read must now present every credential name the pre read
  presented (a cookie name or credential header); a rotated session keeps its name and carries a value the challenge
  issued. Pins: unit (`R3-05 review: a post read keeping only a held ancillary cookie ...` plus a rotated-session clean
  twin) and corpus `r305-bh47-review3-mfa-dropped-session-held-ancillary-cookie-fp` (confirmed on the prior head, rejects
  now). Recall trade-off (accepted, fail-closed): a grant that rotates the session under a different cookie name no
  longer confirms.
- Residual (reviewer note, pre-existing, not widened): `boundReadbackPair` binds the readback to its baseline, not to the
  probe's own target, so a readback of a different object that changed for another reason between the two reads still
  diffs. Binding it to the probe target needs a sub-resource rule (`POST /orders/5/items` then `GET /orders/5`).
- Residual (accepted, documented): a cross-tenant public feed that serves a caller-created record carrying the
  caller's own non-tenant owner id still satisfies the create-time branch. Telling an own principal id from a
  foreign one needs host persona identity values, which are not on `ImpactStep`.
- Recall trade-off (accepted): a business-logic proof whose before/after reads hit different targets now has no delta.
  The agent re-reads the same object instead.
