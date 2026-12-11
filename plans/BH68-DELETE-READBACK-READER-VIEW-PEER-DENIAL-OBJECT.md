# BH68 bug hunt: delete readbacks need the reader's prior 2xx view; peer denials bind the object (audit ID ledger)

- Date: 2026-12-11
- Scope: `findPersistence` and `assessBusinessLogicImpact` in `src/server/oracle-invariants.ts`, plus a new shared
  readback binder `notFoundReadbackSeen` in `src/server/kernel/invariants/readback-record-binding.ts`. R3-05 kernel
  lane.
- Framing: defensive verification-kernel QA. A not-found readback is evidence of removal only for a reader who could
  see the object before. A peer refusal is a boundary only for the probe's own object and operation (`0` FP on clean
  twins).

## Audit IDs

| ID   | Surface                                                     | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---- | ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH68 | `findPersistence` readback pair and `deletedRead` tombstone | After a DELETE probe, any 404/410 readback counted as removal. `boundReadbackPair` paired the prober's own tenant-scoped 404 with the victim's earlier 2xx read (`sameImpactTarget` never compares actors), so the record-versus-envelope diff persisted. `deletedRead` did the same with a bodiless 404, and with no exact-target baseline it paired any unrelated pre-probe 2xx read with a 404 on an object nobody had seen. `crossTenant` then confirmed a cross-tenant delete while the victim's record still existed. | `notFoundReadbackSeen` (one binder, used by both `findPersistence` exits and by `assessBusinessLogicImpact`'s readback pair): a post-probe removal readback (a 404/410, or after a DELETE a 2xx that does not serve the object, such as `{"order":null}`) is admissible only when the same reader's (`sameImpactPrincipal`) LAST pre-probe exchange on the same target and operation (`sameImpactTarget`), resolved in the full host transcript (`allTranscriptSteps`, cited or not), was a 2xx view serving the object (a record, at most two keys deep, whose `id` / `_id` / `uuid` equals the target's addressed key, its decoded last path segment; its own-id row on a collection read), and no 2xx serving the object by anyone after the probe contradicts it. A reader who already got 404, or only an empty / error / other-object 2xx, before the probe saw no object. Pins: `tests/oracle-invariants-delete-readback-principal.test.ts` (JSON and bodiless 404, probe and control arms, owner re-reads 200 afterwards, no exact-target baseline; clean twins: the owner who saw the record reads 404, the prober who saw it reads 404) and parity corpus `bh68-authz-delete-prober-own-404-readback-fp`. |
| BH68 | `assessBusinessLogicImpact` peer denial (`boundary`)        | The boundary peer denial compared only the query-stripped route (`sameRoute`) and the body. It ignored the method and the query-addressed object, and `isUnprovenEntityControl` also strips the query. A same-tenant, same-role peer's object-level 403 on another order (`POST /confirm?id=o9`) labelled a member's legitimate confirm of their own order (`?id=o1`) a boundary crossing.                                                                                                                                  | The denial binds the probe through the shared `sameImpactTarget` (method, exact path and query, decoded operation, arguments and payload), as `assessBoundaryForClass` does, and the denied control must be another principal (`!sameImpactPrincipal`: the prober's own earlier refusal of the identical request is no peer boundary). This replaces the `sameRoute` + `sameRequestBody` + `isUnprovenEntityControl` dual check in this caller. Pins: the peer-denial cases in `tests/oracle-invariants-delete-readback-principal.test.ts` (other query-addressed object, other method, the prober's own refusal; clean twin: the identical refused request still yields a boundary) and parity corpus `bh68-business-logic-peer-denial-other-query-object-fp` (twin `bh68-business-logic-peer-denial-same-object-tp`).                                                                                                                                                                                                                                                                                                                                                                                             |

## Notes

- Both FP corpus pins confirm on main (`claims/-`) and reject after the fix (`claims/boundary+impact` and
  `claims/impact+terminal_impact_unproven`).
- Both items reproduced through the real entry points. The held proof branch was not reachable from this worktree,
  so the failing tests were rebuilt from the audit scenarios.
- Residual (out of scope, pre-existing on main): `assessAuthorizationImpact` confirms an owner deleting its OWN object
  with no peer control at all, because the removed record's `tenant_id` counts as a changed protected field. The
  kernel mutation fuzzer (`principal_isolation_collapsed`) surfaced it on a delete clean-twin corpus case, so that twin
  stays a unit test (`tests/oracle-invariants-delete-readback-principal.test.ts`) rather than a corpus TP. Ticket a
  follow-up: a deletion delta should not count as a protected-field write.
- R3-05 review pins (independent `claude-opus-5-5` review): `r305-bh68-review-delete-readback-owner-404-predates-probe-fp`
  (the reader already got 404 before the probe), `r305-bh68-review-delete-readback-prober-null-view-fp`,
  `r305-bh68-review-delete-readback-prober-saw-other-object-fp` and
  `r305-bh68-review-business-logic-self-denial-same-object-fp` (the prober's own earlier refusal). Each confirms on main.
- R3-05 review round 2 pins (each confirms on main): `r305-bh68-review2-delete-readback-owner-query-view-fp`,
  `r305-bh68-review2-delete-readback-prober-last-view-404-fp`,
  `r305-bh68-review2-delete-tombstone-owner-bodiless-404-predates-probe-fp`,
  `r305-bh68-review2-delete-readback-prober-data-null-view-fp`,
  `r305-bh68-review2-delete-readback-prober-envelope-view-first-fp`,
  `r305-bh68-review2-delete-readback-owner-410-then-200-fp`,
  `r305-bh68-review2-delete-readback-shared-view-owner-still-200-fp` and
  `r305-bh68-review2-delete-readback-uncited-pre-probe-404-fp` (the contradicting pre-probe 404 left uncited).
- Residual (pre-existing on main, out of scope): a peer 403 that differs only by a CSRF header, or a different persona
  handle presenting the same bearer credential, still counts as a business-logic peer denial (see the RBAC CSRF-header
  gap). Recall costs that fail closed (never an FP): a prior view whose record lacks an `id` / `_id` / `uuid` key equal to the addressed key (a slug or `order_id` route), sits more than two keys deep, came only from a collection listing before an item readback, or is addressed only by a query value (`?id=`), since a query value cannot be told apart from a stray one without a wordlist. A 2xx error object that echoes the addressed id as its own `id` still counts as a view, and an uncited control DELETE after the probe is not a confounder (`isControlWrite` scans cited steps): both pre-existing, ticket follow-ups.
- R3-05 review round 3 pins (each confirms on main): `r305-bh68-review3-delete-readback-prober-parent-envelope-view-fp`,
  `r305-bh68-review3-delete-readback-prober-collection-name-id-view-fp`,
  `r305-bh68-review3-delete-readback-prober-numeric-parent-id-view-fp`,
  `r305-bh68-review3-delete-readback-prober-stray-query-id-view-fp`,
  `r305-bh68-review3-delete-readback-prober-error-array-echo-view-fp` and
  `r305-bh68-review3-delete-readback-owner-200-between-probe-and-404-fp`.
- R3-05 review round 4 pins (each confirms on main): `r305-bh68-review4-delete-readback-prober-200-null-view-after-fp`,
  `r305-bh68-review4-delete-readback-prober-200-error-envelope-after-fp` and
  `r305-bh68-review4-delete-tombstone-owner-trailing-slash-404-fp`. Advisory residuals (pre-existing binders):
  `sameImpactTarget` / `sameImpactPrincipal` ignore tenant-selector headers, and the post-probe contradiction check binds
  the exact target only (a later `?include=` read serving the record does not contradict).
- R3-05 review round 5: dropping a removal readback let `boundReadbackPair` fall through to a later owner read paired
  with the prober's pre-probe null view (a new FP that main rejected). Superseded in round 6 by the veto design below. Pins (each confirms on main):
  `r305-bh68-review5-delete-collection-readback-prober-scoped-list-fp` and
  `r305-bh68-review5-delete-readback-prober-null-view-404-owner-still-200-fp`. Advisory residuals (confirm on main
  too): a cross-table id collision with the last segment (`{"viewer":{"id":7}}` on `/orders/7`) counts as a view, and a
  post-DELETE 2xx echoing the id or a partial view is not a removal readback and still pairs across readers through
  the pre-existing reader-blind pair. Recall cost: a business-logic DELETE whose readback is an id-less singleton
  (`/api/cart`).
- R3-05 review round 6: a differential sweep found further fall-through FPs (main rejects, the filter confirms): any
  pre-pair filter lets `boundReadbackPair` re-pair a surviving read with another baseline. Design change: BH68 is now a
  VETO over the pair, tombstone and business-logic readback that main already chooses (`unseenRemovalReadback`), never
  a filter, so it can only reject. The reviewer's 90,000-case sweep (60,000 authz, 30,000 business-logic) then shows 0
  cases where the final code confirms and main rejects. Recall cost: when the chosen after read is another reader's
  removal readback, a witnessed removal readback elsewhere in the transcript is not consulted (fail closed). Pin:
  `r305-bh68-review6-delete-readback-third-tenant-refused-then-410-fp`; unit guards for the round 5 / 6 fall-through
  shapes (both reject on main too) live in `tests/oracle-invariants-delete-readback-principal.test.ts`.
- R3-05 final review (rounds 7-8, independent `claude-opus-5-5`): APPROVE. The veto is reject-only at all three
  `findPersistence` callers and at the business-logic readback pair, and `sameImpactTarget` implies the old `sameRoute`
  (it adds method, exact path, query and decoded arguments). One new accept, judged sound: a peer denial whose JSON body
  carries the same keys in another order now binds (the shared binder sorts keys). Pins (each confirms on main):
  `r305-bh68-review7-delete-readback-prober-200-other-object-after-fp` and
  `r305-bh68-review8-business-logic-delete-outsider-404-readback-fp` (the business-logic veto). Advisory residuals
  (pre-existing): a peer 403 caused by a non-principal request difference (CSRF header, raw-body signature) still counts
  as a peer denial.
- R3-05 review round 9 (independent `claude-opus-5-5`): APPROVE, no kernel change. The veto rejects at all callers
  (`findPersistence` returns `persisted: false`, the business-logic pair drops `delta`), and the peer-denial
  `sameImpactTarget` binder includes the route template through `exactResourceKey`, so it also covers the old
  `sameRoute` + `isUnprovenEntityControl` checks. Pin (confirms on main): `r305-bh68-review9-business-logic-delete-peer-404-predates-probe-fp`
  (business-logic veto: the reader already got 404 before the probe, and that read is left uncited). Advisory residuals
  (pre-existing, confirm on main too): a reader whose prior view was a different record under the same id (tenant-scoped
  id namespaces), and a reader who loses access between the view and the readback (membership revoked), still witness a
  removal; a peer denial addressed by a non-protocol request header (`x-account-id`) is not told apart from the probe's.
- R3-05 review round 10 (independent `claude-opus-5-5`): APPROVE, no kernel change. Both readback vetoes only
  reject. The peer-denial `sameImpactTarget` binder is stricter than the old `sameRoute` + `sameRequestBody` +
  `isUnprovenEntityControl` checks (it adds method, exact query and decoded arguments). A trailing-slash peer refusal
  still rejects on both main and this branch. Pin (rejects on main and here, a near-miss for the dropped
  `sameRequestBody`): `r305-bh68-review10-business-logic-peer-denial-other-body-fp`. That case is a peer refused on the
  probe's exact object with a different body.
