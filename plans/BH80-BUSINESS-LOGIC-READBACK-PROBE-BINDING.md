# BH80 bug hunt: business-logic readback pair bound to the probe object (audit ID ledger)

- Date: 2026-12-11
- Scope: `oracle-invariants.ts` `assessBusinessLogicImpact` and `findPersistence`, and the shared selector in
  `kernel/invariants/readback-record-binding.ts` (`probeReadbackPair`, `removalReadback`, `actedOnItem`). Both
  files are in the confirmation-kernel manifest, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A persisted-impact witness must read back the probe's own object, by a
  reader whose view shows the change (`0` FP on clean twins).

## Audit IDs

| ID                                   | Surface                                          | Defect                                                                                                                                                                                                                                                                                                  | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------ | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH80-BUSINESS-LOGIC-READBACK-BINDING | `assessBusinessLogicImpact` pair + boundary exit | (FP) The before/after pair came from `boundReadbackPair` over every cited read, with no C-BIND-2A probe-target filter. Two reads of a sibling object, changed by a cited non-probe write, confirmed through the peer-boundary exit. That exit also returned before the `citedWriteConfounds` check ran. | The pair goes through `probeReadbackPair`, the same selector `findPersistence` uses: post-probe reads must bind the probe object (`readBindsProbe`). `citedWriteConfounds` runs before the boundary exit and gates its delta-backed arm (the declared-oracle arm and repeated transitions keep their own checks). Unit pins are in `tests/business-logic-readback-probe-target-binding.test.ts`. The corpus pin is `bh80-business-logic-probe-object-window-cited-write-fp`.                                                                                                                                                                      |
| BH80-BUSINESS-LOGIC-UNRELATED-PAIR   | `assessBusinessLogicImpact` pair selection       | (FN) The first post-probe read that had any same-target baseline won, so an unchanged `/me` pair hid the probe object's real delta.                                                                                                                                                                     | The same `probeReadbackPair`: an unbound read is never a readback candidate. The unit TP is in the same test file.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| BH80-REMOVAL-READBACK-READER-BINDING | `findPersistence` pair + DELETE tombstone        | (FN) The pair and the 404/410 tombstone were chosen without regard to the reader. The BH68 veto is reader-specific and never re-pairs, so a prober's unseen 404 vetoed the owner's later 200-then-404 witness.                                                                                          | `probeReadbackPair` chooses removal readbacks by reader. If the first choice is an unseen-reader removal readback, it is replaced by the first later removal readback whose own reader saw the object, and never by any other read. The BH68 veto still applies to the chosen read, so a later read that still serves the object rejects. The corpus TP is `bh80-authz-delete-unseen-reader-404-then-owner-404-tp`. Unit twins are in the test file.                                                                                                                                                                                              |
| BH80-ACTED-ON-ITEM-BINDING           | `readBindsProbe` acted-on item (C-BIND-2A)       | Routing business logic through the bound selector would have dropped a clean TP that C-BIND-2A did not bind: a path-addressed action (`POST /c/<id>/<action>`) read back on the collection `/c` serving the item's own-id row.                                                                          | `actedOnItem` names the one item an unqueried path-addressed action acts on. The item binds when it serves its own id, and its collection binds through its own-id row (`probeView` narrows to that row). A query- or body-addressed action names no item. The confounder checks (`touchesProbeObject`, `mayChangeProbeObject`) key off the same acted-on target, so they only add vetoes. The host-fact-log `workflow_skip` TP stays confirmed. `bh68-business-logic-peer-denial-same-object-tp` confirmed on main only through the unbound pair (this defect), so its action is now path-addressed (`Verdict-flip:`). Its verdict is unchanged. |

## Notes

- R3-05 review round 1 (claude-opus-5-5) BLOCKED the first acted-on widening, which bound every query value. With
  `POST /c/<action>?id=<victim>&into=<own>`, the prober's own `/c/<own>` became the probe object and a cross-tenant
  authorization claim confirmed. Round 2 BLOCKED the sole-query-parameter repair: the body can still name another
  object (`?id=<own>` with `{source: <victim>}`). The query-addressed arm was dropped entirely; only an unqueried
  path-addressed action names its object. Pins: unit tests in the BH80 test file and
  `r305-bh80-review-authz-query-action-{second-value-own-object,collection-sibling-row}-fp` and
  `r305-bh80-review2-authz-sole-query-own-object-body-names-victim-fp` (corpus). The corpus rejects these at the
  receipt layer, so the unit pins are the ones that flip.
- R3-05 review round 3 confirmed the query/body fix and cleared the path-addressed collection arm. It then BLOCKED a
  re-pair leak: the unseen-reader 404 that `probeReadbackPair` skipped stayed in the returned `bound`. Through it,
  `findPersistence`'s confounder bracket hid an owner access-loss write before the owner's 404, so the authorization
  claim confirmed where main rejects. Post-probe unseen-reader removal readbacks now leave `bound` entirely, because
  they carry no information about the object. Pins: the access-loss unit test in the BH80 test file, and
  `r305-bh80-review3-authz-path-action-collection-sibling-row-fp` for the collection arm.
- R3-05 review round 4 (claude-opus-5-5) APPROVED. Its pin is
  `r305-bh80-review4-authz-delete-unseen-reader-404-then-owner-access-loss-fp` (the round-3 access-loss shape).
- Residual (pre-existing on main, review round 4 "V4b"): a bodiless DELETE tombstone by the owner after the owner's
  own access-loss write (for example leaving the tenant) confirms an authorization claim. Bodiless reads are never
  in `reads`, so no JSON bracket covers the write, and `targetWrite` counts only writes that touch the probe object.
  Main hid this only by accident, through an earlier unseen-reader 404. Without that 404, main confirms it too.
  Follow-up: the `deletedRead` exit should veto a late control write by the tombstone's own reader when no JSON
  bracket exists.
- Residual (pre-existing on main, out of scope): a path-addressed action on the prober's own object whose body names a
  victim object (`POST /c/<own>/merge {from: <victim>}`) still confirms an authorization claim. The kernel trusts the
  claimed `resourceTenant` and does not check who owns the object read back. Ticket a follow-up for that class.
- The sibling-object scenario (the CONFIRMED proof) already rejects through the parity corpus on main
  (`terminal_impact_unproven`, receipt layer). The corpus cannot tell main from the fix there, so its pin lives at
  the `assessBusinessLogicImpact` boundary (unit test).
- The unbound `boundReadbackPair` call left is `baseConfounderFloor`, which is base's any-target veto floor and only
  ever rejects.
- R3-05 review round 5 narrowed the business-logic delta to the probe row (`probePairViews`, the same selection as
  `findPersistence`'s `probeDelta`): a bound collection read diffs only the probe's own-id row. Its pin is
  `r305-bh80-review5-business-logic-collection-sibling-row-fp`.
- R3-05 review round 6 (claude-opus-5-5) found one widening in round 5: the row view's body-token attribution text was
  `JSON.stringify` of the FLATTENED row, so a dotted key path (`ship.addr`) became response text that the raw body
  never carries. A probe that sent the key path as a value then attributed an unrelated change to that field, and the
  boundary exit confirmed where the exact-object readback (and main) reject. The row view's token text is now the
  row's values only. Pins: the review-6 unit test in the BH80 test file and
  `r305-bh80-review6-business-logic-row-key-path-token-fp` (corpus; rejects at the receipt layer on both sides).
