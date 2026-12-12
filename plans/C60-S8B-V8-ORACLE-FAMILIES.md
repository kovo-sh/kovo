# C60 S8b: `v8-oracle-families.ts` onto EvidenceView

Fixes: `C60-S8B-V8-ORACLE-FAMILIES`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1d adapters `C60-S1D-EVIDENCE-VIEW-ADAPTERS`,
S8a seal boundary `C60-S8A-HOST-FACT-SEAL-BOUNDARY`, following S9 `C60-S9-COMPOSITE-MONOLITHS` and S10
`C60-S10-PROOF-RECEIPT-INVARIANTS`). Wave 2 priority hotspot: `src/server/v8-oracle-families.ts` (12 firewall findings).

## Landed

| ID        | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C60-S8b-1 | `v8-oracle-families.ts` leaves `scripts/evidence-view-pending.json` (0 firewall findings). `isChronoBefore` (raw `seq` + wall clock) is deleted; every chronology site orders through `hostBefore`, one legacy host-window view sealed by the S1d `hydratable_entries` adapter. `compareChronoAsc` keeps its export and breaks clock ties through the same view.                                                                                      |
| C60-S8b-2 | n6 (`isPreCreationNonexistenceControl`): a creation or sighting counts only when it provably completed before the 404 control. A creation sent first but completed after it (a straddle), an equal completion rank, or a mixed pair (one side unsequenced) leaves the control pre-creation.                                                                                                                                                           |
| C60-S8b-3 | n7 (`evaluateTemporalRevocation`): host-signed records seal their host clock stamp as their rank. Baseline, revocation and primary check must be strictly ordered (`view.placeIn`), and so must revocation and secondary success. A tie (straddle) or a stamp the seal rejects fails closed.                                                                                                                                                          |
| C60-S8b-4 | promoted `:2817` (temporal principal link): an unkeyed revocation (no `entityId`) skipped the `revMatches` link and bound to the primary only by a non-strict clock. It now binds only by lying strictly inside the (baseline, primary) host window. Wire credential continuity stays with the composite stale-privilege guard (Rule B, `credential_regenerated_after_revocation`): an oracle copy would be a dual path and its pins fix that reason. |
| C60-S8b-5 | n4 (`evaluateDualCacheBleed`): a denied control or bled read recorded for another actor, or a bled read whose wire credential contradicts the denied control's (`view.bind(…, ['principal'])`), rejects `actor_record_mismatch`. The prime may run on the account's other-tenant session (C-BIND-2B twin). An unobserved credential plane never vetoes (registry `bindEvidence` still binds arms).                                                    |
| C60-S8b-6 | promoted `:3014` (`ineligible_discount`): an absent `finalTotalPaid` no longer skips the reflected-discount check (absent evidence never credits). A complete raw-wire final readback that provably lacks the claimed total (`view.walkPayload` → `absent`) contradicts it.                                                                                                                                                                           |
| C60-S8b-7 | Raw request fields: `reqOf` reads the record body through the view's `rawBodyText`. `writtenText`, `mintedSession` and `resolveEntityLessReadStateTransition` read it through the shared recorded-body primitive `stepRequestBody`, the one S9 names. An unreadable write body proves nothing unwritten, and a body that is not JSON never shows a key.                                                                                               |
| C60-S8b-8 | Size allowance: the file stays under its `scripts/size-baseline.json` ceiling (3348 -> 3342) through behaviour-preserving compaction only: multi-line guards split into sequential early returns over the same pure predicates, and grouped destructuring.                                                                                                                                                                                            |

### Order semantics (`hostBefore`)

- Two sequenced entries compare only through `view.order()`. Their host clocks must both be present, and a clock that
  contradicts the order never credits.
- Two wholly unsequenced entries keep a strictly earlier host clock. A mixed pair, or a transcript the seal rejects
  (a malformed `seq`), never orders.
- The new rule is stricter than `isChronoBefore` in exactly two cases: a completion order the clock inverts, and an equal
  completion rank. Both read as unordered.

## Guards

- `tests/kernel-c60-s8b-v8-oracle-families.test.ts` (< 1s): covers n6 (straddle, tie, mixed), the `compareChronoAsc` tie
  order, n7 (primary tie, non-integer stamp), `:2817` (revocation tied with the baseline), n4 (another actor, another
  wire credential) and `:3014` (absent total, readback without it). Every FP case confirmed (or credited) on `main`, and
  each has a clean twin.
- `tests/parity/corpus/r305-c60-s8b-v8-families-order-and-principal-fp.json` + pin signature
  (`terminal_impact/v8_oracle_economic_conservation`): the `:3014` chain through hydration. It confirmed on `main`; the
  twin readback carrying `total: 20` confirms.

## Residuals

- The corpus harness stamps `seq` and the clock from array order, so it cannot express the n6 / n7 straddles. Those pins
  stay inline (as in S8a).
- `HostSignedRecord` carries one host clock stamp (start time), so a record-level straddle is only visible as a tie.
  Sent/done stamps on hydrated records need `v8-oracle-hydrate.ts` (out of lease).
- S8a residual (side-channel OOB / trace / poll records of a rebuilt log) is in the registry / host-fact-log lease, not here.
