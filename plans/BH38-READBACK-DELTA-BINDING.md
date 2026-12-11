# BH38 bug hunt: post-mutation readbacks need a bound, bracketed delta (audit ID ledger)

- Date: 2026-12-10
- Scope: a shared readback-persistence predicate `isBoundReadbackDelta` (`kernel/invariants/crypto-forgery.ts`, next to
  `hasBracketingBaselineDelta` / `isReadbackBoundToTarget`), and its callers in `v8-oracle-hydrate.ts`: the
  `batch_partial_authz` hydrator (`foreignMutationPersisted`) and the cryptographic-replay hydrator
  (`mutationPersisted`, which already had the same checks inline and now calls the shared predicate). Confirmation-kernel
  bytes change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A readback that still contains a record is not proof that a mutation
  persisted (`0` FP on clean twins).

## Audit IDs

| ID                          | Surface                                                                                    | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| --------------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH38-READBACK-DELTA-BINDING | `hydrateDualTenant` `batch_partial_authz` -> `evaluateAccessDifferential` `persistedDelta` | `foreignMutationPersisted` was true whenever any cited 2xx non-stub readback contained the foreign record id. Nothing checked chronology, binding to the batch, a mutating batch, or any delta. A secure batch that silently drops the foreign id, followed by a victim readback of the unchanged foreign record, confirmed `batch_partial_authorization_bypass_confirmed`. | `foreignMutationPersisted` now requires a mutating batch (`!stepReadsState`), a non-stub readback, and `isBoundReadbackDelta(readback, batch, entries, foreignSlice)`: a strictly later (timestamp, then host `seq` on ties) 2xx read, bound to the batch (`isReadbackBoundToTarget`), whose foreign-record slice (`findNonErrorBatchRecord` -> `readbackStateFingerprint`) differs from every pre-batch same-origin/route/method/actor baseline, with at least one baseline present. An absent baseline is no delta (fail closed). Because the delta is measured on the foreign slice, an own-record change in a list readback no longer masks an unchanged foreign record. `preProbeBaselineFingerprints` / `hasBracketingBaselineDelta` take an optional slice fingerprint (default: whole body, behaviour unchanged). The crypto `mutationPersisted` hydrator's inline copy of the same checks was deleted in favour of the shared predicate. Pins in `tests/dual-tenant-batch-readback-persistence.test.ts`: four rejecting cases (no baseline, identical baseline, own-slice-only delta in a list readback, readback before the batch) confirm on main and reject after the fix. The clean twin (bracketed foreign-record delta to the batch-written value) confirms on both. |

## Notes

- Parity corpus composite cases cannot reach this path: the corpus harness's single-hop composite rejects
  `dual_tenant_abac` with `multi_hop_causal_chain_required` before the oracle runs, and its two-hop form needs a minted
  capability chain. Like the existing batch FP cases, this means the pins live at the oracle boundary
  (`defaultTerminalOracleRegistry.evaluate` + `hydrateV8OracleInput`).
- Deferred, not refuted (item 2, `state-witness.ts:selectVerifiedPostMutationReadback:absent-baseline-treated-as-delta`):
  requiring `isBoundReadbackDelta` for every candidate, or only for re-reads of the terminal's own resource, flips 4
  pinned TPs. They are `tests/v9-formal-microkernel.test.ts` R3-05 #34 ("exact-resource 2xx anchor still witnesses its
  readback"), `tests/kernel-anon-root-missing-auth.test.ts`, `tests/kernel-fp-guard.test.ts` (business_logic
  post-mutation readback), and `tests/v8-kernel-stale-privilege-use.test.ts`. Each uses an ack-like terminal and an
  unbaselined re-read. Without a baseline, the evidence that separates them from a queued-then-rejected mutation is
  write reflection (`readbackReflectsNewAttackerWrite`). That helper is private to `victim-setup-idor.ts` (BH39 lease)
  and is key-name based. Follow-up: once BH39 exports a framework-agnostic write-reflection predicate, compose it into
  `isBoundReadbackDelta` as the no-baseline arm and route `selectVerifiedPostMutationReadback` through it.
- Resume (pre-merge diff review, 2 P0s): the own-record-link guard in `batchRecordSliceFp` took its "other batch ids"
  from agent-supplied `requestedIds`, which the hydrator cut at 32 entries and filtered below `MIN_TOKEN_LEN`, and an
  absent list fell back to `[]`. Any of the three turned the guard off. The id set now comes from the batch's own wire
  request (`wireBatchIds`: the union of every JSON list, record list, id-keyed map or query multi-value that carries
  the foreign id). It fails closed (no slice, no delta) when the foreign id sits in no list, a list member is not a
  scalar id, or the own record id is not listed. Ids match as whole scalars, so there is no length floor, and there is
  no entry cap; the invented 32-entry `requestedIds` cap is deleted. Pins (FP side, each confirms on the pre-resume
  branch): `bh38r-batch-own-link-33rd-id-fp`, `bh38r-batch-own-link-unlisted-id-fp`,
  `bh38r-batch-own-link-short-id-fp`; unit pins in `tests/dual-tenant-batch-readback-persistence.test.ts`. A fully
  omitted `requestedIds` already rejects at the oracle (`batch_missing_own_and_foreign_ids`); the guard no longer
  reads it. Independent R3-05 re-review found two more own-link shapes that the id set alone cannot see: an id-keyed
  readback map (the linking record's id is only its map key, outside the slice) and a linking record listed in a
  sibling wire list. The slice is now also null when the foreign id occurs anywhere in the readback outside the
  located slice (values and object keys, uncapped whole-tree count), and the other-id scan counts object keys too.
  Reviewer pins: `bh38r-review-batch-own-link-map-key-fp`, `bh38r-review-batch-own-link-sibling-list-fp`. A second
  re-review showed exclusion alone cannot work when the clean app filters the foreign record out of the readback (the
  linking own record is then the only place the foreign id occurs). A third re-review showed structural container
  parity (records sharing a key) and any-segment path addressing are both foolable by link records. Without a key-name
  wordlist a body cannot distinguish an identity key from a link key, so the slice is now positively identified only by
  host-recorded addressing (`addressesBatchRecord`): the readback path ends in the foreign id directly under the batch's
  collection (the batch path or its parent), and the foreign id occurs exactly once in that readback. Pins:
  `bh38r-review2-batch-own-link-{map-key,cascade}-foreign-filtered-fp`,
  `bh38r-review3-batch-own-link-{sibling-link-foreign-filtered,path-addressed}-fp`. Accepted FN: list, map and
  sub-resource readbacks (and single-record reads with an embedded back-reference) yield no delta; the agent issues a
  single-record readback instead. A fourth re-review showed an embedded sub-record (a read-time summary of a linking
  own record, named by a secondary handle) inside the addressed foreign record changing with the batch. The slice
  fingerprint now covers only the record's top-level scalar members, so nested changes are not a foreign delta (fail
  closed). Pins: `bh38r-review4-batch-own-link-embedded-{name,id}-backref-fp`. A fifth re-review showed a derived
  top-level field (a count of consuming records) changing as a side effect of the own-record write. The slice state is
  now write reflection only (`wirePairs`): the record's top-level members whose key and value the batch wire request
  wrote, so only the batch's own write landing on the foreign record is a delta. Pins:
  `bh38r-review5-batch-own-link-derived-{top-scalar,nested-aggregate}-fp`. A sixth re-review showed the located
  record could be an embedded summary carrying the foreign id when the addressed record does not echo its own id; the
  slice must now be the readback's root record or its sole wrapped member. Pins:
  `bh38r-review6-batch-own-link-embedded-fk-no-self-id-fp`, `bh38r-review6-batch-same-value-own-only-write-reflection-fp`.
  Accepted FN: a detail read that does not echo the foreign id at its root. Accepted FN: a foreign write whose response
  key differs from the request key. Residuals: an app that serves a different record at the foreign record's own URL,
  and a side effect that moves a foreign field away from exactly the batch-written value.
- Resume review rounds 7-8: the write-reflection filter now needs a scalar member value, which closes a literal
  `"null"` string collision with non-scalar members (`bh38r-review7-batch-null-token-nonscalar-reflection-fp`,
  `bh38r-review7-batch-sole-wrapper-nested-link-summary-fp`, `bh38r-review8-batch-setup-request-echo-derived-count-fp`).
  OPEN (round 8, not signed off): write reflection cannot tell an applied batch member from one the clean app ignores.
  An agent-synthesized batch that also carries an ignored member equal to the post value of a foreign top-level
  scalar that changes for unrelated reasons (a derived count, a read counter, an async lifecycle state) still
  confirms. Closing it needs applied-write evidence, e.g. a bracketed same-pair delta on the own record's
  single-record readback. That is new oracle-input plumbing (hydrator, SDK and prompt contract), or else a human
  sign-off as a residual.
- Independent R3-05 review round 9: a secure batch plus the foreign tenant's own legitimate write of the same member
  value between the baseline and the readback confirmed (the delta was real but not the batch's). `isBoundReadbackDelta`
  now also requires the target to be the sole 2xx write bound to the readback (`isReadbackBoundToTarget`) from the last
  pre-target baseline through the readback; a write with no finite timestamp counts (fail closed). Pin:
  `bh38r-review9-batch-intervening-victim-write-fp` (confirms on the round-8 kernel, rejects now) plus a unit pin in
  `tests/dual-tenant-batch-readback-persistence.test.ts`. The round-8 OPEN residual (an unobserved, non-transcript
  change to exactly an ignored batch-written value) is unchanged and still needs human sign-off or applied-write
  evidence.
- Independent R3-05 review round 10: route binding cannot see an alias-route write (a GraphQL mutation, another API
  version, a body-addressed update endpoint) whose response carries no top-level id, so the round-9 window scan
  skipped the foreign tenant's own same-value write and the secure batch still confirmed. The sole-writer window
  now also treats every 2xx write by an actor other than the target's actor as the delta's owner. An unknown target
  actor counts the same way (fail closed). Same-actor unbound writes still pass, so the own-record clean twin
  confirms. Pin: `bh38r-review10-batch-alias-route-victim-write-fp` (confirms on the round-9 kernel, rejects now)
  plus a unit pin in `tests/dual-tenant-batch-readback-persistence.test.ts`. Accepted FN: any unrelated write by
  another persona inside the window. Residual: a same-actor alias write landing on the foreign record is itself a
  cross-tenant write, so it is not a clean-twin case.
- Independent R3-05 review round 11: the sole-writer window still dropped every non-2xx write, so the foreign
  tenant's own form update answered by a 303 post/redirect/get (or a 5xx after commit) was skipped and the secure
  batch was credited with its delta. A write by another (or unknown) actor inside the window now owns the delta at
  any status; same-actor writes still need a 2xx route-bound exchange, so the attacker's own denied control never
  blocks a true positive. Pin: `bh38r-review11-batch-redirect-status-victim-write-fp` (confirms on the round-10
  kernel, rejects now) plus a unit pin in `tests/dual-tenant-batch-readback-persistence.test.ts`. Accepted FN: a
  denied write by another persona inside the window. Residual: another actor's state change through a safe method
  (a side-effecting GET) is still not counted as a writer.
