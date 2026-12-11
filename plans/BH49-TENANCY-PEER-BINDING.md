# BH49 bug hunt: tenancy canary readback and peer control bound to the target (audit ID ledger)

- Date: 2026-12-11
- Scope: the `tenancy_canary` write/delete afterRead binding (`oracles/tenancy-canary.ts` `canaryCore` via the new
  module-level `isReadbackOfAnchor`), and the same-tenant peer-isolation baseline (`oracles/tenancy-peer-unauth.ts`
  `assessPeerIsolation`). Confirmation-kernel bytes change, so the R3-05 lane applies (`Fixes: BH49-TENANCY-PEER-BINDING`).
- Framing: defensive verification-kernel QA. A readback or negative control only counts when it is bound to the claim's
  own object and request plane (`0` FP on clean twins).
- Shared primitives reused (no local ad hoc checks): BH39 `requestPlaneParityGap` (query plus non-transport headers in both
  directions, `x-kovo-*` excluded), `hasQueryConflict`, `hasRangeHdr` (as in the secondary-FK readbacks),
  `sameConcreteTarget`, and the concrete-parent rule `assessUnauthPrivateWitness` already applied. One authoritative
  binding, `sameRequestPlane` (`tenancy-peer-unauth.ts`), serves both the afterRead vs before-read check and the peer
  baseline vs probe check: same origin and Host, no duplicate or conflicting query key, and `requestPlaneParityGap` over
  the RAW wire headers. One module-level `objPath` / `concreteParent` pair is shared by the peer and CWE-306 witnesses.

## Audit IDs

| ID                                                                                                 | Surface                                                   | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/kernel/oracles/tenancy-canary.ts:canaryCore:readback-not-bound-to-request`             | `canaryCore` write/delete afterRead                       | The afterRead was bound to the victim before-read only by persona plus `sameConcreteTarget`, which ignores headers for REST. There was no request-header parity and no Range check. `victimCanaryDeleted` then read a 404 or a canary-less 2xx as deletion. Scenario: the before-read carries a tenant-context selector header and returns the canary, the attacker DELETE is a scoped no-op 200/204, and the afterRead uses the same persona and path with a different or missing selector, gets 404, and confirms a cross-tenant delete that never happened. | `isReadbackOfAnchor` requires `sameConcreteTarget`, no `requestPlaneParityGap` (query and non-transport header multiset equal in both directions), no Range header on the afterRead, and equal request bodies. Otherwise it rejects with the existing `readback_operation_mismatch` (already classified in `refuted-reject-codes.ts`). Pins: corpus `bh49-fp-tenancy-delete-readback-selector-header-swap` and `tests/tenancy-delete-readback-header-parity.test.ts` (swapped, dropped, added-only and Range variants confirm on main and reject after the fix). Clean positives: an identical selector, and transport-only header drift (`accept`, `user-agent`), still confirm. |
| `src/server/kernel/oracles/tenancy-peer-unauth.ts:assessPeerIsolation:control-not-bound-to-object` | `assessPeerIsolation` attacker parent-collection baseline | The peer baseline was matched on `pathTemplate` only (`bf.pathTemplate === parentTemplate(probe)`). Numeric or UUID parent ids collapse to `:id`, so the peer's own sibling project's collection (which trivially omits the victim object) stood in for the victim's parent. A task in a team-shared project was confirmed as a horizontal peer IDOR with only the anonymous same-object 401.                                                                                                                                                                  | The baseline must be the probe's own concrete parent collection (`objPath(baseline) === concreteParent(probe)`, query/fragment and trailing slashes dropped), the same rule `assessUnauthPrivateWitness` already enforced. The template-only `parentTemplate` path is deleted. Rejects with the existing `missing_attacker_baseline_control`. Pins: corpus `bh49-fp-tenancy-peer-baseline-sibling-parent` and `tests/tenancy-peer-baseline-concrete-parent.test.ts` (numeric and UUID sibling parents confirm on main and reject after the fix). Clean positives: the concrete parent baseline, with or without a trailing slash, still confirms.                                 |

## R3-05 independent review (claude-opus-5-5, fresh session)

The first revision compared fact-level headers and was returned as changes-required. All findings are fixed in the same
squashed commit and pinned with the reviewer's bypass cases:

- F1: the fact graph keeps one value per lower-cased header name, so an afterRead carrying a case-variant duplicate
  selector (swapped value first, before-read value last) passed fact-level parity. `sameRequestPlane` compares the raw
  wire headers. Pin: `bh49-review-fp-tenancy-delete-readback-case-variant-duplicate-selector` (`Reviewed-by` case).
- F2: `host` is a BH39 transport header and origin was never compared, so a Host-selected tenant readback passed.
  `sameRequestPlane` requires equal origin and Host. Pin: `bh49-review-fp-tenancy-delete-readback-host-selector-drift`.
- F3: the peer baseline was concrete-path bound but not request-plane bound (another workspace header on the baseline).
  The baseline now passes `sameRequestPlane` against the probe. Unit pin in `tests/tenancy-peer-baseline-concrete-parent.test.ts`.
- F4: duplicate query keys collapse when the path and query are merged. `hasQueryConflict` now gates both arms.
  Unit pin in `tests/tenancy-delete-readback-header-parity.test.ts`.
- Additional reviewer variants that already rejected on the first revision, pinned in the corpus:
  `bh49-review-fp-tenancy-delete-readback-cookie-selector-swap` and `bh49-review-fp-tenancy-peer-baseline-sibling-ancestor`.
- R3-05 review round 2 (fresh `claude-opus-5-5` session): `Accept` is a BH39 transport-plane header, so it was exempt
  from the identity-header parity. A delete afterRead negotiating another vendor-versioned media type (a different API
  version route) answered 404 and confirmed a delete that never happened. `sameRequestPlane` now binds the raw `Accept`
  next to Host on both arms (afterRead vs before-read, peer baseline vs probe). The author's clean-twin unit test that
  pinned Accept drift as harmless now keeps Accept equal and drifts only `user-agent`. Pin:
  `bh49-review2-fp-tenancy-delete-readback-accept-version-drift`.
- R3-05 review round 3 (fresh `claude-opus-5-5` session): `Accept-Language` is the sibling BH39 transport-plane
  negotiation header and stayed exempt after round 2. A delete afterRead negotiating another content language, for which
  a locale-scoped app holds no translation of the object, answered 404 and confirmed a delete that never happened.
  `sameRequestPlane` now binds the raw `Accept-Language` next to Host and Accept on both arms. Pin:
  `bh49-review3-fp-tenancy-delete-readback-accept-language-drift`. Residual (fail closed): an arm pair whose locale header
  drifts between a browser-driven and a scripted read no longer matches.

## Notes

- The held proof branches (`agents/bh-proof-ddae33d51-12`, `-13`) were not present in this worktree or the main checkout,
  so both failing tests were re-authored from the item scenarios (same test file names) and verified to fail on the
  pre-fix tree before the code change.
- Rejection-code change, no verdict flip: `tests/tenancy-delete-parent-fk.test.ts` pinned an afterRead that drops the
  victim's credential as `victim_canary_not_deleted`. It now rejects earlier, at the request-plane parity check, with
  `readback_operation_mismatch`. Both are rejections (`Verdict-flip:` trailer).
- `canaryCore` stays at its 634-line size baseline. The new binding is a module-level helper and the call site is
  line-neutral.
- No new reject codes, so `reject-lattice.ts` / `refuted-reject-codes.ts` are unchanged. `scripts/kernel-manifest.json`
  gains one `reachableFrom` entry for the new `tenancy-canary.ts -> support/signed-url-exchange.ts` import.
- Residual (fail closed, possible false negatives): a mutating peer probe that carries a per-request header the
  baseline read lacks (for example an anti-CSRF token header) no longer matches its baseline's request plane.
- Residual (out of scope): credential rotation between before-read and afterRead (a refreshed session cookie) now fails
  closed as a request-plane mismatch. The broker injects only `x-kovo-*` headers per request, and those are excluded,
  so stable-session clean twins are unaffected.
- Corpus shape: the five delete-readback pins carry no `proofReceipt` block, the same as the earlier delete-mode
  tenancy cases (`c47-fp-tenancy-cross-worker-delete-cascade`, `bh45-*`). They are judged by the tenancy-canary
  kernel pin only. Follow-up (out of lease, kernel file): the legacy `verifyReceipt` `impact` rule
  (`src/server/oracle-invariants.ts` `findPersistence`) pairs the before-read and afterRead only by normalized read
  target. It ignores the request plane, so on its own it would still confirm these transcripts.
