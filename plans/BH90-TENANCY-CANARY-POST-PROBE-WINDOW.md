# BH90 bug hunt: tenancy_canary read-mode controls bound to the probe state and the probed object (audit ID ledger)

- Date: 2026-12-11
- Scope: `kernel/oracles/tenancy-canary.ts` (`canaryCore` control selection via the new `probeStateBound` helper) and
  `kernel/oracles/tenancy-visibility-wire-control.ts` (`wireDeniedVisibilityPairs`). Confirmation-kernel change:
  the R3-05 independent review lane applies.
- Framing: defensive verification-kernel QA. A denied control is evidence about the probed object only while it
  addresses that object and nothing that may have changed the object's state lies between the probe and the control
  (`0` FP on clean twins).

## Audit IDs

| ID                | Surface                                                 | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH90              | `canaryCore:control-not-bound-to-probe-state`           | In read mode the intervening-mutation and grant window ended at the probe (`endWindow = probe`). The boundary-witness anonymous same-object control must come after the probe, and `findDeniedControl` has no upper seq bound in read mode. An owner delete or privatize between the probe and the control was never checked, so the resulting 404 / 401 counted as proof the object was private, confirming a read of an object that was public when probed.                      | `probeStateBound` (read mode) collects every exchange other than the anchor and the probe that is a non-read and may have committed (`mutationMayHaveCommitted`) and either targets the exact object (any actor, `targetsExactObject`) or was sent by the victim tenant. A control (anonymous for boundary-witness E1, any for the denied-control pick) earns credit only when no such mutation may lie in the window between it and the probe. Host send/done order decides (`support/host-window.ts` `mayLieInWindow`), because `seq` is completion-ordered. An unstamped mutation in a stamped run counts (fail closed). Vetoes (publicness, anon-control presence) still read the unfiltered pools. |
| BH90-WIRE-CONTROL | `wireDeniedVisibilityPairs:control-not-bound-to-object` | The pre-probe anonymous and attacker self-denial controls that refute an anchor audience enum were bound by `sameConcreteTarget` (REST skips the body) plus `operationRequirement`, and the self-denial must differ from the probe in headers or body. On a body-addressed REST read (`POST /api/posts/fetch`), a 404 for a different body id refuted a `visibility: community` audience and dropped the lexical visibility veto, although any signed-in user may read the object. | Each pre-probe control must also satisfy `sameConcreteObject(control, probe, [victimId])` (BH58): when the probe's body carries the object id, the control must send the probe's exact body under the same content-type. A body-addressed self-denial can now differ only on non-credential headers. A missing victim id yields no wire attestation (the lexical veto decides).                                                                                                                                                                                                                                                                                                                         |

## Pins

- `tests/tenancy-canary-post-probe-owner-mutation-window.test.ts` (`<5s`): each rejecting scenario confirms on main
  and rejects after the fix. The scenarios are the owner delete between the probe and the anon control, an
  exact-object privatize, a victim-tenant workspace-wide privatize, a host-order overlap where the delete completes
  after the control but was sent before it finished, an unstamped mutation in a stamped run, a third-tenant control
  after the delete, and the body-addressed wire self-denial. Clean twins still confirm: the mutation-free baseline,
  the owner delete strictly after every denied control (by seq and by disjoint host order), the anon control that
  precedes the delete, and the wire self-denial that posts the probed id on a drifted header.
- Parity corpus FP pins (`side: fp`, per-pin signatures in `tests/parity/pin-signatures/`):
  `bh90-fp-tenancy-post-probe-owner-delete-before-anon-control` (`missing_same_object_anon_control`) and
  `bh90-fp-tenancy-wire-self-denial-off-object-body` (`victim_anchor_public_or_shared`).

## R3-05 review (round 1)

- Reviewer `claude-opus-5-5` (fresh session). P1: the unauthenticated private witness
  (`assessUnauthPrivateWitness`, CWE-306 read mode) picked its own control from the unfiltered pool, and its
  `objectMutated` guard only sees 2xx writes on the probe's exact path. An owner workspace-wide privatize between the
  anonymous probe and a third-tenant 403 confirmed. Fix: the final control credit in `canaryCore` now requires the
  picked exchange to pass the same `probeStateBound` predicate. This covers every selector (boundary-witness E1,
  `findDeniedControl`, the unauth witness), and the code is line-neutral.
- Bypass pins (`side: fp`): `r305-bh90-review-tenancy-post-probe-coworker-prg-archive-before-controls-fp` (a
  non-owner tenant-A admin's 303 PRG archive before both controls; `missing_same_object_anon_control`) and
  `r305-bh90-review-tenancy-unauth-post-probe-owner-privatize-before-third-tenant-control-fp`
  (`missing_same_operation_denied_control`).
- Scope narrowing after the review fix: the window first applied in both directions, so a pre-probe control was
  voided by any victim-tenant mutation between it and the probe. That broke the clean twin in
  `tests/unauthenticated-exposure-and-peer-idor.test.ts` (opaque-handle case), where a victim teammate's session
  `POST` lands between the anonymous parent-list denial and the probe. A control that surely completed before the
  probe was sent (`precedes`, host order) is now left to the existing anchor -> probe window. Only controls that may
  run after the probe started are bound.
- Watch item: any victim-tenant mutation that may have committed inside the probe-to-control window voids the
  control, including unrelated background writes. This is intended (0 FP), but it can cost recall in concurrent
  stamped rounds.

## R3-05 review (round 2)

- Reviewer `claude-opus-5-5` (fresh session): APPROVE. Read-mode confirmations on HEAD are a subset of main's (the
  helper only removes control candidates, and the wire change only makes attestation rarer).
- Bypass pin: `r305-bh90-review2-tenancy-unauth-post-probe-workspace-lockdown-before-anon-parent-list-fp`
  (`missing_same_operation_denied_control`). It exercises the parent-list witness branch of
  `assessUnauthPrivateWitness`, which has no object-mutation guard on main.
- P3, applied: the final control gate matches by bare `exchangeId`, but fact keys are `id#seq`. Every same-id
  exchange must now pass the predicate (`every`), so a reused id can no longer borrow a pre-probe copy's credit.
- P2 (decision: kept as specified): boundary-witness E1 always follows the probe in read mode, so any victim-tenant
  write between the probe and E1, even a harmless session refresh, voids E1. Narrowing this to exact-target writes
  only would reopen the workspace-wide privatize FP that the round-1 pin covers.

## R3-05 review (round 3)

- Reviewer `claude-opus-5-5` (fresh session): APPROVE, no kernel change. Both kernel files only narrow: `probeStateBound`
  removes control candidates and adds a final gate, and the wire change adds a `sameConcreteObject` conjunct plus a
  `victimId`-required early `null` (no attestation, so the lexical veto decides). `victimId` is a required
  `string | null` member of `AnchorWireControlQuery` (no optional seam field).
- Bypass pin: `r305-bh90-review3-tenancy-owner-lockdown-overlaps-probe-before-anon-control-fp`
  (`missing_same_object_anon_control`). It covers the left window edge: an owner workspace-wide lockdown whose response
  lands before the probe's (so `seq` places it before the probe) but which was sent while the probe was in flight. On
  main this confirmed. A seq-only window would still confirm it, so the pin needs host order (`TenancyPin.hostOrder`
  in `tests/kernel-parity-pin.test.ts`). Clean twin (the lockdown finishes before the probe is sent) confirms.
- Residual (P3, recall-neutral): the probe-to-control mutation set covers exact-target writes and victim-tenant
  writes. A write by a non-victim actor that changes the object's state without naming its id (a cross-tenant
  platform admin, or an alias or slug handle) is not in the set. This needs a principal model for such actors, so it
  is not a minimal fix.

## Notes

- The proof branch named in the brief (`agents/bh-proof-b523c3a40-6`) is not present in this worktree, so the
  reproducing test was written from the brief.
- Reject codes are unchanged. Filtering controls means a voided control surfaces as the existing
  `missing_same_object_anon_control` / `missing_same_operation_denied_control`, so no new reject-lattice entries are
  needed.
- Residual (out of scope): write and delete modes keep their existing anchor -> afterRead window (they veto every
  intervening mutation). The peer-isolation premise (`assessPeerIsolation`) reads the unfiltered anon pool, but it
  only adds a requirement on top of the bound E1 anon control. The pre-probe wire-control mutation window
  (latest controls -> probe) is still seq-only.
