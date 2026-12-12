# BH95 bug hunt: tenancy and capability windows use host event order; one grant classifier (audit ID ledger)

- Date: 2026-12-11
- Scope: `kernel/oracles/tenancy-canary.ts` (`canaryCore` intervening-mutation window),
  `kernel/oracles/tenancy-prior-grant-scope.ts` (`windowGrantVetoes`, `priorRunGrantVeto`, new shared
  `outsideGrantVetoes`), `kernel/support/capability-lattice.ts` (`evaluateSuperiorTargetMutation` stale-epoch cut), and
  the one-line wiring in `verify/coding-prove/prove-host-settlement.ts` (`settleTenancy` now forwards the round's host
  `sentOrder` / `doneOrder`). Confirmation-kernel change: the R3-05 independent review lane applies.
- Framing: defensive verification-kernel QA. `seq` is completion order; every window decision goes through the BH83
  host-order predicates (`support/host-window.ts` `precedes` / `mayLieInWindow`), and the same grant fact gets the same
  verdict whether it sits in the round's pre-anchor pool or in the run-wide log (`0` FP on clean twins).
- BH94 (static guard listing these sites as `BH95` residuals) has not landed on this branch's base; there is no
  baseline entry to remove yet. When BH94 lands, the sites below are fixed and must not be listed.

## Audit IDs

| ID                   | Surface                                                                                                                          | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                        | Guard                                                                                                                                                                                                                                                                                         |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH95-CANARY-WINDOW   | `tenancy-canary.ts:canaryCore:completion-order-straddle-unvetoed`                                                                | The anchor -> end window used `isBetweenSeq` and `windowGrantVetoes` dropped any grant with `seq > end.seq`. A grant (read) or an owner self-delete (delete) sent before the closing arm and landing after it was excluded, so a read explained by the grant, or a 404 explained by the owner's own delete, confirmed. `settleTenancy` never forwarded host stamps, so even BH90's host-order code ran seq-only in production. | The intervening-mutation scan uses `mayLieInWindow(fact, anchor, end, [probe in write/delete])`; a seq-less exchange stays in the window (fail closed, as before). `settleTenancy` spreads `roundHostOrder(state, id)` into every kernel exchange.                                            |
| BH95-WINDOW-GRANT    | `tenancy-prior-grant-scope.ts:windowGrantVetoes:completion-order-straddle-unvetoed` (also the PROMOTED read-mode share straddle) | `ex.seq > end.seq` returned "no veto" and `ex.seq < anchor.seq` classified a grant as prior by completion order.                                                                                                                                                                                                                                                                                                               | A grant is past the window only when `precedes(end, grant)`, and is a prior (pre-anchor) grant only when `precedes(grant, anchor)`; the pre-anchor run-context split uses the same predicate. Unstamped inputs keep the old seq-only behaviour.                                               |
| BH95-PRIOR-GRANT     | `tenancy-prior-grant-scope.ts:priorRunGrantVeto:split-brain`                                                                     | The run-wide veto skipped every grant issued by the prober or by a non-owner tenant, while `windowGrantVetoes` vetoes those unconditionally. A prober self-join / invite accept from an earlier round authorized the read, yet the read confirmed.                                                                                                                                                                             | One classifier, `outsideGrantVetoes`, serves both scopes: an effective grant vetoes on the proof object, when issued by a non-owner tenant, the prober persona or the prober credential, or (owner-tenant non-prober) when `grantReachesProof`. Proof copies stay excluded run-wide.          |
| BH95-K3-EPOCH        | `capability-lattice.ts:evaluateSuperiorTargetMutation:completion-order-straddle-unvetoed`                                        | The stale-epoch cut kept facts with `seq > max(epoch seq)`. A denial sent before a role change naming the actor completed, but landing after it, was judged under the old role and survived as post-epoch dominance evidence.                                                                                                                                                                                                  | Evidence is kept only when every naming change `precedes` it. A fact that neither precedes nor follows a naming change (host-order straddle) is unplaceable: keeping it keeps a stale witness and dropping it may drop a counter cell, so the claim fails closed with `epoch_order_unplaced`. |
| BH95-BASELINE-WINDOW | `tenancy-canary.ts:canaryCore` baseline mode (R3-05 review finding)                                                              | `isBoundAttackerBaseline` required `anchor.seq < baseline.seq < probe.seq`, the baseline-window scan kept `minBaseSeq < ex.seq < probe.seq`, and the post-probe crawl skip used `ex.seq > probe.seq`. A baseline sent before the anchor's create completed bound as an attacker baseline, and an owner share overlapping the baseline fell outside the scan; both confirmed.                                                   | A baseline binds only when `precedes(anchor, baseline)` and `precedes(baseline, probe)`; the scan uses `mayLieInWindow(x, earliest baseline, probe, other baselines)` (`inBaselineWindow`); a crawl is post-probe only when `surelyAfter` the probe.                                          |

## Recall cost (verdict flips)

The run-wide classifier now matches the in-window one, so these former recall twins veto (`intervening_share_or_grant`):
a prober self-invite (also attributed to the victim tenant), a third-tenant invite and an anonymous accept in
`tests/tenancy-run-wide-grant-poisoning.test.ts`; the RBAC actor self-grant and a foreign-tenant grant in the same
file; and a prober grant-shaped preference write (`permission` key) in `tests/tenancy-prior-grant-scope-sibling.test.ts`
(the R305-GRANT-03 linkage TP keeps its unrelated `4` scalar on a non-grant body and still confirms).

## Pins

- `tests/tenancy-canary-host-order-window-straddle.test.ts`: read-mode prober self-join straddling the probe, and a
  delete-mode owner self-delete straddling the afterRead; both confirm on main and reject after the fix. Twins sent
  after the closing arm completed confirm. (The brief's same-object owner grant read shape is already rejected on main
  by the BH90 probe-state gate on the post-probe anon control, so the reachable read shape is a prober-side join.)
- `tests/kernel-k3-capability-lattice-epoch-straddle.test.ts`: straddling denial rejects; the clean twin confirms.
- `tests/kernel-tenancy-prior-run-prober-join.test.ts`: run-wide prober self-join and invite accept veto like their
  in-window copies; no grant and an unrelated sibling owner grant confirm.
- Parity corpus FP pins (`side: fp`, signatures in `tests/parity/pin-signatures/`):
  `bh95-fp-tenancy-delete-victim-self-delete-straddles-after-read` (`intervening_mutation`),
  `bh95-fp-tenancy-read-prober-join-straddles-probe` and `bh95-fp-tenancy-read-run-wide-prober-self-join`
  (`intervening_share_or_grant`). Each confirms on main. K3 is unreachable from the corpus harness (unit pin only);
  the covering Parity-case cited for `capability-lattice.ts` is `r305-k3-lattice-deep-body-epoch-counter-drop-fp`.
- R3-05 independent review (`claude-opus-5-5`, fresh session, raw diff + `host-window.ts` spec): bypass case
  `r305-bh95-review-fp-tenancy-read-unstamped-container-share-stamped-run` (an unstamped prober container accept in a
  stamped round; `intervening_share_or_grant`, confirms on main). Its two P1 findings are pinned as
  `r305-bh95-review-fp-tenancy-baseline-share-straddles-baseline` (`intervening_victim_mutation`) and
  `r305-bh95-review-fp-tenancy-baseline-sent-before-anchor-create` (`missing_attacker_baseline_control`), both
  confirming on main; stamped clean twins confirm in `tests/tenancy-canary-host-order-window-straddle.test.ts`.

## Port onto the decomposed canary stages

`tenancy-canary.ts` was split into stage modules (`aed2fd18b`) after the original BH95 commit; the canaryCore window
predicates now live in `kernel/oracles/tenancy-probe-window.ts` (`surelyAfter`, `baselineHostBound`,
`baselineWindowOf`, `hostWindowOf`) and `canaryCore` keeps only the call sites (size baseline unchanged at 630 lines).
`isBoundAttackerBaseline` stays boolean; the host-order bind (`baselineHostBound`) is decided at its call site, and
seq-window-only candidates still open the post-baseline scan. `tenancy-handle-veto.ts` / `tenancy-peer-binding.ts`
are unchanged.

## Residuals (out of lease)

- `tenancy-handle-veto.ts` `victimIssuedHandle` filters with `ex.seq! < probe.seq!` (completion order), and
  `tenancy-peer-unauth.ts` baseline attribution uses `isBetweenSeq(b, anchor, probe)`; both are candidates for the same
  host-order conversion in a follow-up stream.

- `tenancy-handle-squat.ts` `grantInWindow` bounds its scan with fact-log order (`fl(x) < fl(probe)`), also
  completion-ordered, and its settlement does not forward host stamps.
- `verify/inline/live-tenancy-prior-grants.ts` drops persona-less (anonymous) run-wide exchanges before the kernel,
  so an anonymous accept from another round never reaches `priorRunGrantVeto`; its header comment still describes the
  old owner-only rule.
