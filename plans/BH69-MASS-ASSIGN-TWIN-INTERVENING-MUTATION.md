# BH69 bug hunt: authority_twin_mass_assign vetoes uncited mutations inside its custody window (audit ID ledger)

- Date: 2026-12-11
- Scope: `evaluateAuthorityTwinMassAssign` (`kernel/oracles/protocol-state.ts`), the prove settlement shaper
  `shapeMassAssign` (`coding-prove/prove-protocol-state-settlement.ts`, which now forwards the round transcript), and
  the shared host-transcript window veto `windowMutation` (`kernel/oracles/protocol-state-helpers.ts`). The
  `step_up_bypass` oracle's inline transcript loop moved unchanged into the same helper, so both readback-custody
  oracles share one path.
- Framing: defensive verification-kernel QA. An after readback proves the probe persisted the restricted field only
  when nothing else changed state inside the custody window (`0` FP on clean twins).

## Audit IDs

| ID                                    | Surface                                                       | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH69-MASS-ASSIGN-INTERVENING-MUTATION | `shapeMassAssign` -> kernel `evaluateAuthorityTwinMassAssign` | The mass-assign twin confirmed on the after readback alone: it took no transcript, and `shapeMassAssign` sent none. Round: before readback, benign control, twin readback, `capabilityDenied` 403, probe (field ignored by the server), then an uncited admin-persona promotion of the same account, then the after readback (restricted value present) and `capabilityGranted` 200. Every custody, ordering and value check passed, and so did the `capability_unlock` bracket, because the admin promotion is what unlocked the capability. Result: `mass_assignment` confirmed although the probe changed nothing. A second variant put an uncited admin entitlement between the after readback and `capabilityGranted` on an app where the field is freely editable but has no effect. | `AuthorityTwinMassAssignInput.transcript` is a new required field: the host-complete round transcript. The settlement forwards every recorded round exchange as a protocol arm. After every other check passes, the oracle calls the shared `windowMutation`, which rejects `intervening_mutation` on any state-changing exchange that is not a cited arm and lies strictly between the before readback and the last cited arm. The last cited arm is `grantedAfter` for a `capability_unlock` premise and the after readback otherwise. An absent or malformed transcript rejects `missing_transcript` (fail closed). Only a mass-assignment `capability_unlock` premise contributes cited arms; its denied arm is already a verified 403 refusal. Pins: corpus `r3-05-mass-assign-intervening-mutation-fp` (`r305Pins`: promotion before the after readback, entitlement before `capabilityGranted`, transcript omitted; all three confirm on main and reject after the fix; plus a clean twin whose transcript holds an in-window read and mutations outside the window, which still confirms). End-to-end pins in `tests/prove-mass-assign-intervening-mutation.test.ts`: real seam runtime against a loopback app with vuln, clean and decoy variants. |

## Independent R3-05 review (claude-opus-5-5, fresh session)

The first review requested changes. Its pins are in corpus `r3-05-mass-assign-window-straddle-fp`. All of them confirmed
on main and on the first head, and all reject now.

- P0 window straddle: host `seq` is assigned when an exchange completes, and the prove host can drive concurrent sends
  (unawaited `kovo.*`, `kovo.matrix`). An uncited admin promotion that starts after the probe and completes after
  `capabilityGranted` therefore fell outside a seq-only window. Fix: `shapeMassAssign` forwards each exchange's
  fact-log wall-clock span (`startedAtMs` / `endedAtMs`) on every arm and transcript entry. `windowMutation` also
  vetoes an uncited mutation whose span overlaps the boundary arms' span. In `timed` mode (mass assign), boundary arms
  or an out-of-window uncited mutation without host timing reject `missing_transcript`.
- P2 aliasing: transcript entries are matched to cited arms by `(exchangeId, seq)`. Duplicate ids or seqs, or an entry
  reusing a cited arm's id or seq, reject `missing_transcript`.
- Round 2 (claude-opus-5-5, fresh session) P0 cited-arm early start: `seq` is completion-ordered, so a cited arm
  (the `capabilityDenied` control) can start before the before readback. An uncited admin grant that completed while
  that control was in flight, but before the before readback started, escaped a wall-clock window anchored on the
  before readback. Fix: the timed window spans every cited arm in the seq window (min start, max end), and missing
  timing on any of them fails closed. Pin: corpus `r3-05-mass-assign-cited-arm-early-start-fp`.
- `step_up_bypass` shares the helper in untimed mode. Its dispatcher (`non-authz-dispatch.ts` `stepUpArmOf`, outside
  this lease) forwards no timing, so the overlap check is inert there. The only behavior change is the fail-closed
  duplicate/alias rejection, which host-minted transcripts never trigger.

## Notes

- No new reject codes. `intervening_mutation` (refuted) and `missing_transcript` (integrity) are already classified
  in the reject lattice for `step_up_bypass`.
- Byte funding: `isExplicitDenial` moved unchanged into `protocol-state-helpers.ts`, and the step-up transcript loop
  now calls the shared helper. `protocol-state.ts` is net smaller (40749 -> 40666 B).
- Existing direct-kernel TP fixtures (corpus `r305Pins` / `c13Pins` / `c21Pins` clean twins and unit-test bases) gain
  `transcript: []`. Their FP siblings still reject on their originally pinned codes, because the window veto runs last.
- Residual (follow-up, outside this lease): `step_up_bypass` has the same concurrent-straddle gap. Its dispatcher
  must forward fact-log timing, then switch to `timed` mode.
- Residual (follow-up, outside this lease): persona `kovo.browser` subrequests reach only the wire catalog
  (`prove-browser.ts` `onCapturedExchange`), never `state.exchanges`. A browser-driven admin save inside the window is
  therefore invisible to both mass-assign and step-up. Fix: record browser captures into the round transcript, or gap
  when a round drove a persona navigation.
- Residual (out of scope): the veto is round-scoped (`state.exchanges`). A mutation by a process outside the prove
  round (another tenant's traffic, a background job) is not in the transcript. That gap is shared with
  `step_up_bypass` and needs run-wide host facts, not a per-oracle patch.
