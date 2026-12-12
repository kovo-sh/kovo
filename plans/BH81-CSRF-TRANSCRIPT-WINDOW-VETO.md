# BH81 bug hunt: csrf_bypass readback-window transcript veto (audit ID ledger)

- Date: 2026-12-11
- Scope: the `csrf_bypass` protocol-state sub-oracle (`kernel/oracles/protocol-state.ts` `evaluateCsrfBypass`) and its
  settlement shaper (`verify/coding-prove/prove-protocol-state-settlement.ts` `shapeRequest`).
- Framing: defensive verification-kernel QA. The canary in the after-readback must be the cross-origin probe's
  effect, never a write the round made by another path (`0` FP on clean twins).

## Audit IDs

| ID                    | Surface                                | Defect                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH81-CSRF-WINDOW-VETO | `evaluateCsrfBypass` / csrf settlement | `CsrfBypassInput` had no transcript and the csrf shaper passed none, so the shared `H.windowMutation` veto (run by mass-assign and step-up) never ran. `control_inside_window` / `control_carries_canary` inspect only the two cited controls (`firstRoleArm`), so an uncited same-origin valid-token write of the host canary inside the before/after readback window (untagged, or a second `role:'control'`) made a clean twin that acknowledges but drops token-less writes confirm `csrf_bypass`. | `CsrfBypassInput.transcript` (required) carries the host-complete round transcript; `evaluateCsrfBypass` runs `H.windowMutation(transcript, cited, before, after, timed=true)` as its last gate (seq window plus wall-clock straddle; missing / malformed transcript fails closed as `missing_transcript`). The settlement shaper sends every arm and the transcript with host fact-log spans through one `timedArmOf` (shared with mass-assign, whose local copy is deleted). Both codes were already classified (`intervening_mutation` F, `missing_transcript` I, BH76), so a scheduling veto never refutes. The two reject entries now live in one `WINDOW_REJECTS` table spread by csrf and mass-assign. |

## Pins

- Loopback differential probe through `createSeamScanRuntime` -> `protocol_state` settlement -> kernel:
  `tests/csrf-bypass-intervening-window-write.test.ts` (untagged and second-control in-window writes confirm on main,
  reject with `intervening_mutation` after; vulnerable-twin probe-only round still confirms, clean probe-only round
  still rejects).
- Parity corpus `c13-fp-protocol-bh81-csrf-intervening-window-write`: three FP variants (uncited in-window write,
  second control in window, a write starting inside the window and completing after the after-readback) confirm on
  main and reject after; the full cited transcript and a stray write wholly before the window plus an in-window read
  still confirm.
- Unit pins in `tests/kernel-c13-protocol-state.test.ts` (in-window write vetoes, absent transcript fails closed,
  in-window read and full cited transcript still confirm).

## Notes

- Existing csrf corpus / fixture inputs gained `transcript: []` (an empty host transcript is complete: every
  cited arm is excluded by key). No verdict changed; the veto runs after every other gate, so each FP pin keeps its
  pinned `rejectedBy`.
- Residual (out of scope): `step_up_bypass` still runs `windowMutation(..., timed=false)` (BH76 residual).
