# C53 PMR step-up `session_elevation` kernel wiring (audit ID ledger)

- Date: 2026-12-10
- Source: post-merge review `rv-cca88f968a-adf7693b13`, finding `pmr-294b385948b4` (P0).
- Scope: confirmation-kernel `evaluateStepUpFactorBypass` in `src/server/kernel/oracles/protocol-state.ts` and its
  host shaper `shapeStepUp` in `src/server/verify/coding-prove/prove-protocol-state-settlement.ts`.
- Framing: defensive verification-kernel QA. A login-stage step-up claim confirms only when host-recorded custody
  proves the bypass end to end (`0` FP on clean twins).

## Audit IDs

| ID                       | Surface              | Defect                                                                                                                                                                                                                                                    | Fix                                                                                                                                                                                                                                                                |
| ------------------------ | -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| C53-PMR-STEPUP-ELEVATION | kernel + host shaper | The host shaper sent `effect: 'session_elevation'` with `enrollmentWitness` / `wrongFactorReadback` through casts. The kernel input type had no such effect or fields, so every login-stage claim was `unknown_effect`. That made the host wiring hollow. | `StepUpFactorBypassInput` is a discriminated union. Its `session_elevation` arm requires both witnesses. The kernel checks the login-stage invariants below. The shaper builds the typed input with no casts and rejects an unknown `effect` as a malformed param. |

## Login-stage invariants (`loginCustody` + `loginElevated`)

The five shared step-up arm checks still apply: target and operation binding, factor tags, ordering, the unauth
control and wrong-factor denial, and an accepted factor-less probe. The login stage adds these checks. Every one
fails closed and reuses an already-classified reject code:

1. Custody: all seven arms are well-formed and distinct. The enrollment witness, wrong-factor readback, before
   readback and after readback form one same-origin read-operation twin (`readback_mismatch`).
2. Order: the enrollment witness comes before every control. The wrong-factor readback falls strictly between the
   wrong-factor control and the probe (`ordering`). The zero-intervening-mutation window opens at the enrollment
   witness, not at the before readback (`intervening_mutation`).
3. Sessionless pre-login arms: the wrong-factor control, wrong-factor readback, before readback and probe present no
   principal and no credential (`session_custody`).
4. Wrong factor denied: the readback after the wrong-factor attempt is auth-denied (`wrong_factor_accepted`,
   `wrong_factor_not_denied`). The before readback is auth-denied too (`control_not_denied`).
5. Enrollment: the witness is an accepted read by a host-attested principal `P`, and `statePath === true`
   (`before_not_active`).
6. Elevation: the after readback is accepted (`after_readback_not_ok`), is bound to `P`
   (`after_readback_persona_mismatch`), and presents a credential that no exchange used before the probe. That
   includes the enrollment witness's own credential (`readback_session_custody`). The factor is still enrolled at
   `statePath` (`state_not_persisted`).
7. No competing minter (R3-05 review): no non-arm exchange falls between the probe and the after readback, and no
   earlier non-arm exchange is an accepted mutating or credential-less call (`readback_session_custody`). Without host
   minting attestation, such an exchange could have minted the elevated credential. Pin:
   `r305-review-stepup-session-elevation-competing-minter-fp`.

Pins: `c53-stepup-session-elevation-fp` (corpus, `sessionElevationPins`: a confirming twin plus 16 clean-twin
negative controls), `tests/kernel-protocol-state-session-elevation.test.ts`, `tests/kernel-parity-pin.test.ts`, and
`tests/sys-contract-canary.test.ts` Check 20. The `c53-k4-query_differential-stepup-fp` login controls now reject on
invariant 6 instead of `unknown_effect`: `after_readback_not_ok` (pending second factor) and
`after_readback_persona_mismatch` (a different account's login).

## Follow-ups (out of this lease)

- Host attestation of the probe-minted session (post-merge review `pmr-da5088bd3bea`, P0 R1): `credentialFingerprintOf`
  is per persona, so a host-shaped login-stage round could never confirm. The enrolled principal's after readback
  always repeats its enrollment credential. `shapeStepUp` now refuses `effect: 'session_elevation'` with
  `missing_protocol_state_custody` before any kernel dispatch (`tests/sys-contract-canary.test.ts` Check 20). The
  kernel arm stays reviewed and pinned, but no host caller can produce its input. Re-enabling it needs a new
  framework-agnostic host primitive, tracked as a systemic ticket (second fix-forward on this feature). The primitive
  must attest the credential that the probe's response minted (broker wire-credential digest of the session-jar
  material only, with no persona-vault contribution), together with the principal that credential resolves to.
  A full-wire digest is unsound: a persona-sent after readback still carries the vault session, so it looks new
  whenever the jar adds any cookie.
- `oracle-spec-registry.ts` step-up hints do not yet name the `enrollmentWitness` / `wrongFactorReadback` roles.
