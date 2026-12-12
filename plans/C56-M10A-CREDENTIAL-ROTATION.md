# C56-M10A-CREDENTIAL-ROTATION — sudo-guarded `credential_rotation` with end-to-end login custody

Fixes: C56-M10A-CREDENTIAL-ROTATION

This is Move M10a of the `c56` Deep Recall Core council. It is a kernel-lane change (R3-05, review required), landed by
stream `c56-k4-sudo-credential-rotation`. It proves a missing current-password / re-auth check on a self credential
rotation (CWE-620, unverified password change) at a `0.0%` FP rate.

## What landed

- `src/server/kernel/oracles/protocol-state-reauth.ts` is a new module. It is pure, synchronous, does no I/O and uses
  no regexes. It contains:
  - The step-up input types (`StepUpFactorState`, `StepUpArm`, `StepUpFactorBypassInput`, `SessionElevationInput`),
    the login-stage `LOGIN_REJECTS` / `loginFail` table and `MIN_CANARY_CHARS`. These moved here from
    `protocol-state.ts` unchanged, and `protocol-state.ts` re-exports them. `protocol-state.ts` drops from 708 to
    673 lines.
  - `evaluateCredentialRotation(input: CredentialRotationInput)` (`effect: 'credential_rotation'`).
- `protocol-state.ts`: `evaluateStepUpFactorBypass` and the `step_up_bypass` dispatch input now accept
  `StepUpFactorBypassInput | CredentialRotationInput`. `credential_rotation` branches out first. The existing union is
  unchanged, so in-session and login-stage callers keep their exact types.
- `verify/leads/reject-codes/protocol-state.ts` classifies the new codes:
  - **flash_suppliable:** `login_twin_mismatch`, `login_not_anonymous`, `original_login_unattested`,
    `probe_rides_control_session`, `old_login_not_denied`, `new_session_unattested`.
  - **refuted:** `current_credential_presented`, `rotation_pending_confirmation`, `old_credential_still_active`,
    `new_credential_inactive`.

## Invariants (all fail closed)

This replaces the unreadable JSON `statePath` and the `wrong_factor_accepted` conflation of `secret_rotation`. A
password is never readable, and here the accepted factor-less or wrong-factor rotation _is_ the finding.

1. **Arm custody.** There are six distinct arms: `originalLogin`, `unauthControl`, `rotationProbe`,
   `oldCredentialLogin`, `newCredentialLogin` and `newSessionReadback`.
   - A missing anonymous control rejects with `missing_arm`.
   - The probe must use a mutating method.
   - The anonymous control is on the probe's route, bound through `bindEvidence(armOperation)` (C-BIND-2).
   - The readback is a read.
2. **Login twins modulo one credential leaf.**
   - The three logins share one route, and their decoded operation is bound through `bindEvidence` (C-BIND-2).
   - The old-credential login equals `originalLogin` byte for byte (`requestText`).
   - The new-credential login carries the host-minted `passwordCanary` (at least 12 chars) at exactly one request
     leaf. The original login's value at that leaf is the original secret.
   - The new login must equal the original login modulo that secret (`requestTextModulo`).
3. **Anonymity and principal.**
   - Every login and the anonymous control present no credential.
   - The probe rides principal P with a credential, tagged `stepUpFactor` `invalid` or `omitted`.
4. **Order.** The original login and the anonymous control come before the probe. The probe comes before both
   post-rotation logins. The new login comes before the readback.
5. **Window.** The host-complete transcript holds no uncited mutation between the first and last arm
   (`windowMutation`).
6. **Probe carriers.**
   - The probe carries the canary.
   - The original secret rides none of the probe's carriers (body, target or headers); otherwise
     `current_credential_presented`.
   - No exchange before the probe sends or returns the canary. The auth-denied anonymous control may replay the
     probe's body.
7. **Positive control.** The original login is accepted and the host attests that it minted a session for P. That
   session is not the probe's session: a probe riding the control-minted session would hold a fresh re-auth window.
8. **Anonymous control.** It is auth-denied (401/403). If it is accepted, the result is `unauth_route`.
9. **Settled rotation.**
   - A `202` is pending out-of-band confirmation and rejects with `rotation_pending_confirmation`.
   - Otherwise the probe must be accepted, with no 2xx failure envelope.
10. **End-to-end login custody.**
    - The old-credential login is an explicit denial and mints nothing. If it is accepted, the result is
      `old_credential_still_active` (the password was unchanged).
    - The new-credential login is accepted and mints a host-attested credential for P. That credential was never
      presented or minted before the new login.
    - An accepted readback by P presents exactly that credential.
    - A denied canary login means the rotation was never in effect (`new_credential_inactive`).

## Pins

- `tests/kernel-c56-credential-rotation.test.ts` (<5s): one confirming twin through both entry points. Clean twins for:
  - `202` pending confirmation;
  - unchanged password, and an old-credential login that hits a throttle;
  - an inactive or unminted canary login, a stale readback credential, and a foreign minted principal;
  - a missing, open, 5xx or credentialed anonymous control;
  - the current password presented, or a valid factor;
  - login twin drift, a missing canary, or a weak canary;
  - a pre-existing canary, the control-minted probe session, or an unattested positive control;
  - an intervening mutation, or out-of-order arms.

  The shield pin checks that a password change from the shared persona session, and from an isolated session of it,
  stays `session_guard:self_credential_rotation`.

- `tests/parity/corpus/r305-c56-credential-rotation-pending-202-fp.json` is a rejecting FP for `202` pending email
  confirmation (`proof_receipt/auth_bypass:oracle_disagreement`). Its `c13Pins` hold 6 rejecting bypass variants and
  1 confirming twin.

## Open host gaps (follow-up wiring streams)

- **Host attestation.** `mintedPrincipalId` / `mintedCredentialFingerprint` on login exchanges need a host producer:
  the broker must attest the session a login response minted. This is the same gap as `session_elevation`.
  `prove-protocol-state-settlement.ts` still throws `protocol_state_param_malformed` for `effect: 'credential_rotation'`.
- **Dedicated rotatable personas.** The session-destructive shield has no host attribute for a dedicated rotatable
  persona; `ResolvedPersona` and `SessionEndCustody` carry none. So every scan persona, shared or isolated session,
  stays denied on rotation paths. An isolated session shares the account credential, so it never qualifies. Admitting
  dedicated rotatable personas needs the vault persona attribute and the three shield callers (`request-admission-admit`,
  `broker-exchange-stages`, `broker-exchange-h1`), all out of this lease.
