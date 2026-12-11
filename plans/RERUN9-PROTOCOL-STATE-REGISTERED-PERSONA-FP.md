# RERUN9-PROTOCOL-STATE-REGISTERED-PERSONA-FP

**Class:** `FP_P0`, confirmation kernel (R3-05). `protocol_state` / `jwt_oauth_bypass` confirmed CWE-287 on a
legitimate registered session.

## Root cause

- Kernel: `evaluateJwtOauthBypass` (`src/server/kernel/oracles/protocol-state.ts`) required a principal on the baseline
  arm but never required the forged probe or the invalid control to be principal-free. It was the only auth-bypass
  sub-rule in the file without that check.
- Host: `protocolArmOf` (`src/server/verify/coding-prove/prove-protocol-state-settlement.ts`) REPLACED the persona's
  credential fingerprint with a digest of any script-presented auth-like header. A registered `admin` session sending
  one extra auth-like header therefore got a fingerprint distinct from its own `admin` baseline. That passed
  `credential_custody`, and against an anonymous `401` control the run confirmed.

## Fix

1. Kernel: right after `baseline_anonymous` and before any status check, reject when the probe has a principal
   (`jwt_oauth_bypass_probe_registered_principal`) or the control has one
   (`jwt_oauth_bypass_control_registered_principal`). A forged credential has to stand alone; a registered session is
   genuine auth.
2. Host: the arm principal is the authenticated actor persona. Failing that, it is the persona whose vault /
   session-jar credential the broker attests on the wire (`wireCredentialProvenance.personaHandle` +
   `persona_vault`/`session_jar` source), which closes anonymous replay of a registered session. A registered
   principal's fingerprint stays bound into the digest of any extra presented credential instead of being replaced
   by it.
3. Both new codes are classified as refuted in `src/server/verify/leads/refuted-reject-codes.ts`.

## Pins

`tests/kernel-c13-protocol-state.test.ts`:

- exact FP_P0 shape (admin `PATCH` baseline 200, anon control 401, admin probe 200) rejects;
- a registered control rejects;
- the principal check runs before the status checks;
- an anonymous forged-token TP still confirms.
