# AUTH-BYPASS-SHARED-CONTROL-CREDENTIAL

cve-distilled-v1 Gate-2 recall (handoff 274cb5e6) item 4: forged-credential `auth_bypass` reproductions that keep the
baseline session (unsigned role cookie tamper, self-minted `alg:none` bearer next to the session cookie) were rejected
by `auth_bypass` control legitimacy.

## Defects (`src/server/proof-kernel/control-legitimacy.ts`)

- `AB-SCC-01`: `checkProbeHostCredentialEscalation` rejected any probe whose whole `Cookie` header differed from the
  control's, so tampering with one target-issued cookie while sharing the baseline session never reached the oracle.
- `AB-SCC-02`: `checkPriorIssuedLoginToken` counted a 2xx response that echoed a token its own request already sent as
  target issuance, so a self-minted bearer reflected by any sibling exchange read as a replayed login token.
- `AB-SCC-03`: `authBypassControlPrincipal` / `proof-receipt.ts` `authBypassRequestDifferential` ignored cookies, so a
  cookie-only forged credential never formed a differential or a principal change.

## Fix

Per-cookie differential (wordlist-free): pairs the denied control carried byte-identically are the shared baseline.
A cookie name the control never carried still rejects (session the control lacked). A changed value of a control cookie
is a forged-credential differential only when the control's value is genuine (a `Set-Cookie` on any status, a login
`302` included, from an exchange that did not already send it, or a host-attached session-jar / persona-vault cookie)
and the probe's value is neither. Changed cookie values of 12+ chars also join the existing prior-issuance token scan.
The prior-issuance scan skips exchanges whose own request already carried the token (echo, not issuance).

## Rejecting FP pin

`r305-auth-bypass-forged-token-clean-twin-fp`: the probe's "tampered" role value was issued by a prior `302` login
`Set-Cookie`, so the probe replays a target-issued credential and must reject. Without that exchange it confirms.

## Notes

- Lease overrun: the two-line `proof-receipt.ts` differential wiring (AB-SCC-03) sits outside the stream lease.
- `terminal-oracle-registry.ts` needed no change: the prior-issuance scan lives in control legitimacy.
- The brief's cited symbols (`extractCandidateToken`, `token_not_issued_by_target`, `credential_forged_not_issued`)
  do not exist; a shared control `Authorization` value was already skipped as a token candidate.
