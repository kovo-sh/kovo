# MISSING-AUTH-PRG-READBACK — admit Post-Redirect-Get creates with an authenticated canary readback

**Source:** `oss-finder-judge` Two-Strike Structural Escalation Item 5 (handoff `255ffa0b`) · **Class:** `FN` ·
**Oracle:** `missing_authentication` (`CWE-306`)
**Kernel files:** `src/server/kernel/support/missing-authentication.ts` (wiring),
`src/server/kernel/support/missing-authentication-prg.ts` (new witness)

## Failure class

Server-rendered create forms answer a POST with `302`/`303` (PRG), never a 2xx carrying a minted id. The auth-state
differential classified every anonymous 3xx as `probe_denied`, so an unauthenticated PRG create could never confirm,
regardless of how strongly the round proved persistence.

## Fix (one authoritative path, shared primitives only)

- Both arms must be a PRG naming a created-object `Location` through the shared kernel
  `exchangeNamesCreatedLocation` (single, same-origin, non-login-sink `Location`). The anonymous target must equal the
  authenticated control's (path and query). A login bounce or a different error page stays `probe_denied`.
- The minted-id persistence rule (4) is replaced for this shape by a canary readback, mirroring
  `prove-redirect-create.ts`: the anonymous request carries a high-entropy host canary (`kovo.mint` grammar) that no
  other exchange sends and no pre-probe exchange returns. A pre-probe authenticated 2xx GET of a target does not
  return it, and a later authenticated 2xx GET of the same target does. Otherwise `mutation_not_persisted`.
- Rules 1–3 and 5 (anonymity, operation identity, credential lifecycle, auth-dependent sibling guard, publicness) are
  unchanged.

## Pins

- `tests/missing-authentication-prg-readback.test.ts`: vulnerable PRG confirms. Clean twins reject: login bounce,
  different Location, unpersisted, pre-existing canary, planted canary, no baseline, low-entropy marker, reflected
  readback, and a 2xx control paired with a PRG probe.
- R3-05 rejecting pin `r305-missing-auth-prg-login-redirect-fp`: login-bounced probe with an echoing readback rejects.
- R3-05 rejecting pin `r305-missing-auth-prg-audit-log-echo-fp`: an echo on any page other than the exact PRG
  `Location` target rejects.
- R3-05 rejecting pin `r305-missing-auth-prg-split-plant-fp` (independent review fix): another exchange that sends the
  canary split across fields, percent / JSON encoded or case-folded could have planted it. The planted check matches
  every decoded spelling and any 8-char window of the canary's random body, so the readback rejects.
