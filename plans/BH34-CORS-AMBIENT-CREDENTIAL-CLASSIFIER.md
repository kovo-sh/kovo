# BH34 bug hunt: CORS credentialed-read ambient-auth shortcut vs the canonical credential classifier (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel universal impact oracle `header_contract` (`kernel/oracles/header-contract.ts`,
  `cors_credentialed_read` sub-rule) and the canonical request-credential classifier
  (`kernel/support/request-credentials.ts`).
- Framing: defensive verification-kernel QA. The ambient-auth shortcut may skip the isolated-browser witness only when
  every credential the request carried is one a browser re-sends cross-origin by itself (`0` FP on clean twins).

## Audit IDs

| ID                                      | Kernel surface                                           | Defect (false positive)                                                                                                                                                                                                                                                                                                                                             | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH34-CORS-AMBIENT-CREDENTIAL-CLASSIFIER | `ambientCredentialOnly` (`evaluateCorsCredentialedRead`) | The shortcut kept its own header list (no `cookie`, one ambient-scheme `Authorization`) and ignored every other credential-bearing request header. A Basic-auth gate in front of an app that authenticates the principal with an API-key header confirmed as `ambient_http_auth` with no browser witness, though a browser never attaches the API key cross-origin. | Every request header other than `Authorization` must be provably non-credential per the classifier module (`isKnownNonCredentialHeader`: shaping or volatile transport, the sets `exchangeAuthHeaderPredicate` already excludes). Any recognised credential (cookie, API key, proxy auth, custody floor), any unattested custom header, or malformed request headers mean the browser witness is required. Pins: `c23-fp-cors-ambient-basic-gate-plus-api-key-header` (FP pin confirms on main, rejects after the fix; pure-Basic clean twin still confirms via the ambient path). |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) blocked the first cut on two bypasses, both pre-existing on
main:

- The scheme was read as the first space-separated token only, so a comma-joined `Basic <token68>, Bearer <token>` value
  passed as one ambient credential. The `Authorization` value must now be exactly one RFC 9110 credential: `Basic` /
  `Negotiate` / `NTLM` plus a token68, or `Digest` plus an auth-param list.
- The first cut asked `exchangeAuthHeaderPredicate` with no attestation, a blocklist. A custom credential header outside
  the forwarding vocabulary and kernel floor was treated as non-credential. The check is now an allowlist of provably
  non-credential names, so such a header requires the witness.

Rejecting pin: `r305-c23-fp-cors-basic-plus-proxy-authorization`. It covers mixed-case `Proxy-Authorization`, the
comma-joined second scheme and an unattested custom API-key header, plus a mixed-case pure-Basic clean twin with
shaping headers.

## Residuals

The allowlist reuses the full request-shaping set, so Basic plus any of these still takes the ambient shortcut, as it did
on main:

- tenant, role and impersonation selector headers
- the `x-forwarded-*` family, including proxy pass-through credential carriers
- `x-csrf-token` / `x-xsrf-token`
- custom names under the shaping prefixes (`sec-`, `content-`, `if-`, `access-control-`, `next-router-`)

A browser would need an unwitnessed CORS preflight to send any of them cross-origin. The follow-up should check the
victim read against the Fetch CORS-safelisted request-header set, seeded with pins for a forwarded access-token header and
the prefix forms. The Digest quoted-string also admits control characters, which host-witnessed requests cannot carry.
