# C49-M2: intra-tenant RBAC guarded `401` denial witness + multi-tenant `/me` self-IDs (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/kernel/oracles/intra-tenant-rbac-premises.ts` (`validateDynamicSiblingDenial`), new sibling
  `src/server/kernel/oracles/intra-tenant-rbac-principal.ts` (principal self-ID extraction moved out + 401 guards).
- Framing: defensive verification-kernel QA (Council #49 Move 2). R3-05 kernel lane: no auto-merge; fresh Opus review +
  rejecting FP bypass pin required.

## Audit IDs

| ID       | Surface                              | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------- | ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C49-M2-1 | `dynamic_sibling_denial` member deny | A wire `401` is a member denial witness only when all five guards hold, else `sibling_401_denial_unguarded` (refuted): (a) same auth carrier kind (header set, cookie names, Authorization scheme) across admin allow, member 401 and alive; (b) the 401 carries no `Set-Cookie`, `Clear-Site-Data`, `WWW-Authenticate` or `Proxy-Authenticate` (stricter than the brief's token list, with no wordlist); (c) a post-denial non-public same-credential/principal `memberAlive`; (d) a post-denial 2xx probe with the same carrier and `nonCredHeadersMatch`; (e) no intervening grant/mutation (the shared window check). |
| C49-M2-2 | `extractPrincipalSelfIds`            | `user_id` / `member_id` subject keys, `login` attribute, and `payload` / `profile` / `account` envelopes. Canonical tenant-container FKs (`account_id` / `org_id` / `tenant_id` / `workspace_id`, exact keys) are exempt from the foreign-FK veto only when their value equals the attested tenant. Any other FK still vetoes, and tenant-valued IDs are never self-IDs.                                                                                                                                                                                                                                                  |
| C49-M2-3 | `guarded401DenialGap` (R3-05 review) | Any same-principal (same `canonicalActor` or same credential value) non-read exchange between the member `401` and the probe fails closed (`sibling_401_denial_unguarded`): an in-session step-up / re-authentication can clear a `401` without rotating the credential. Pin: `r305-c32-review-c49-401-in-session-stepup-fp`.                                                                                                                                                                                                                                                                                             |
| C49-M2-4 | `authCarrierKind` (C49 Move 1 adapt) | Carrier headers come from the exchange's own principal-credential predicate (`credentialHeaderEntries`: canonical `CREDENTIAL_HEADERS` + kernel floor + that exchange's broker-attested custody names), replacing the deleted static `AUTH_HDR_KEYS`. An unattested custom token header is never a carrier and an exchange with no admitted credential header has no carrier, so guard (a) never matches (fail closed); cookie-name and Authorization-scheme kind derivation unchanged. Pin: `r305-c32-review-c49-401-unattested-custom-carrier-fp`.                                                                      |
| C49-M2-5 | `guarded401DenialGap` (2nd R3-05)    | A same-principal redirect (any `3xx` via `foldStatus`, or a `Location` / `x-nextjs-redirect` / `x-action-redirect` header) between the member `401` and the probe also fails closed (`sibling_401_denial_unguarded`): a read-classified magic-link / SSO-callback hop can clear an authentication-strength `401` without rotating the credential. Pin: `r305-c32-review-c49-401-redirect-reauth-fp`. |

## Pins

- `tests/rbac-401-denial-witness-kernel.test.ts`: `c49_fp_401_expired_session`, `c49_fp_401_carrier_or_mfa_mismatch`,
  `c49_fp_non_user_entity_with_tenant_fk` (all fail closed), plus the Chatwoot-style 401 + `/profile` TP.
- Verdict flip: `tests/intra-tenant-rbac-dynamic-premises.test.ts` bare-401 sibling loop entry (now guarded-confirmable).

## Residual risk for the R3-05 reviewer

- With exact snake-case tenant FKs exempt, a membership/invite row `{id, email, org_id: <tenant>}` that is the member's
  ONLY id-free same-credential read is now read as a principal record. The camelCase pin
  `r305-c32-review-membership-role-only-forged-subject-fp` still rejects (key not exempt), and any second principal read
  (e.g. `/me`) yields two self-IDs and fails closed.
- `server_page_gate` still accepts an unguarded 401 via `outcomeIsAuthDenial` (pre-existing; out of this lease).
- C49-M2-4 residual: legacy custody names (`x-token`, `api-key`, `private-token`, `x-api-key`, ...) still count as
  carriers when unattested, by main's `KERNEL_CRED_FLOOR` / `CREDENTIAL_HEADERS` design ("attestation only adds"); the RBAC
  oracle's fact graph (`tenancy-visibility.ts`) does not thread `attestedAuthHeaders`, so attested custom carriers are
  only reachable once that producer edge exists (out of this lease).
- R3-05 review residual: a non-redirecting GET-shaped in-session step-up (read-classified `2xx`, e.g. a `?code=` query on
  an id-free read, possibly the `memberAlive` itself) between the `401` and the probe is not detected; non-redirect reads
  are not rejected because sliding-session apps emit `Set-Cookie` on ordinary reads. Redirecting reads fail closed (C49-M2-5).
