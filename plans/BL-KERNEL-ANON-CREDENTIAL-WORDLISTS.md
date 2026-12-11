# BL-KERNEL-ANON-CREDENTIAL-WORDLISTS: kernel anon-actor and credential-header lists use shared helpers (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel wordlist deletion in `kernel/support/text-export-evidence.ts`. Kernel lane (R3-05)
  applies. The other audited rows stay in place for the reasons below.
- Framing: defensive verification-kernel QA. A private alias table or header list must never disagree with the shared
  core vocabulary in the confirming direction (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                                                       | Defect                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                                                           |
| ----------------------------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BL-KERNEL-ANON-CREDENTIAL-WORDLISTS | `text-export-evidence.ts` `nonPathRequestValues` (`AUTH_HEADER_RE` exclusion) | The owner-corroboration replay detection dropped credential-header values (via the private 4-name `AUTH_HEADER_RE`). So an owner read that replayed an attacker-obtained `x-auth-token` value counted as independent, principal-bound corroboration. | Replay detection keeps every header value, which can only add owner exclusions. Corpus FP pin `kcsv-foreign-path-owner-replays-attacker-auth-header-denial-row-fp` confirms on main and rejects after (`terminal_impact_unproven`). TP `kcsv-foreign-path-text-export-baseline-differential-tp` still confirms. |

## R3-05 review hardening

- `nonPathRequestValues` also reads the bare token inside a framed header credential (`framedCredentialValues`:
  `<scheme> <token>` and `name=<token>` pairs, never the scheme word). The whole-value-only read missed an owner read
  replaying the attacker-obtained token as `Bearer <token>` or as a cookie pair. That read confirmed on the branch tip.
  The change only adds exclusion values. Rejecting pin: `kcsv-owner-replays-obtained-bearer-scheme-credential-opus-fp`.
- Second R3-05 review (claude-opus-5-5): `framedCredentialValues` also unwraps one RFC quoted-string layer
  (`sid="<token>"`, `Bearer "<token>"`, `Token token="<token>"`), splits auth-param pairs on `,` as well as `;`, and
  reads the decoded `user:pass` parts of a `Basic` credential. Each framing still confirmed an owner read replaying the
  attacker-obtained token. Exclusion-only. Rejecting pins: `kcsv-owner-replays-obtained-quoted-cookie-credential-opus-fp`,
  `kcsv-owner-replays-obtained-basic-credential-opus-fp`.

## Rows left in place (`Vestigial-skip`)

- `text-export-evidence.ts` `AUTH_HEADER_RE` in `extractActorProfile.hasAuthHeader`: R3-05 review (claude-opus-5-5)
  rejected the swap to `exchangeAuthHeaderPredicate`. The wider set turns an `auth: 'none'`-labelled owner that carries
  `x-access-token` (or a similar header) into an authenticated corroborating owner. `isOwnerCorroborated` never checks
  that the owner's credential values differ from the terminal's, so an owner replaying the attacker's own token
  reproduced the denial row and confirmed. The same gap is already reachable on main with a bearer-labelled owner.
  Follow-up: an owner/terminal credential-value overlap veto in `isOwnerCorroborated`, then widen `hasAuthHeader`.
  Rejecting pin: `kcsv-owner-anon-label-replays-obtained-access-token-opus-fp`.

- `credential-provenance.ts` `ANON_ACTOR_RE` (`guest` -> named actor): R3-05 review (claude-opus-5-5) rejected the
  isolated swap. `composite-receipt.ts` `ANON_RE` (plus the copies in `composite-terminal.ts`,
  `stale-privilege-guard.ts`, and `missing-authentication.ts`) still reads `guest|unauth` as anonymous for actor
  continuity. Once `isAnonEquivalentEntry` stopped matching, the public/anon-equivalent 2xx veto
  (`composite-receipt.ts` ~3513) lifted, and a credential-less `guest` 2xx twin newly confirmed. The `guest` change
  has to move every kernel actor list to `isUnauthenticatedPersonaId` in one change. That includes
  `composite-receipt.ts`, which is off-lease with 0 lines of headroom. Rejecting pin:
  `kern-guest-label-credentialless-public-2xx-veto-lift-opus-fp` (it confirms on the reviewed swap and rejects here).

- `text-export-evidence.ts` `ANON_ACTOR_RE`: also matches `public` / `none` / `null` / `unknown`, which the core alias
  table doesn't. Those entries do real work: as named handles they would qualify a placeholder-labelled exchange as a
  foreign-owner corroboration persona (`isOwnerCorroborated`), which loosens a confirming path. Collapsing them needs a
  host-attested persona fact, not a second placeholder list.
- `credential-provenance.ts` `CREDENTIAL_HEADER_RE`: it matches more than `exchangeAuthHeaderPredicate` plus
  `isRedactionCandidateHeader` (e.g. `x-api-id`, `x-access`, `x-jwt`, `accesskey`). Dropping those names would make an
  anon probe that carries them read as credential-less (`isCredentiallessEntry` -> missing-authentication), or a
  sentinel probe read as sentinel-only.
- `victim-setup-idor.ts` `CRED_REQ_HDR_RE` / `isUnauthenticatedEntry`: `isCredentiallessEntry` is narrower. It rejects
  `auth: 'none'` and any role or tenant label, and it lacks the anti-forgery names. The predicate feeds both the
  global public-route veto (where a narrower predicate drops vetoes) and the anon denied control (where a broader one
  admits controls), so no swap is safe in both directions.
- `victim-setup-idor.ts` `PLAIN_TEXT_DENIAL_RE` / `DENIAL_STRING_VAL_RE`: `classifyErrorText` lives in
  `protocol/codecs/rest.ts`, which the codec-spine ban keeps out of kernel invariants. Its grammar also differs:
  unanchored, plus `not_found` / `invalid` outcomes, minus numeric `401/403/404` and `please log in`. The swap would
  move the denied-control admission set.
