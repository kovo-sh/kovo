# BL-UNIFY-FLIGHT-REST-AUTH-DENIAL: one auth-redirect target + one denial-code table for Flight and REST

- Date: 2026-12-10
- Stream: `bl-w3-k1` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`, R3-05 `--allow-kernel --kernel-review`)
- Scope: `core/http/next-flight.ts`, `protocol/codecs/rest.ts`, `core/http/flight-framing.ts`, `core/http/xml-wire-codec.ts`.
  No new kernel files. The manifest file set is unchanged (117); only `auth-custody-facts.ts` `reachableFrom` metadata
  grows because `next-flight.ts` now calls `matchAuthWireSink`.

## Audit IDs

### BL-UNIFY-FLIGHT-REST-AUTH-DENIAL

- **Surface (L1, auth redirect):** there were two auth-redirect grammars. `next-flight.ts::isAuthRedirectTarget` was a
  leading-segment check that required the same origin. `rest.ts::authPath` / `AUTH_REDIRECT_SEG_RE` matched an auth
  word in any segment and ignored the origin. That made REST read `/docs/auth/overview`, `/products/sso` and
  `/dashboard/login` as login walls (control-arm FP fuel). Next, meanwhile, rejected every cross-origin IdP redirect,
  including real OAuth `authorize?response_type=code&client_id=...` hops (FN).
- **Fix (L1):** `next-flight.ts` exports the canonical `isAuthRedirectTarget(target, requestOrigin?)`:
  1. Protocol grammar comes first. If `matchAuthWireSink({ method: 'GET', url, body: null })` returns
     `oauth2_authorization_request` or `saml2_message`, the target is an auth redirect at any origin. An authorization
     _response_ (`code` + `state`) is not.
  2. Otherwise, one positional same-origin check (Next's narrower rule: a leading, optionally locale-prefixed
     login/auth route). Each segment has `;matrix` parameters and a short file extension stripped. A SPA `#/login` or
     `#!/login` fragment is read too. Absolute URLs need `requestOrigin`. Without it, only path-only locations are read.
  - `rest.ts::isAuthRedirect` delegates to it, so the `socketio.ts` and `jsonrpc-ws.ts` callers are unchanged.
    `AUTH_REDIRECT_SEG_RE` and `authPath` are deleted.
- **Surface (L6, denial codes):** `rest.ts::DENIAL_CODE_KINDS` and `next-flight.ts::EXPLICIT_AUTH_DENIAL_CODE_RE` were
  two drifting lists. Flight lacked `INSUFFICIENT_PERMISSIONS`, so `1:{"code":"INSUFFICIENT_PERMISSIONS"}` in a 200
  Flight stream read as `success`. REST lacked `INVALID_SESSION`.
- **Fix (L6):** the one table is `next-flight.ts::AUTH_DENIAL_CODE_KINDS` (plus `INVALID_SESSION: 'unauthenticated'`).
  - Flight uses an exact, case-insensitive `Object.hasOwn` lookup on it.
  - `rest.ts` imports it for `DENIAL_CODES`, the segment span and the unauthenticated-only segments.
  - Phase-2 prose-regex deletion is out of scope.
- **Cleanups:**
  - `next-flight.ts` no longer re-exports `readFlightRows` / `headerCI`, which were test-only.
  - `MAX_FLIGHT_BODY_CHARS` is now module-private, and the stale `flight-framing.ts` header is fixed.
  - `xml-wire-codec.ts` uses `headerCI` instead of a private `mediaTypeOf`.
- **Ratchets:** semantic-regex `next-flight.ts` 4 -> 3 and `rest.ts` 2+1 -> 1. arbitrary-caps `CORE-WORDLIST-REGEX`
  `next-flight.ts` 6 -> 5 and `rest.ts` 1 -> 0.
- **Re-pins (REST narrowing, fail-safe direction):** `tests/codec-hardening-rest-ws-ir.test.ts` now expects `false`
  for these targets:
  - `/products/sso` and `/dashboard/login` (deep pages)
  - `//idp.example/login` (protocol-relative)
  - origin-less absolute targets that carry no OAuth/SAML grammar
    The IdP `yes` pins now carry `response_type` + `client_id`. `tests/typed-outcome.test.ts` gets the same change: an
    origin-less `https://idp/oauth2/authorize` folds `redirect:other` and the grammar-bearing form folds `auth_sink`.
    `INVALID_SESSION` joins the explicit unauthenticated partition.
- **Polarity (for the R3-05 reviewer):** the narrowing is not one-directional.
  - Fail-safe consumers: control-arm denial readers (fact-graph `auth_redirect`, victim-setup control,
    `dual-principal-binding::isTokenDenied` / `isAnonCallbackDenied`, `missing-authentication::isAuthSinkBounce`) see
    fewer denied controls.
  - Permissive consumer: `dual-principal-binding::isActionSuccess` (redeem / grantor callback) counts any
    non-`auth_sink` 3xx as success. A redeem/callback bounced to a deep `/x/login` or to a grammar-less cross-origin
    IdP URL now reads as success. That oracle still needs its paired denied control, the custody window and the
    before/after readback, so a lone misread does not confirm.
  - Follow-up if the reviewer wants it closed: make the redirect fold tri-state, so an ambiguous auth-word hop is
    neither success nor denial. That touches `typed-outcome.ts` and is outside this lease.
- **Pins:** `tests/codec-structural-denial-kind.test.ts` (<1s).
  - REST `isAuthRedirect`, Next `classifyNextActionResponse` and the canonical primitive agree on every target.
  - Cross-origin IdP grammar is accepted and authorization responses are not.
  - The Flight 200 `INSUFFICIENT_PERMISSIONS` row is `rsc_auth_denial`.
  - Every table key is a denial in both Flight and REST, and `DENIAL_CODES` equals the table keys.

## R3-05 review (claude-opus-5-5, 2026-12-10)

- **Defect fixed:** origin-less REST `isAuthRedirect` (used by `typed-outcome::classifyRedirect`) read every absolute
  `Location` without OAuth/SAML grammar as non-auth. An absolute same-origin login bounce (`https://app/login?next=…`,
  common from servers that emit absolute `Location` headers) then folded `redirect:other`, so it counted as
  `exchangeIsPostRedirectGet` and as `dual-principal-binding::isActionSuccess`. That is the permissive direction, not
  fail-safe. `rest.ts::isAuthRedirect` now reads absolute and protocol-relative hops positionally on their own origin.
  Deep pages (`/docs/auth/…`, `/products/sso`) stay non-auth at any origin. Next keeps the stricter same-origin rule,
  because its non-auth fold is a fail-closed `rsc_error`.
- **Pin:** `tests/parity/corpus/r305-k4-redeem-absolute-login-bounce-fp.json` rejects with `redeem_not_successful`.
  It confirmed on the pre-review branch.
- **Open follow-up (not blocking; paired controls still required):** a relative deep `/admin/login`-style bounce still
  folds `redirect:other`, so it reads as a success to `isActionSuccess` / PRG. The tri-state redirect fold in
  `typed-outcome.ts` closes this.

## Post-merge fix-forward pmr-db2b383de466 (R6, 2026-12-10)

- **Defect:** an RFC 9110 relative-reference `Location` such as `login`, `./login`, `../login` or `#/login` failed open.
  `URL.parse` had no base, so `isAuthRedirectTarget` returned false. The REST, JSON-RPC-WS and Socket.IO 3xx folds then
  read the login bounce as `ok`. Path-absolute dot segments (`/x/../login`, `/%2e%2e/login`) also escaped, and
  `/login/../home` was forged as auth.
- **Fix:** `isAuthRedirectTarget` resolves every non-`//` reference with a single WHATWG
  `URL.parse(target, <requestOrigin | RELATIVE_REF_ORIGIN>/)`. A reference must stay same-origin to that base. Relative
  references are read from the root, because the request path is unknown. The OAuth/SAML grammar check uses the same
  base. REST `isAuthRedirect` reads backslash network-path hops on their own origin, as it already did for `//`.
- **Pins:** `r305-k4-redeem-relative-login-bounce-fp` and `r305-k4-redeem-dot-segment-login-bounce-fp` (both reject
  with `redeem_not_successful` and confirmed before this fix), plus `tests/codec-structural-denial-kind.test.ts` (<1s).
