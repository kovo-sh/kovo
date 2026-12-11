# Open redirect on an unsafe method must be cross-site deliverable (audit ID ledger)

- Date: 2026-12-11
- Scope: the `header_contract` `open_redirect` sub-rule (`kernel/oracles/header-contract.ts` `evaluateOpenRedirect`).
  Confirmation-kernel bytes change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A redirect that only the victim's own same-site session can trigger is a
  self-redirect, not an open redirect (`0` FP).

## Audit IDs

| ID                         | Surface                | Defect (false positive)                                                                                                                                                                                                                                     | Guard                       |
| -------------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| OPEN-REDIRECT-CSRF-POST-FP | `evaluateOpenRedirect` | An unsafe-method (`POST`) variant that carried an anti-forgery request header and a same-origin `Origin` confirmed `open_redirect`. A cross-site page cannot forge that header (or a session-bound anti-forgery body token), so no attacker can deliver it. | `unsafeMethodDeliveryError` |

## Guard

`unsafeMethodDeliveryError` runs after every existing check, just before confirmation. `GET` / `HEAD` variants skip it,
because a link delivers them cross-site whatever headers the broker attached. Any other method must be what an
auto-submitted cross-site HTML `<form method=post>` sends:

1. `redirect_unsafe_method_csrf_protected` (lattice `flash_suppliable`): the variant carried an anti-forgery header
   (`ANTI_FORGERY_HEADER_NAMES`) or is not anonymous (`isAnonymousExchange`: a cookie, credential header or persona).
   Synchronizer and double-submit anti-forgery tokens are bound to a session the request carries, so a session-free
   request covers body tokens structurally, without a field-name wordlist. `SameSite` may also drop the session cookie
   on a cross-site POST.
2. `redirect_unsafe_method_not_form_deliverable` (lattice `flash_suppliable`): the request headers are unreadable, the
   method is not `POST`, the request lacks exactly one form enctype `Content-Type` (`application/x-www-form-urlencoded`,
   `multipart/form-data`, `text/plain`; JSON needs a CORS preflight), or the request carried a non-empty header a form
   never sets (anything outside the browser-simple set plus `Content-Type`).
3. `redirect_unsafe_method_not_form_deliverable` (R3-05 review): the variant lacks the provenance a real cross-site form
   sends: exactly one `Origin` that is the opaque `null` or cross-site to the target (fail-closed site key: last two
   host labels), `Sec-Fetch-Site: cross-site` when present, and no same-site `Referer`. Origin and fetch-metadata CSRF
   checks (SvelteKit, Hono `csrf()`, Go `CrossOriginProtection`) pass a same-origin or `Origin`-less probe yet block a
   real cross-site form, so such a probe is only a self-redirect.

Both are resendable: the agent re-sends the variant and control as a credential-free form POST. A CSRF-protected
endpoint then refuses it, and an unprotected one confirms.

## Accepted residuals

- A body anti-forgery token bound to neither a session nor a request header (for example, one bound to the client IP)
  is not detected. A token like that is replayable by any attacker who fetches it from the same network position.
- A browser-witnessed cross-site form navigation is not an admission path yet. No host producer exists, so adding an
  optional witness field would be hollow wiring. Authenticated-only POST redirects stay unconfirmed until one does.

- An origin allowlist that happens to admit the cross-site `Origin` the agent chose is not detected. `Origin: null` (a
  sandboxed-frame form, which any attacker can deliver) avoids it.

## Pins

- `tests/kernel-open-redirect-csrf-post-fp.test.ts`: anti-forgery header, session-bound body token, persona, JSON,
  PUT, custom header and empty `Content-Type` reject. A GET `next` redirect with a broker-attached anti-forgery header
  and session, and credential-free form POSTs in all three enctypes, confirm.
- `tests/parity/corpus/r305-c23-fp-open-redirect-csrf-post.json`: six rejecting FP pins and two clean twins, run by
  the c23 pin runner (the `c23-` name is required for the runner to pick it up).
- `tests/parity/corpus/r305-c23-fp-open-redirect-post-same-site-origin.json` (R3-05 review): same-origin `Origin` and
  `Referer`, no `Origin`, sibling-subdomain `Origin`, `null` `Origin` with same-origin `Sec-Fetch-Site` or `Referer`,
  and duplicate `Origin` values reject; `null` and unrelated cross-site `Origin` form POSTs confirm.
