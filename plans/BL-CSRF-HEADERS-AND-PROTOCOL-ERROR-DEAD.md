# BL-CSRF-HEADERS-AND-PROTOCOL-ERROR-DEAD

Bitter-lesson kernel cleanup (`bl-w3-k2`, R3-05 `--allow-kernel --kernel-review`).

## Failure classes

1. **Drifted anti-forgery header lists.** Four hand-maintained subsets (shaping deny-set, session-capture replay,
   CSRF response carriers, captured-wire vault) disagreed: Django `X-CSRFToken` was absent from the shaping deny-set
   and session capture, so it could be attested as a principal credential and was dropped by browser capture.
2. **Hidden-field selection.** `firstHiddenCsrfField` returned the first stem-matched hidden input, so an earlier
   `invite_token` shadowed the real `_csrf` field and submits echoed the wrong token (false 403 denials).
3. **Dead protocol tables.** Only the RFC 6749 §4.1.2.1 + OIDC §3.1.2.6 families of `PROTOCOL_ERROR_CODES` had a
   production reader; five families (token, bearer, device, two SAML status tiers) were dead.

## Changes

- `core/http/credential-headers.ts`: canonical `ANTI_FORGERY_HEADER_NAMES` (5 names) feeds
  `NON_CREDENTIAL_SHAPING_HEADERS` and `SESSION_CAPTURE_REPLAY_HEADERS`.
- `core/http/csrf-extract.ts`: `CSRF_RESPONSE_HEADER_NAMES` reuses the canonical list; exact canonical hidden field
  names win, the `/csrf|xsrf|token/` stem is a fallback only.
- `engine/captured-wire-vault.ts`: `CSRF_HEADER_NAMES` derives from the canonical list; the redundant
  `CREDENTIAL_HEADER_NAMES` subset (covered by `SENSITIVE_HTTP_HEADER_RE`) is deleted.
- `core/http/auth-custody-facts.ts`: one private `AUTHORIZATION_RESPONSE_ERROR_CODES` set replaces
  `PROTOCOL_ERROR_CODES` / `ProtocolErrorFamily` / `isProtocolErrorCode`.

## Guards

- `tests/auth-token-csrf-single-path.test.ts`: canonical-field precedence + every anti-forgery name is shaping,
  session-captured, and vault-dropped.
- `tests/auth-custody-facts.test.ts`: `login_required` registers; `invalid_grant` / `invalid_token` do not.
