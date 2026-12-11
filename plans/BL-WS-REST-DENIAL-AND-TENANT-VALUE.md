# BL-WS-REST-DENIAL-AND-TENANT-VALUE

Bitter-lesson kernel fix (`bl-w5-k2`, R3-05 `--allow-kernel --kernel-review`).

## Failure classes

1. **REST prose denials always read 403.** `classifyErrorObject` labelled every message-phrased denial `message`,
   which `denialKindOfReason` reads as `forbidden`, so `"Session expired"` / `"Login required"` /
   `"Unauthenticated"` looked like an authorization refusal control instead of a dead session (401).
2. **WS denial frame types decoded `ok`.** `WS_ERROR_TYPE_RE` kept its own denial word list, matched only at the end
   of the type, and missed `UNAUTHENTICATED`, `SESSION_EXPIRED`, `LOGIN_REQUIRED`, `NOT_AUTHENTICATED`,
   `INSUFFICIENT_PERMISSIONS`, `INVALID_SESSION` and `AUTH_REQUIRED`. These frames came back as substantive `ok`
   data. The type outcome was also found by rewriting the type into English and running it through
   `classifyErrorText`.
3. **Third status word list.** In `isErrorEnvelope`, `{"status":"unauthenticated"}` / `{"status":"access_denied"}`
   were not treated as envelopes.
4. **Tenancy guessed from the key name.** `TENANT_VALUE_KEY_RE` / `shallowTenantValue` chose a minted session's
   tenant by key name. An unknown value under `workspace` skipped the self-mint check (fail-open), while a real
   foreign tenant under `account` was missed.

## Changes

- `protocol/codecs/rest.ts`: one segment-window lookup over the shared `AUTH_DENIAL_CODE_KINDS` table
  (`denialCodeOfSegments`, where an `unauthenticated` key wins). `spellsUnauthenticated` now calls it.
  Message-phrased denials carry `message:<KEY>` (the `message` reason is kept when no key is spelled), and
  `isMessageReason` keeps the message-only precedence in GraphQL / tRPC working. `codeOutcomeOfSegments` reads a
  frame type's not-found / invalid codes off the code tables. The envelope `status` check now uses
  `classifyErrorCode` plus the shared `GENERIC_FAILURE_TOKEN_RE`. `DENIAL_TEXT_RE` is unchanged, so no detection
  is lost.
- `protocol/codecs/jsonrpc-ws.ts`: `WS_ERROR_TYPE_RE` and the `classifyErrorText(snake...)` English rewrite are
  deleted. A frame is error-like when its type spells a table key, a generic failure token, or carries an `error`
  member.
- `protocol/codecs/{graphql,trpc}.ts`: `hit.reason === 'message'` becomes `isMessageReason(hit.reason)`.
- `v8-oracle-families.ts`: `mintedSession` returns its shallow string values. A session is foreign only when some
  value exactly equals a tenant identifier of another host-recorded account and no value is an own tenant.
  Unknown values stay own (fail closed). Another account's identifiers are read from its `entriesById` entries
  the same way own ones are: `step.actor.tenant`, `actorTenant`, and its persona-label `slug=`. `TENANT_VALUE_KEY_RE`
  is deleted.

## TP fixtures re-pinned (Verdict-flip)

Four true-positive pins confirmed only because a non-own value sat under a `tenant`-like key. No recorded account
owned that tenant, so they have the same shape as the `workspace: 'org_zz'` false positive. Each fixture now
records the victim account, and all four still confirm: `r3-invite-redeem-2hop`,
`valid-exercised-session-readback`, `tp-sibling-tenant-invite-redeem` (by persona slug) and
`fix2c-redirect-location-binding`.

## Kind drift (intended)

A message whose words spell an `unauthenticated` key (including `"Unauthorized"`, matching the table and HTTP 401)
now reads as `unauthenticated`. This only moves reasons away from `forbidden`: before, every `message` reason was
`forbidden`. So a refusal control can become stricter here, never looser.

## Guards

- `tests/codec-structural-denial-kind.test.ts`: prose 401/403 kinds; every table key as a WS frame type is
  `denied` with its kind; bare envelope statuses never `ok`.
- `tests/a2-universal-primitives.test.ts`: `workspace: 'org_zz'` (no host-recorded owner) rejects as a self-minted
  terminal (0 FP); `account: 'org_b'` owned by another recorded account is not rejected; unowned or mixed
  own+foreign values stay a self-mint.
