# BL-DELETE-PUBLIC-INTAKE-SEGMENTS

Follows `cdb739a4` (differential `sameRequestModuloCredentials` + authenticated-2xx sibling witness).

## Defect

`src/server/kernel/support/missing-authentication.ts` gated its non-public premise on the English URL-segment
wordlist `PUBLIC_INTAKE_SEGMENTS`: a deeper any-verb sub-route guard counted as a premise unless a probed segment
named a public intake (`forms`, `client`, `submit`, ...). The verdict was therefore rename-dependent: an anonymous
`POST /api/v1/zq/env_A/qx` beside an auth-dependent `GET /api/v1/zq/env_A/entries/1` confirmed, while the identical
shape spelled `/forms/submit` rejected. Public write + private read under one namespace is by design, so the
neutral spelling was a clean-twin false positive.

## Fix (structural, no new vocabulary)

- Delete `PUBLIC_INTAKE_SEGMENTS` + `isPublicIntakeRoute`.
- Delete the deeper any-verb sub-route premise. The only premise is an auth-dependent credential-free 401/403 /
  login bounce on a **same-verb direct sibling** (same parent namespace, >= 2 non-version segments), witnessed by an
  authenticated same-request 2xx.
- Static guard: `tests/no-url-wordlist-guard.test.ts` bans both identifiers in `src/server/`.

## Verdict impact

- FP closed: cross-verb / deeper guard premises under any segment name (pinned in
  `tests/kernel-missing-auth-soundness-and-fns.test.ts`, fails on base for `zq`).
- Accepted FN: `tests/missing-authentication-boundary.test.ts` nested-GET upload twin flips CONFIRMED -> REJECTED;
  it is structurally identical to the public-form clean twin. Same-verb sibling TPs
  (`missing-auth-upload-persisted-tp`) are unchanged.
- `/public/` stays rejected earlier by the shared `PUBLIC_ROUTE_RE` share-link gate (out of scope, `oracle-invariants.ts`).
