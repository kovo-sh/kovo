# BH109 bug hunt: capability-unlock bracket binding and forged-credential custody (audit ID ledger)

- Date: 2026-12-11
- Scope: the `authority_twin_mass_assign` `capability_unlock` premise gate
  (`kernel/oracles/protocol-state-mass-premise.ts` `capabilityUnlockProven`) and the prove-host `jwt_oauth_bypass`
  forged-arm custody (`coding-prove/prove-protocol-wire-credentials.ts` `presentsRoundIssuedCredential`, wired in
  `coding-prove/prove-protocol-state-settlement.ts`). The first is a kernel change and goes through the R3-05 lane.
  The second changes only the host adapter: `evaluateJwtOauthBypass` sees only the three cited arms, never the
  response that issued a credential, so the fact has to come from the host transcript.
- Framing: defensive verification-kernel QA (`0` FP on clean twins).

## Audit IDs

| ID                                     | Surface                                                  | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                          | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH109-UNLOCK-BRACKET-OPAQUE-OPERATION  | `capabilityUnlockProven` (denied-before / granted-after) | The bracket was bound only by raw `operationKey` and canonical args. Two unrelated GraphQL documents that both decode to the codec sentinel `POST /graphql#gql:truncated` with args `{}` (multi-operation documents without `operationName`, or documents over `maxDocumentChars`) matched, so a 403 on one operation and a 200 on another proved `capability_unlock` and `authority_twin_mass_assign` confirmed a field that is not restricted. | The bracket now binds through `bindEvidence([operationRequirement(denied, granted)])`, the shared operation-binding primitive. It treats codec sentinel opIds (`gql:truncated`, unknown persisted queries, overflow tails, oversized) as unobserved, and also checks transport, origin and repeated-key carriers. Canonical args equality is kept. Pins: `tests/mass-assign-capability-unlock-opaque-gql-bracket.test.ts` (ambiguous and over-budget variants) and corpus `r3-05-mass-assign-unlock-opaque-gql-sentinel-fp`. Both confirm on main and reject after the fix. The REST clean twin still confirms.                                                                  |
| BH109-JWT-FORGED-ARM-ISSUED-CREDENTIAL | prove-host `jwt_oauth_bypass` forged-arm custody         | Whether the probe credential was forged rested on the worker-declared `tamperKind`. The host only vouched for real in-run tokens on `authorization` (`ephemeral_observed`). A caller-set `x-auth-token` / API-key header carrying a key the app itself issued in the round (read by a persona, replayed anonymously) passed `isCredentialFreeForgedArm`, and the kernel confirmed "forged credential accepted" on a strict app.                  | `presentsRoundIssuedCredential`: a probe whose presented credential value (or its token after an auth scheme) occurs as a whole token in any response body or header the host recorded earlier in the round, for any persona, is a custody gap (`missing_protocol_state_custody`) before the kernel runs. A whole-token match means a strict part of an issued token (for example a JWT with its signature stripped) stays forged. Pins: `tests/prove-jwt-bypass-issued-api-key-custody.test.ts` (real seam -> prove host -> broker -> loopback -> kernel). The issued-key replay confirms on main and rejects after the fix. A never-issued key on the lax twin still confirms. |

## R3-05 review

- Round 1 (`claude-opus-5-5`, fresh session): authored `r3-05-mass-assign-review-unlock-sentinel-carriers-fp`
  (GraphQL batch overflow tails, invalid persisted-query envelopes, and a REST repeated-key body; each confirms on
  main and rejects after the fix). It found bypasses that predate this fix: same-opId GraphQL brackets that differ
  only in inline literal arguments or in the selection set (the codec decodes args only from `variables`), and
  brackets that differ only in a non-credential header that selects the action. Guard: the bracket must replay one
  request. That means a `requestPlane` requirement in the same `bindEvidence` call, plus equal decoded args and an
  equal canonical body. Pinned as `gql-inline-literal-args-bracket-fp`, `gql-selection-set-bracket-fp` and
  `header-selected-action-bracket-fp` in `r3-05-mass-assign-unlock-opaque-gql-sentinel-fp`.
- Host side, from the same review: JSON responses now match on parsed leaves (string and number values, object keys),
  so escaped forms decode and a JSON `null` is not a token. Values reflected from the request are still counted as
  issued, on purpose: an app may register a script-chosen value as a real key, so excluding reflections would reopen
  the false positive. The cost is a false negative when an app echoes a forged value.
- Round 2 (`claude-opus-5-5`, fresh session): authored `r3-05-mass-assign-review2-unlock-request-carriers-fp`.
  Its variants are a query-to-body argument relocation, top-level array bodies, and an `Accept`-selected format.
  Each confirms on main and rejects after the fix. The round found more bypasses that predate this fix: a query
  value hidden by a body key of the same name, repeated query keys, non-JSON text bodies (which `canonicalJson`
  collapses to the no-body marker), `__proto__` body keys (which `canonicalJson` drops), case-colliding header names,
  and trailing-slash routes. Guard: the bracket is an exact replay. The `bindEvidence` operation and plane binding is
  joined in one conjunction with raw `pathAndQuery` equality and exact `JSON.stringify` body equality, and either arm
  carrying case-colliding header names fails closed. Each bypass is pinned in
  `r3-05-mass-assign-unlock-opaque-gql-sentinel-fp`. The host credential match now splits presented values into
  pieces. A leading bare auth-scheme word is dropped, so a `token_type: "Bearer"` leaf never matches. The other
  pieces are `key=value` values, quoted parameters, and the secret of a `Basic` pair. Header values are also checked
  percent-decoded, and raw bodies with `\/` unescaped.
- Round 3 (`claude-opus-5-5`, fresh session): authored `r3-05-mass-assign-review3-unlock-replay-shape-fp`. Its
  variants are an empty presence-flag header, a header with an inner-space difference, a `null` body versus no body,
  and a string-literal body versus an object body. Each confirms on main and rejects after the fix. It found no
  regression, and the required case holds: a tampered JWT after a login response with `token_type: "Bearer"` stays
  forged. The reviewer's verdict stayed REQUEST_CHANGES because of pre-existing host-shaping gaps, which are listed as
  follow-ups below. Host fixes from this round: the raw body is always searched, not only the parsed JSON leaves
  (lossy parsed views, numbers above 2^53). A `Basic` user name is matched as well, so an API key sent as the user
  counts. Presented pieces are also checked percent-decoded.
- Round 4 (`claude-opus-5-5`, fresh session): authored `r3-05-mass-assign-review4-unlock-volatile-header-fp`. The
  request plane drops volatile transport headers, so a bracket that differed only in a `user-agent` the app branches
  on (or one sent on the denied arm only, or a correlation id) still proved an unlock. Guard: volatile headers apart
  from the broker-stamped `x-kovo-trace-id` must repeat verbatim, the same rule `recordsBindDifferential` applies.
  Each variant confirms before the guard and rejects after it; the clean twin with identical volatile headers and
  differing trace ids still confirms. The decoded-args equality check was replaced, not kept: args are a function
  of the now exactly bound origin, target, body and header plane.
- Follow-up (out of lease, pre-existing): the prove settlement builds each arm's `requestJson` with `requestJsonOf`.
  That turns any non-JSON, non-form body into `undefined` (text, XML, multipart, malformed JSON), and it parses JSON,
  so duplicate keys and number spellings collapse. Two distinct non-JSON bracket bodies therefore reach the kernel
  identical. Fix: put a host-recorded raw request-body digest on `ProtocolExchange` and require it present and equal
  across the bracket. This is a shared kernel input change, so it needs its own R3-05 stream.
- Follow-up (pre-existing): an empty-valued credential header changes neither the non-credential header plane nor
  the host credential fingerprint. `JSON.stringify` serializes a non-finite number like `null` and `-0` like `0`.
  Bind header presence and the raw body digest (above) to close both.
- Follow-up (host, accepted false positive window): the issued-credential match is case-sensitive. Matching
  case-insensitively would treat a tampered JWT whose signature differs only in letter case as issued. A hex key
  replayed with different case therefore still reads as forged. Credentials issued outside the round transcript
  (browser, WebSocket, earlier rounds) are not seen either.
- Follow-up (out of lease): `protocol-state-helpers.ts` `canonicalJson` builds its sorted copy with plain property
  writes, so a `__proto__` key vanishes from the output, and any non-JSON string collapses to the no-body marker.
  Every other caller that compares `canonicalJson` output inherits both gaps. Fix the shared helper with
  own-property writes in its own R3-05 stream.

## Notes

- Residual (out of scope): a credential the worker saw during exploration and hardcoded into a later prove script
  is not in the round transcript. Covering it needs a run-scoped broker registry of response-observed values for
  every caller-settable credential header (today only bearer tokens sealed through `ephemeral_observed`). Ticket a
  boundary follow-up.
- `tamperKind` stays a worker-declared label. The host does not attest the tamper itself, only that the presented
  credential was never issued in the round and that the forged arm carries no other credential.
