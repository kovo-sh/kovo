# BH85 bug hunt: per-selection evidence-binding guard and role-differential / auth-bypass control binding (audit ID ledger)

- Date: 2026-12-11
- Scope: the C-BIND-2G static guard (`tests/kernel-evidence-binding-coverage.test.ts`,
  `scripts/evidence-binding-baseline.json`), `src/server/oracle-invariants.ts` (`sameRoute` callers that pick a
  denied peer control), `src/server/proof-receipt.ts` (`verifyAuthBypassReceipt`), and
  `src/server/kernel/support/evidence-binding.ts` (new `entryOperationRequirement`). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A denied control that is not bound to the probe's operation (and, for a
  peer denial, its exact object) is not evidence. Clean twins still confirm, so the clean path has 0 false negatives.

## Audit IDs

| ID                                                                                   | Surface                                              | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------------------------------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH85-SELECTION-BINDING-GUARD                                                         | C-BIND-2G guard                                      | The guard bound per function. A function that reached `bindEvidence` once passed even when it also picked a control by method and path, and comparator helpers not named by a selection verb (`sameRoute`, `ctlBound`, `isStaleGenSplit`) were never checked.                                                                                                                                           | Per-selection AST scan over every kernel-manifest function. A selection is a raw `===` / `!==` of two request-identity projections from distinct roots (a `method` / `route` / `pathAndQuery` / `operationKey` / `opId` read, a call, normalizer or local that carries one, or a helper whose return value projects one). Every call of a raw comparator (a helper whose returned value is such an unbound comparison) is a selection too. A selection binds only when a sibling `&&` conjunct reaches the binding layer. Functions holding an unbound selection are `exempt` (one-line reason) or `residualSelections` (ticketed). The residual reason states the exact unbound count, so a new raw selection in a ticketed function still fails. The baseline is exact (stale entries fail). Analyzer fixture: a function that binds elsewhere but selects through a raw comparator is flagged. |
| `src/server/oracle-invariants.ts:sameRoute:control-not-bound-to-operation`           | `assessAuthorizationImpact` (bfla, no declared role) | The same-tenant denied control that sets `roleDifferential` was picked by route string only. A member's 403 on DELETE, or on PATCH of a sibling object, under one route promoted a viewer's in-policy PATCH (persisted visibility change) to a vertical differential. `verifyReceipt` then treats `roleDifferential` as a verified boundary differential and skips the bound `isBoundPeerDenial` guard. | The `roleDifferential` denial, the cross-tenant `authenticatedPeerDenial`, the credential-pattern `hasDeniedSameRouteControl` and the read-disclosure `authPeerDenied` now bind through `sameImpactTarget` (the `bindEvidence` `impact_step` object dimension: same method, exact target, decoded operation and canonical arguments), the same contract `isBoundPeerDenial` uses. Unit pins: `tests/authz-role-differential-control-operation-binding.test.ts` (2 rejecting + 1 clean twin). Corpus: `bh85-bfla-role-differential-other-verb-denial-fp` (confirms on base, rejects on HEAD); clean twin `bfla-vertical-tp`.                                                                                                                                                                                                                                                                       |
| `src/server/proof-receipt.ts:verifyAuthBypassReceipt:control-not-bound-to-operation` | `verifyAuthBypassReceipt` denied-control selection   | Denied controls were chosen by `routeOf` + method only. On `POST /graphql` with a raw `application/graphql` body, an anonymous 401 on privileged operation A plus a 200 on public operation B with a bypass-looking header confirmed an auth bypass: the differential and `assertLegitimateControl` read only `requestJson`, so the differing operation text was invisible.                             | Each denied control must also bind the probe's decoded operation through `bindEvidence` (`entryOperationRequirement`, the `operation` dimension over the transcript entries' recorded requests, raw bodies included). Auth query or body parameters do not change the decoded operation, so `query` / `body` differentials still confirm. Unit pins: `tests/auth-bypass-graphql-operation-binding.test.ts` (raw variant fails on base, JSON and raw clean twins confirm).                                                                                                                                                                                                                                                                                                                                                                                                                         |

## Notes

- **Cycle constraint.** `oracle-invariants.ts` still cannot import `evidence-binding.ts` (C-BIND-2A-LAYERING: 62 new
  import cycles and a load-order TDZ). Its selections bind through `sameImpactTarget`, which the guard derives as a
  binding-layer member (a decision delegate of `bindEvidence`).
- **Kept on `sameRoute`.** `boundaryControlDenied` in `assessAuthorizationImpact` stays a route-level witness: a
  private sibling refused to the same caller is the pinned boundary evidence for a credential-pattern disclosure
  (`tests/suite-v6-auth-paging-and-verify.test.ts`, K=6 FP block). It also reads `roleDifferential` /
  `crossTenant`, so it is part of the `assessAuthorizationImpact` residual (BH86).
- **Corpus reach.** Corpus request bodies are `requestJson` only (request headers are carried), and the runner derives
  `route` from the concrete path. So the raw `application/graphql` auth-bypass variant and the sibling-object role variant cannot be expressed as
  corpus cases. The JSON GraphQL variant already rejects on base, because `authBypassRequestDifferential` refuses a
  differing `query` leaf. Those two pins stay unit pins at the adapter boundary.
- **Residuals (not fixed here).** The widened guard flags 105 functions, ticketed in `residualSelections`.
  `BH87-V8-SELECTION-BINDING` covers 14 in `v8-oracle-families.ts` / `v8-oracle-hydrate.ts`.
  `BH86-KERNEL-SELECTION-BINDING` covers every other kernel file. That includes `oracle-invariants.ts` /
  `proof-receipt.ts` / `composite-receipt.ts`, which the brief did not assign; BH86 is the nearest ticket.
  Every brief cross-check site inside the manifest is flagged:
  - `validateServerPageGate` (through `samePathAndQuery`)
  - `assessMissingAuthenticationDifferential`
  - `ctlBound`
  - `isRefusedMutationReadbackUnattributed`
  - `deriveBalanceConservationOperands`
  - `isStaleGenSplit`
  - `findPreMutationDeniedControl`
  - `evaluateOwnScopeTerminalGuard`

  `verify/leads/rejection-tap.ts::toHostExchange` is not in the kernel manifest (advisory lead admission). Its
  `operationKey !== probeOp` compares against a parameter, so it is outside this guard. BH86 should take it with an
  explicit lead-file scope.

- **Exemptions added.** `verifyAuthBypassReceipt`: its remaining raw checks hold the probe to the receipt target, not
  a citation. `authBypassRequestDifferential`: compares query and body leaves of an already operation-bound pair. Every
  exemption or residual whose function holds unbound selections states the exact count (`N raw selection(s)`), so a
  new raw selection inside a listed function still fails the guard.

## R3-05 review

- Round 1 (`claude-opus-5-5`, fresh session) REJECT.
  - **P0 (new on HEAD).** The role-differential denial had no order. A member's 404 on DELETE of a document, recorded
    after the viewer's own DELETE of it, confirmed a vertical differential: `sameImpactTarget` binds the request, not
    its order. Fixed: `sameTenantDenial` now requires the denial to precede a mutating probe, the `isBoundPeerDenial`
    ordering. `authenticatedPeerDenial` requires it too. Corpus `bh85-bfla-role-differential-post-probe-denial-fp`
    confirms on the round-1 tree and rejects on HEAD.
  - **P1 (pre-existing, same class).** On REST, `auth_bypass` still confirmed a denied control for another operation
    whenever the differing payload was invisible to `authBypassRequestDifferential`'s JSON leaf walk: a raw
    url-encoded form body, a leaf past depth 4, or an array item past 16. Fixed: unless a differing body leaf is
    seen, the two request payloads must be identical (canonical JSON, else the raw body). Otherwise the differential
    is unexplained and fails closed. Unit pins in `tests/auth-bypass-payload-differential.test.ts` (3 rejecting, all
    failing on the round-1 tree, plus clean twins: identical form or deep payloads, and a visible auth-parameter body
    change). Corpus `bh85-auth-bypass-deep-payload-operation-fp` confirms on the round-1 tree and rejects on HEAD.
  - **Reviewer bypass case:** `bh85-bfla-role-differential-other-argument-denial-fp`, a member PATCH denial with
    another body on the same object. It confirms on base and rejects on HEAD.
  - **Residuals (BH86):**
    - A method-override request header (`x-http-method-override`) still dispatches another operation on one REST
      route. Binding it without a header wordlist needs host-attested dispatch facts (BH36 notes).
    - A member's exact-request 404 (object visibility) or CSRF-header 403 still reads as role evidence.
    - `sameImpactTarget`'s byte-identical payload can lose a BFLA clean twin whose body carries a per-session nonce.
- **Known detector limits.**
  - It is name-structural, not type-aware, so a JSON leaf `path` is not an identity field (only `pathAndQuery` is).
  - A comparison against a plain parameter (`targetMethod`, `probeOp`) is not a projection, because the scan does
    not follow call-site dataflow.
  - A guard written as an early `return` before a raw comparison does not count as binding. Exempt it with a reason.
- **Out of lease, unflagged.** `assertLegitimateControl`'s bare anonymous ablation
  (`control-legitimacy.ts::isBareAnonymousAblationExchange`) still selects by method and route. It compares against
  parameters, so the scan misses it. In `auth_bypass` it runs only after the control is operation-bound. BH86 should
  bind it and widen the scan to parameter dataflow.
- Round 2 (`claude-opus-5-5`, fresh session) REJECT.
  - **Confirmed fixed.** The round-1 P0 is closed, and every clean twin still confirms: header, auth-parameter body
    and query bypasses, `bfla-vertical-tp`, and a read-probe role differential with the member denial recorded after
    the GET.
  - **Still open.** The round-1 P1 fix compared the payloads only when no body leaf differed. A visible differing
    auth-named leaf (`token`) masked an operation change hidden past the walk depth or width, and a raw form control
    still matched a JSON probe carrying only auth leaves.
  - **Fixed.** After removing auth-parameter values (refined in round 3), the two payloads must always be identical
    (a key-sorting `JSON.stringify` replacer). A JSON arm never matches a raw one. Unit pins in `tests/auth-bypass-payload-differential.test.ts` (2 more, both failing on the round-1-fix
    tree). Corpus `bh85-auth-bypass-auth-leaf-masks-deep-operation-fp` confirms on that tree and rejects on HEAD.
- Round 3 (`claude-opus-5-5`, fresh session) REJECT.
  - **P0 (regression from round 2).** Stripping the whole subtree under an auth-named key hid non-auth leaves past
    the walk: a `user: { … action }` wrapper at depth 5, `override: {…}`, and a 17th array item under
    `session: {…}`.
  - **P2 (FN).** A body-less control against a `{ token }` probe stopped confirming.
  - **Fixed.** An auth-named key is ignored only when its value is a primitive, or a one-level object whose entries
    are all auth-named primitives (the `{ credential: { token } }` twin). That check is linear, with no recursive
    walk. An absent body is `{}`.
  - **Pins.** Unit pins in `tests/auth-bypass-payload-differential.test.ts`: wrapper and array rejecting cases, plus
    flat-auth-object and body-less clean twins, all failing on the round-2 tree. Corpus
    `bh85-auth-bypass-auth-wrapper-hides-operation-fp` confirms on the round-2 tree and rejects on HEAD.
- Round 4 (`claude-opus-5-5`, fresh session) APPROVE. Every round-3 scenario rejects, and every clean twin confirms.
  The bypass case `bh85-bfla-role-differential-other-argument-denial-fp` confirms on base `070e486dd` and rejects
  on HEAD. Follow-ups for BH86, none of which can confirm a receipt:
  - **Stack depth.** A `requestJson` nested about 7,000 levels deep makes the `authFree` `JSON.stringify` replacer
    throw `RangeError` (base returned a verdict). The fix is to fail closed with `null`.
  - **Duplicate JSON keys** (pre-existing). When a JSON key repeats, the host keeps the raw `requestBody`.
    `payloadOf` should compare that body whenever it is present.
  - **Fail-closed false negatives.** A `{ token: [...] }` array, a two-level auth wrapper, and a harness-only
    `requestBody: "{}"` with no `requestJson` now reject.
- Round 5 (`claude-opus-5-5`, fresh session, independent R3-05 lane) APPROVE.
  - **Audit.** Every kernel-lane edit narrows an evidence predicate or adds a conjunct. `sameTenantDenial`,
    `authenticatedPeerDenial`, `hasDeniedSameRouteControl` and `authPeerDenied` are all evidence (none is a veto), so
    `sameRoute` → `sameImpactTarget` plus the ordering conjunct only removes accept paths. A missing
    `roleDifferential` falls through to the host readback derivation or a rejection. `verifyAuthBypassReceipt` gains a
    `bindEvidence` operation conjunct (origin compared; a repeated-key carrier or opaque opId is unobserved, so it fails
    closed). `authBypassRequestDifferential` gains one `return null`. `entryOperationRequirement` is a pure adapter
    over the existing `operationRequirement`.
  - **Reviewer bypass case:** `bh85-bfla-role-differential-other-query-denial-fp`. A member's 403 on the same method,
    route template and body, but with an extra query argument, confirms on base `070e486dd` (route excludes the
    query) and rejects on HEAD (exact normalized target).
