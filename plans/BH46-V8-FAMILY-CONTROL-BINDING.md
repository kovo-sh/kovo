# BH46 bug hunt: v8 oracle family controls and operands bound to request, principal and settled value (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/v8-oracle-families.ts` (`wireBindingError`, `wireControlError`, `wireImpactError`,
  `evaluateBatchPartialAuthz`), `src/server/v8-oracle-hydrate.ts` (`hydrateParserCache` header differential,
  `ECON_KEYS.fulfilled`), and a new pure kernel leaf `src/server/kernel/support/v8-family-evidence.ts` (`singleHeader` /
  `allHeaderStrings` moved out of families; `canonicalDiffHeaders` and `hasDuplicateJsonKeyInRaw` moved out of hydrate;
  new `responseCacheHit`, `custodyHeadersAgree`, `tenantSelectorsAgree`, `differentialBodiesBound`,
  `settledOrderOperands`).
  Confirmation-kernel change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. Each v8 family must judge only evidence bound to what it judges: the same
  concrete request, the same principal, and the settled value (`0` FP on clean twins).

## Audit IDs

| ID                             | Surface                                                                                             | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------ | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH46-V8-FAMILY-CONTROL-BINDING | `wireBindingError` / `canonicalDiffHeaders` (parser_differential)                                   | Control and probe were bound only by method and actor. `path_normalization` skipped route and operation binding entirely and never checked that the variant path normalizes to the control path; `header_normalization` kept credential and anti-forgery headers in the differential. A 403 on one route plus a 200 on the actor's own unrelated object, or a control without the CSRF header plus a probe with it, confirmed `parser_differential_bypass_confirmed`. | The parser-differential call binds the request (`bindRequest`, renamed from `bindActor`): same principal and the same concrete target, which is `normalizeGuardPath` (per-segment percent-decode, matrix params dropped, dot segments resolved, case-folded) plus the raw query. `path_normalization` always requires the variant to normalize to the control's concrete target. The header differential now comes from the request-shaping headers only: volatile transport headers, principal credentials (the kernel `exchangeAuthHeaderPredicate` over the forwarding vocabulary plus the broker-attested `vaultHeaderNames` of both arms) and anti-forgery replay headers (`isSessionCaptureHeader`) never form it. R3-05 review round 1 added object binding in hydrate, so the arms must address the same object or there is no request differential. Bodies are bound per kind: header, framing and path variants need byte-identical bodies; `content_type_confusion` needs equal decoded fields (`decodeRequestFields` + `canonicalJson`); `duplicate_json_key` must still carry every scalar of the control body as a JSON token. A header whose value is a single host-known tenant identity (persona tenants plus role-label memberships, with no header-name list) on both arms must carry the same value. |
| BH46-V8-FAMILY-CONTROL-BINDING | `evaluateBatchPartialAuthz`                                                                         | `evaluateAccessDifferential` ran without `principalActorId`, so `actor_record_mismatch` never fired and a 403 control skipped the same-actor check. A batch sent by actor Y (entitled to the foreign tenant) confirmed against actor X's denied single-record control.                                                                                                                                                                                                | The judged principal (`input.actor.actorId`) is passed as `principalActorId`, so the control and the batch must both be issued by the judged actor (`actor_record_mismatch`). The batch record's actor must equal the judged principal exactly, so a blank or unattributed batch never stands in. The scope check itself already runs in `dualScopeDeny`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| BH46-V8-FAMILY-CONTROL-BINDING | `wireControlError` / `wireImpactError` (cache_primed, victim-digest branch of the shared primitive) | Digest equality alone confirmed a cross-principal cache bleed. A 404 clean control was accepted, and the agent `cacheHitObserved` flag was never evaluated. A post published between the control and the probe confirmed although no cache was involved.                                                                                                                                                                                                              | The victim-digest branch of `wire_framing_and_cache_differential` (the one path both `evaluateParserCacheDifferential` and direct `evaluateUniversalPrimitive` callers use) now needs: a 2xx or auth-denied clean control (a 404 is `invalid_clean_control_status`), a control bound to the attacker principal (non-empty actor equal to the probe's, else `clean_control_not_principal_bound`), and a host-observed cache hit on the attacker probe's own response headers (`responseCacheHit`: RFC 9111 `Age` > 0, an RFC 9211 `Cache-Status` `hit` parameter, or a leading `X-Cache` hit, single-valued, else `cache_hit_not_observed`). The dead agent `cacheHitObserved` input field is deleted.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| BH46-V8-FAMILY-CONTROL-BINDING | `hydrateEconomicOperands` (underpaid_fulfillment)                                                   | `fulfilledValue` was read from pre-discount fields (`subtotal`, `price`, `value`, `itemvalue`), and plain `total` was not a key. A discounted order paid in full confirmed `underpaid_fulfillment_conservation_violated`.                                                                                                                                                                                                                                             | `ECON_KEYS.fulfilled` reads only the settled or charged total (`fulfilled_value`, `order_total`, `total_amount`, `final_total`, `total`). It reads it only from the one record node that carries the charged amount (`chargedAndSettled`), never from a nested line item. When the settled total is unknown there is no operand and no auto-selected equation (fail closed).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

## Pins

- Unit pins at the registry entry point (`defaultTerminalOracleRegistry.evaluate` over a signed `HostFactLog`). Each
  rejecting case confirms on main and rejects after the fix. The clean twins next to them still confirm.
  - `tests/parser-differential-request-binding.test.ts`: unrelated-route `path_normalization`, anti-forgery-only and
    credential-only `header_normalization`, and a sibling object under the same route template. Clean twins: a
    dot-segment path variant, and a request-shaping header differential.
  - `tests/dual-tenant-batch-authz-principal-binding.test.ts`: a batch sent by another actor who is entitled to the
    foreign tenant. Clean twin: the same batch sent by the judged actor.
  - `tests/parser-cache-primed-binding.test.ts`: a 404 control, no cache hit, and a `Cache-Status` miss, plus direct
    `responseCacheHit` grammar pins. Clean twin: a principal-bound control with an `Age`, `Cache-Status` or `X-Cache`
    hit.
  - `tests/economic-underpaid-settled-total.test.ts`: a discounted paid order, and an unknown settled total. Clean twin:
    a short-paid order against its settled total.
- Composite corpus pins (`tests/parity/corpus/bh46-*.json`, `side: fp`). Each confirms on main and rejects after the
  fix at the intended `v8_oracle_*` rejecter:
  `bh46-parser-diff-csrf-header-only-fp`, `bh46-batch-issued-by-entitled-other-actor-fp`,
  `bh46-cache-primed-404-control-public-read-fp`, `bh46-cache-primed-no-cache-hit-fp`,
  `bh46-econ-discounted-paid-order-not-underpaid-fp`, plus the R3-05 round-1 pins
  `bh46-r305-hop-by-hop-rotated-xsrf-only-fp` (authored by the reviewer), `bh46-r305-ctc-body-names-other-object-fp`
  and `bh46-r305-tenant-selector-header-only-fp`.
- Unit pins for the R3-05 round-1 findings: a body naming another object (content-type confusion and header
  normalization); a duplicate-key probe that drops the control object; a tenant-selector-only differential; a nested
  line-item total; and a blank batch actor. Each fails on the round-0 fix and passes now. The clean twins next to them
  still confirm: a same-body content-type re-declaration, a duplicate-key repeat of the control object, a folded
  tenant-list header, and a wrapped order record.
- Unit pins for the R3-05 round-2 findings, each failing on the round-1 fix and passing now with its clean twin in the
  same test:
  - F1: a credential header on the probe arm only (twin: a rotated credential on both arms).
  - F2: a probe that omits the control's tenant selector (twin: a probe that keeps it).
  - F3: a duplicate-key probe whose control leaves appear only as substrings or under another key (twin: a repeat of
    the control key).
  - F4: conflicting settled totals (twin: a short payment against equal totals).
  - F5: a boolean `paid` flag next to the numeric charge, which was a false-negative regression of the round-1 fix
    (twin: a paid-in-full order with the same flag).
  - F6: a batch sent under a capability handle, which was a false-negative regression of the strict batch-actor rule.
    The handle minted by the judged actor confirms; the one minted by another entitled actor rejects.
  - Round-2 composite pin (authored by the reviewer): `bh46-r305b-rotated-session-cookie-only-fp`.
- Unit pins for the R3-05 round-3 findings, each failing on the round-2 fix and passing now with its clean twin:
  - B1: a final record with no charge plus a pre-payment baseline charge (twin: the charge on the final record).
  - B2: a numeric `paid` flag next to or without the charge amount (twin: the flag next to a short charge).
  - B3: a padded or re-cased other-tenant selector on either arm (twin: a re-cased same-tenant selector).
  - B4: a duplicate-key probe that adds a field, an empty repeated filler or an array element (twin: a repeat of the
    control key).
  - Round-3 composite pins (authored by the reviewer): `bh46-r305c-dup-key-control-leaves-under-other-path-fp` and
    `bh46-r305c-econ-conflicting-settled-totals-fp`.
- Unit pins for the R3-05 round-4 findings, each failing on the round-3 fix and passing now:
  - R4-B1: a payment, installment or tender sub-record list, and a multi-order list (twin: the wrapped single order
    record).
  - R4-B2: opaque content-type-confusion bodies naming different objects (twin: the same opaque bytes re-declared).
  - R4-B3: a net settled total or a charge typed as a decimal string, and an undecodable total (twin: a short payment
    with string-typed amounts).
  - Round-4 composite pin (authored by the reviewer): `bh46-r305d-econ-numeric-paid-flag-fp`.
- Round-5 composite pins (authored by the approving reviewer): `bh46-r305e-econ-installment-sub-record-charge-fp` (R4-B1)
  and `bh46-r305e-ctc-opaque-bodies-name-other-object-fp` (R4-B2).
- The path-normalization defect has no composite corpus pin. On the composite path, the generic terminal-control
  binding (`sibling_object_unbound` / `query_mismatch`) already rejects an unbound path probe on main, so only the
  registry entry point reaches the oracle defect. It is pinned at that boundary.
- Verdict flips of existing pins that encoded the retired "digest equality alone confirms" cache contract:
  - `tests/a2-universal-primitives.test.ts`: the TP now carries an `Age` hit. The no-hit and unbound-control variants
    reject.
  - `tests/v8-seam3-receipt-fuzz.test.ts`: the no-hit mutation now rejects, and the unmutated baseline still confirms.
  - `tests/suite-v8-composite-dag-and-wiring.test.ts`: the shared TP download fixture carries an `Age` hit.

## R3-05 round-2 guards

- Custody binding (`custodyHeadersAgree`, every differential kind): both arms carry the same set of principal-custody
  header names. These are credentials, broker-attested custody names and anti-forgery replay headers. Values may rotate,
  but a custody header on one arm only means there is no request differential.
- Tenant selectors (`tenantSelectorsAgree`) are symmetric and normalized (round 3). A header with any list token
  (trimmed, case-folded) equal to a host-known tenant identity on either arm must be present on the other arm, and the
  probe's tokens must include every control token. A re-cased or folded-list variant of the same selection is still a
  differential; a padded or re-cased value of another tenant is not.
- `duplicate_json_key` binding is by key path. A lexical raw-JSON scan of the probe keeps repeated keys as
  `[path, value]` leaves (array elements share one path marker). Every decoded leaf of the control must appear at the
  same path with the same value. Since round 3, every probe value path must also be a control path, so no added field
  and no filler key. A probe leaf that differs from the control may only sit under a repeated key. A malformed probe
  body binds nothing.
- Settled total: the lowest of the record's own settled-total fields, against the highest of its own charge fields, so
  conflicting fields never manufacture a shortfall. A non-numeric value under a charge key is skipped instead of
  ending the search. Since round 3:
  - Both operands come from the final record only, never from a pre-payment baseline.
  - The bare `paid` key no longer reads as the charge, because it is as often a status flag as an amount (fail
    closed).
- Since round 4 (`settledOrderOperands`):
  - Charge, settled total and state all come from one order record: the root, or the sole value of single-key
    wrappers, that carries a charge key itself. A list, a multi-key envelope or a payment / installment / tender
    sub-record never stands in (no operand).
  - Amounts are finite numbers or strict decimal strings. A settled-total field that is not a decimal makes the total
    unknown (no operand).
- Content-type confusion (round 4): the arms are bound by equal raw bytes, or by equal decoded fields only when both
  arms decode to structured fields. An opaque body never binds through a shared undecodable placeholder.
- Capability issuers: hydrate resolves each capability-handle arm (control and batch) to the host-recorded actor who
  minted the handle (`buildCapOriginIndex`) and emits `capabilityIssuers`. `evaluateAccessDifferential` and the strict
  batch-actor rule read a record's actor through that map. Hydrate output starts empty, so the agent never supplies
  the map.

## Residuals (out of scope)

- Anti-forgery headers are recognised by the core canonical names (`ANTI_FORGERY_HEADER_NAMES`) only. A custom-named
  token header is not yet host-attested as anti-forgery. That needs a broker `csrf_bind` attestation to reach the
  oracle record.
- A tenant selector is recognised only when its value equals a host-known tenant identity. An opaque tenant id that no
  persona or role label carries is not recognised.

- Path normalizations beyond RFC 3986 dot segments, percent-decoding, matrix parameters, case and empty segments are
  not equated. Examples are framework suffix matching (`/report.json`) and double encoding. Those variants fail closed
  (`control_and_probe_route_mismatch`).
- A control followed by a content change (a publish event, or new public bytes) and a genuine shared-cache hit on the
  changed bytes still reads as a bleed. Ruling that out needs a cache-busted attacker re-read after the probe, which is host choreography and not
  kernel binding.
- Further residuals noted by R3-05 round 2, none of them a confirmation path the corpus reaches today:
  - `..%2f` is not re-split after decoding.
  - Tenant ids are compared case-sensitively.
  - Multipart boundaries are compared byte-for-byte.
  - Content-type confusion does not equate a string with a number.
  - A charge held in a nested `payment` sub-object is not read (fail closed: since round 4 only the one order record carries operands).
  - The mutation `impactKind` of the cache primitive skips the victim-digest checks.
  - The verify-fix path does not pass `bindRequest`.
  - The parity harness does not carry `wireCredentialProvenance`, so attested custody names are pinned at unit level
    only.
- Noted by R3-05 round 3:
  - A duplicate-key probe that repeats the victim value first and the caller's own value last has the same lexical
    shape as the genuine variant. Ruling it out needs the probe response bound to the control's object.
  - A folded tenant list that contains the control tenant plus another tenant stays a differential for the same reason.
  - `normalizeGuardPath` folds case, so case-sensitive object ids are one concrete target at the registry entry point.
    The composite path is guarded by the generic terminal-control binding.
  - The cache_primed victim prime is bound to the origin, not to the probe route. This predates this change.
- Noted by R3-05 round 4:
  - Tenant tokens are split on commas only. A tenant switch inside a cookie or `k=v;` value can ride along as a rotated
    custody value.
  - A header carrying a non-tenant object id can still be the whole differential.
  - Header keys that differ only in case collapse (last one wins) inside `tenantSelectorsAgree`.
- Noted by R3-05 round 5 (approved; none of these is new in this diff, so they are follow-ups):
  - The bare `charged` charge key can also be a 0/1 status flag. This is the same class as the `paid` flag dropped in
    round 3. Fixed in R3-05 round 6: bare `charged` no longer reads as the charge, and `charged_amount` is matched (unit
    pin in `tests/economic-underpaid-settled-total.test.ts`, composite pin
    `bh46-r305f-econ-numeric-charged-flag-fp`).
  - The cache_primed principal-bound control needs a non-empty actor. An anonymous attacker recorded with a null
    handle rejects with `clean_control_not_principal_bound` (fail closed). The follow-up is an explicit
    anonymous-principal rule.
  - The `Cache-Status` hit grammar would accept `;hit` inside a quoted parameter value.
