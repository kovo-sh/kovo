# C56-K1-BOUNDED-JSON-WALK — three-state bounded kernel JSON walk over the decoded data payload

Council `c56` Core Move M3, kernel lane (R3-05). Stream `c56-w1-k1-fg-walk`.

## What landed

- `src/server/kernel/fact-graph/bounded-json-walk.ts` (new). It builds on the existing registered-budget walker
  `support/bounded-json-walk.ts` (`KERNEL_JSON_WALK_MAX_DEPTH` / `KERNEL_JSON_WALK_MAX_NODES`). That walker already
  mirrors `VERIFY_PAYLOAD_MAX_LEAF_DEPTH = 16` and `WITNESS_RESPONSE_MAX_JSON_LEAVES = 4096`, and
  `tests/kernel-json-walker.test.ts` pins them. This change adds no new constants and no second walker. The module
  provides:
  - `walkJsonSubstantiveness`: `'substantive' | 'empty' | 'truncated'`;
  - `payloadSubstantiveness`: the decoded payload decides, but a raw envelope the walk proves empty stays `empty`;
  - `collectObjectIds`: object ids plus a `truncated` flag.
- `predicates.ts`:
  - `hasSubstantiveJson` (old depth > 5 cliff, 32-element array prefix) is replaced by `jsonSubstantiveness` over the
    shared walk. `hasSubstantiveJson` is now probe polarity: only `'substantive'` returns true.
  - `hasPublicAccessVeto` treats an anonymous veto exchange whose object-id walk truncated as linked to the target
    object.
- `builder.ts`:
  - `isSubstantive` comes from the three-state verdict over `dRes.dataPayload ?? responseJson`. This fixes the batched
    tRPC + SuperJSON depth cliff, and SuperJSON `meta` never counts as data. Only `'substantive'` sets it.
  - Per-batch denials still fold through the codec outcome (`trpc.ts` `worstOutcome`, `semanticOutcome === 'ok'`).
  - An anonymous `ok` 2xx exchange whose payload walk truncated is recorded as a public veto with
    `isSubstantive: true`.
  - Object ids are the union of the raw request, raw response, and decoded payload walks. The private 64-id / depth-6 /
    32-element caps are gone.
  - `detectMaskedPayload` uses the registered walk.
- `tenancy-context-swap.ts`: `tenantMarkedCarrier` (the C-7 veto) uses the registered walk, and a walk ceiling now
  counts as marked. Before, it silently dropped records deeper than 8 levels.

## Polarity contract

`'truncated'` never confirms a probe. `FactExchange.isSubstantive`, `isSubstantiveSuccess` and `hasSubstantiveJson` are
all false for it. It counts as substantive or linked on every in-lease control, anonymous and veto path: `publicVetoes`,
`hasPublicAccessVeto`, and `canaryOwnershipVeto`.

## Residual (follow-up, out of lease)

`FactExchange` (`fact-graph/types.ts`) carries only the boolean `isSubstantive`. Out-of-lease readers that use it with
control polarity are still on the conservative probe polarity for payloads past the registered walk budget. This is
the same polarity as before, now at depth 16 / 4096 nodes instead of depth 5. Those readers are:

- `intra-tenant-rbac-helpers.ts` (`!aFact.isSubstantive`);
- `capability-lattice.ts`;
- `tenancy-visibility.ts`.

The structural fix is a required `payload: JsonSubstantiveness` field on `FactExchange` (seam ADT, rule 8), so that
each reader picks its polarity explicitly. Canary binding walkers (`subtreeContainsCanary`, `objectBoundCanary`,
`innermostCanaryObject`) are dual-use across oracles and keep their depth-8 walk until that field lands.

## Pins

- `tests/kernel-bounded-json-walk.test.ts` covers:
  - the depth-6 batched tRPC + SuperJSON TP;
  - rejection of a depth-20 truncated probe;
  - a depth-20 truncated anonymous control as a public veto, loaded from the corpus case;
  - a truncated id walk counting as linked;
  - the mixed `[denied, ok]` batch failing closed;
  - the deep or truncated attacker-marked carrier veto.

  Against the base kernel files, the corpus-pin, id-link and carrier tests fail, and the tRPC fact is not
  substantive.

- `tests/parity/corpus/c56-k1-bounded-walk-deep-control-fp.json` plus its `pin-signatures/` entry.

## R3-05 review (claude-opus-5-5)

- No FP bypass found. Every `'truncated'` verdict lands on the fail-closed side: probe credit needs `'substantive'`, and
  the anonymous public veto, the object-id link and the C-7 carrier veto all treat a walk ceiling as present.
- Pin `tests/parity/corpus/v10-tenancy-canary-c56-k1-deep-attacker-marked-carrier-fp.json`: the victim canary is carried
  by a depth-9 record marked with the attacker tenant. With the deeper substantiveness walk, the C-7 carrier veto must see
  past its old depth-8 cutoff; it rejects with `canary_owned_by_attacker_tenant`. With the base carrier walk, it falls
  through to a later gate (`missing_same_object_anon_control`).
- Recall notes, not blocking:
  - The C-7 carrier veto now fires on any read-mode probe or anchor data view past 4096 nodes or depth 16. That is why
    `v10-tenancy-canary-r305-sfk-error-only-canary-wide-data-sibling-fp` moved to `canary_owned_by_attacker_tenant`.
  - The boundary-witness and canary-binding walkers are still depth-8, so deep cross-tenant TPs (depth >= 9) are not
    confirmed yet.

## Post-merge fix-forward `pmr-9f548e4275c0`

| ID                 | Finding                                                                                                                                                                                                           | Fix                                                                                                                                                                                                                                                                                                                                   |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pmr-9f548e4275c0` | `gqlPartialSurvivingData` used probe-polarity `hasSubstantiveJson`. A surviving GraphQL root whose walk truncated read as "no data" on the anonymous public veto, the commit window and the denied-control skips. | The function now takes a required `SubstancePolarity`. `admitsSubstance` in `bounded-json-walk.ts` is the single rule. Control callers (`builder.ts` veto and commit window, `tenancy-canary.ts` and `boundary-witness.ts` control skips) count `'truncated'`. The read-probe gate in `tenancy-canary.ts` stays `'substantive'`-only. |

Pin: `tests/kernel-bounded-json-walk.test.ts` uses a metadata-only list that uses up the node budget before its sibling content. Under control polarity it keeps the anonymous public veto and the intervening mutation. Under probe polarity it returns no surviving data.
