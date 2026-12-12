# JUDGE-C-ANCHOR-TAG-CREATED-ID: bind a bare-id create through the owner's own readback

- Date: 2026-12-12
- Stream: `fix-created-id-owner-readback-binding` (P1 `C-ANCHOR-TAG`)
- Scope: `src/server/kernel/oracles/tenancy-created-id.ts` (kernel, R3-05 review lane), plus unit tests and parity pins.

## Audit IDs

### JUDGE-C-ANCHOR-TAG-CREATED-ID

The W10 non-echoing created-id binding (`createdObjectIdForProbe`) only accepts root id keys spelled
`id|uid|uuid` or `<collection>` + `id|uid|uuid`. A create that answers only a generic key, such as
`POST /loanproducts {name: <canary>}` -> `{resourceId: 3}` or `{officeId: 1, resourceId: 3}`, never produced a
candidate. The cross-tenant read of `/loanproducts/3` was therefore rejected as `victim_object_binding_missing`,
even when the owner's own later readback of `/loanproducts/3` returned the full record holding the minted canary.
This caused 6 on-wire misses.

A prior host-only attempt moved `mintedInExchangeId` onto the readback. That is unsound (`canary_provenance_tainted`)
and is not used here: the mint stays anchored on the create exchange.

**Fix.** `ownerReadbackBinding` is a new last fallback for `read` mode in `nonEchoingCreatedBinding`, after
the JSON-root and PRG bindings. It never applies to C62 peer claims. It binds only when ALL of these hold:

1. **Created id.** `createdObjectIdForProbe(..., generic = true)` returns exactly one id. That call keeps every W10
   gate: the create is an ok 2xx non-read whose request carries the canary, on a static collection segment, and its
   plain-object JSON root does not echo the canary. The id is the probe's only candidate segment, directly after the
   created collection segment, and `targetsExactObject` holds. `generic` adds root keys matching `ID_KEY_RE`
   (`resourceid`, `objectid`, ...) under three conditions. First, the create must be truly bare: no
   `id|uid|uuid` / `<collection>` + `id` key appears anywhere in its body, whatever the value type or depth, and the
   check fails closed past depth 8. R3-05 review, round 1: `{loanProductId: 5, resourceId: 3}` names 5 as the created
   object, so 3 is another resource (pin `r305-created-id-readback-declared-collection-id-fp`). Round 2: the same holds
   for a declared id beyond 2^53, a null, float, boolean or object value, or a nested `{data: {id: 5}}` (pin
   `r305-created-id-readback-unsafe-declared-id-fp`). Second, the create request never sent that key under any
   normalized spelling, in its JSON body or its decoded args (query / form), because a client-supplied id is not
   server-minted. Third, disagreeing generic values (`{resourceId: 3, entityId: 5}`) name no single created object
   and bind nothing. Empty or non-JSON creates stay on the `Location` path.
   The probe path is escape-, query- and fragment-free, on the create's origin, and names the id exactly once.
2. **Custody.** No principal other than the owner ever sent the canary. No exchange that is not surely after the
   create (host order, `precedes`) addressed the exact path prefix ending at the id. Accepted residual (R3-05 review):
   earlier sightings in other spellings or planes (case variants, `?id=`, listings) are not vetoed here. The same is
   true of the unchanged W10 path for collection-named keys. Also accepted: a client-supplied id sent under a
   different key name (`{templateId: 3}` answering `{resourceId: 3}`) or nested in the request body. A value-based
   check would close it, but would drop true positives whenever a small integer appears in a create body.
3. **Owner readback witness.** One exchange satisfies all of these:
   - it is on the create's credential lineage (`lineageAfter`: same persona and tenant, with a broker credential
     fingerprint that is unchanged or rotated only by a host-observed `Set-Cookie`);
   - it is authenticated (a canonical actor and attested auth headers);
   - it is host-ordered strictly after the create and strictly before the probe (`precedes`, never `seq` alone);
   - it is an ok, substantive 2xx read whose request never carries the canary;
   - it uses the probe's exact bound operation (`bindEvidence` / `operationRequirement`) and its exact `pathAndQuery`;
   - its root record owns the id (`createdRecordHolds`), with the canary on that record itself rather than in an
     array element or an embedded foreign-id record (`objectBoundCanary`).

Every later `tenancy_canary` gate still runs on the bound id (reflection, probe data, target match, handle veto,
anonymous and public vetoes). The binding's `holds` is constant `false`, so it never satisfies a write after-read.

## Tests

- `tests/kernel-created-id-owner-readback-binding.test.ts`. True positives: a bare `{resourceId}`, a parent-scoped
  `{officeId, resourceId}`, and owner reads in between. Clean twins: no readback; a readback or probe of another id;
  a readback by the prober or an anonymous client; a readback without the canary, or with the canary only in an
  embedded record; a readback before the create or after the probe; a readback carrying the canary in its query or
  body; a non-2xx readback; a broken credential lineage or missing auth header; another query; a pre-addressed target;
  a client-supplied id key (same key, snake_case, or create query); a generic key beside a declared id; an id named
  twice; a different collection segment; a cross-origin probe.
- Parity pins (`tenancy_canary/victim_object_binding_missing`): `r305-created-id-readback-wrong-id-fp`,
  `r305-created-id-readback-prober-owned-fp`, and the R3-05 reviewers' bypass cases
  `r305-created-id-readback-declared-collection-id-fp` (round 1), `r305-created-id-readback-unsafe-declared-id-fp`
  (round 2), and the round-3 near-misses `r305-created-id-readback-proto-declared-id-fp` (a declared id under an own
  `__proto__` key) and `r305-created-id-readback-uid-alias-fp` (a readback record owning the id only via `uid`).
- R3-05 round 3 (`claude-opus-5-5`) approved. Every owner-readback confirmation also confirms on the unchanged W10
  path when the generic key is renamed to a declared one, so the new binding admits no transcript the declared-key
  binding would reject. Each pin's TP twin confirms through the parity harness.
