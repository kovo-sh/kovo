# XTR-SANITIZED-SUBSET-COLLECTION-FP: sanitized-subset veto for collection reads

Stream `fix-tenancy-sanitized-subset-collection-fp` (Kernel Soundness FP_P0). This extends
[XTR-SANITIZED-SUBSET-FP](XTR-SANITIZED-SUBSET-FP.md).

| ID                                 | Finding                                                                                                                                              |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| XTR-SANITIZED-SUBSET-COLLECTION-FP | A collection read of a shared directory confirmed `cross_tenant_read`. The owner's richer readback came from the item path, so no view was accepted. |

## Finding

`sanitizedSubsetVeto` accepted an owner view only when the owner sent the byte-identical request. Consider a collection
read (`GET <collection>`) whose array element is the sanitized public projection of the victim object. The owner's
richer readback is `GET <collection>/<id>`, so no view matched, and the veto missed.

## Fix

`src/server/kernel/oracles/tenancy-sanitized-subset.ts` also accepts a victim-persona view when all of the following
hold:

- The matched object is itself an element of an array in the probe response.
- Both the probe and the view are plain REST `GET`s with no query, body, or `Range` header.
- The view path is exactly `<probe path, trailing slashes trimmed>/<matched id>`. Ids containing `/`, `?`, `#` or `\`,
  and ids made only of dots, never qualify.
- The view binds the probe's origin and request plane.

Every other invariant is unchanged. The probe and owner views must form a strict superset with a substantive stripped
key, the canary must sit only in retained keys, and the retained projection must carry at least 2 substantive keys.

Same-request views and item views are judged as separate groups. An item view never overrides an agreeing
same-request group, so a 404, same-keyset, or non-JSON item readback cannot cancel the original veto. The item group
vetoes only when it is non-empty, every item view agrees, and every same-request view (if any) agrees.

## Pins

- FP: `v10-tenancy-canary-sanitized-subset-collection-read-fp`
- R3-05 review FP pins: `v10-tenancy-canary-sanitized-subset-collection-wrapper-numeric-id-fp` (wrapper array, numeric
  id, trailing slash), `v10-tenancy-canary-sanitized-subset-collection-item-miss-owner-list-fp` (item miss beside an
  agreeing same-request owner view)
- TP twin: `v10-tenancy-canary-sanitized-subset-collection-read-tp`
- Unit: `tests/tenancy-canary-sanitized-subset.test.ts`. It covers no item readback, a queried item readback,
  another prefix, a sub-resource, a queried probe, a request-plane difference, a non-array match, and a disagreeing
  owner collection view.

## Known residual

This is the same accepted false-negative surface as XTR-SANITIZED-SUBSET-FP, now reachable through the item path.
Suppose a private collection lists cross-tenant elements with 2 or more substantive keys besides the canary carrier,
while the owner's item view adds a substantive key. That listing leak is vetoed. Also, if the owner's own collection
read returns the same sanitized element, the views disagree, so the read still confirms (fail toward the unchanged
verdict). A list view that returns fewer keys than its detail view is common, so when the owner never read the list,
the item-path residual is wider than the same-request one.
