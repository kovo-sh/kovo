# TENANCY-STRUCTURAL-PK-BINDING: structural root-scalar object binding for canary-echoing creates

Stream `fix-drf-pk-structural-object-binding` (High kernel bitter-lesson gap).

| ID                            | Finding                                                                                                                                                                    |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TENANCY-STRUCTURAL-PK-BINDING | `tenancy_canary` rejected live cross-tenant reads and `PATCH`es with `victim_object_binding_missing`. The echoing create named its primary key outside `ID_KEY_RE` (`pk`). |

## Finding

The victim object id of a non-baseline `tenancy_canary` claim came from one of three places:

- the innermost canary record's `ID_KEY_RE` key (`id`, `uuid`, ...),
- the W10 created-id binding, which covers non-echoing creates only,
- the S6 sub-resource id.

A canary-echoing create such as `POST /api/accounts/` -> `{pk: 42, name: <canary>}` matched none of these. On one live
target, 14 of 16 rejections were `victim_object_binding_missing`, even though the cross-tenant read or `PATCH` on
`/api/accounts/42/` had succeeded. Adding `pk` to the word list would only move the gap to the next framework's key name.

## Fix

`src/server/kernel/oracles/tenancy-context-swap.ts` adds `echoedCreateBinding`, which `createdObjectBinding`
(`tenancy-created-id.ts`) consults after the W10 non-echoing path. The two are disjoint: W10 already rejects any create
whose response echoes the canary. The binding names no keys. It accepts any root scalar key `k` of the mint's stripped
response record when every one of these holds:

- The mint is a 2xx non-read whose template ends in a static collection segment (a create, not an update).
- Its root is a plain record that owns the canary (`ownCanary`: never inside an array element or an embedded foreign-id
  record).
- The probe path is exactly the mint's collection path plus one final segment `v`, and the probe targets `v` exactly
  (`targetsExactObject` strict).
- `v` is the scalar of mint root key `k`. Values are compared exactly, and numbers by value.
- The readback record holds `v` under the same `k` and owns the canary. For `read`, the readback is the probe. For
  `write`/`delete`, it is the victim before-read on the probe path: a later read by the same persona and tenant as the
  mint.
- Server-minted: the mint request never sent `v`. This covers path segments, query values, header values, request JSON
  and decoded args, and any substring of an unparsed body.
- First appearance: no earlier exchange sent `v` (path, query, JSON or args) or returned it under `k`.

The returned `holds` gives the write after-read the same key-bound record check. Every later `tenancy_canary` gate still
runs on the bound id. Peer and unauthenticated claims never reach this path, as with W10.

`src/server/verify/inline/live-tenancy-baseline-helpers.ts` classifies a bare `pk` as the record's own id
(`baselineIdKeyKind`). This lets prove-host anchor-id hints and baseline extraction surface it.

## Pins

- `tests/tenancy-drf-pk-structural-binding.test.ts` has these TPs:
  - a DRF `{pk: 42}` read,
  - a `{record_code: 'rec_…'}` read,
  - a DRF `PATCH` write.

  It has these clean twins, all rejecting with `victim_object_binding_missing`:
  - a mismatched pk, for both read and write,
  - a client-sent scalar, both string and numeric,
  - a readback key or value mismatch,
  - the canary only in an array element,
  - a sub-resource tail,
  - another collection,
  - an update path,
  - a value returned or addressed earlier,
  - an unbound before-read.

- `tests/parity/corpus/r305-drf-pk-mismatch-fp.json`: the echoed `{pk: 42}` create versus a probe on `/api/accounts/99/`
  (`tenancy_canary/victim_object_binding_missing`).
