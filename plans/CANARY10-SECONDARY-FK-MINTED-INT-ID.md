# CANARY10-SECONDARY-FK-MINTED-INT-ID — in-run minted small-integer secondary-FK ids

`Fixes: CANARY10-SECONDARY-FK-MINTED-INT-ID`

## Failure class

`tenancy_canary` `secondary_fk_write` rejected every SQL auto-increment integer parent FK (`1`, `42`, `107`) with
`baseline_id_invalid`: `isValidBaselineObjectId` admits all-digit ids only as >= 15-digit snowflakes. Apps that use
integer primary keys could therefore never confirm a cross-tenant FK attach. The 10-app OSS canary's Gate-2 autopsy
showed this as 5 rejects on one app, plus every integer-id app in the wave.

## Fix (kernel, R3-05 review required)

- `isValidBaselineObjectId` is unchanged. Harvested or unattested integers stay invalid everywhere (the boundary
  witness, the context swap, the mass-assign premise, and the host settlement callers).
- `src/server/kernel/oracles/tenancy-secondary-fk-minted-int.ts` (new pure leaf, `mintedIntFkReject`) admits a
  canonical small positive integer (`^[1-9][0-9]{0,14}$`, not already a valid baseline id) only when all four legs hold
  on host-recorded exchanges:
  a. **mint**: the victim persona's own substantive create in this round answers with an object whose own id is the FK
  id. The create request never carried the id, no response that did not surely follow the create mentions the id,
  and the create precedes the anchor (`precedes` host order).
  b. **denial**: the prober reads exactly that object on the probe's persona, tenant, and credential plane, after the
  create and before the probe. It gets `403` or a non-gone `404`, and the response does not carry the object. The
  victim persona is served the object on the same concrete target.
  c. **control**: the prober sends the probe's own decoded operation and origin, with the same argument shape and
  credential plane, and with the FK set to a different small integer that no other response carried. It gets a
  clean `400`/`422` validation, non-gone `404`, or `403` refusal with no commit. An app that ignores the FK or
  accepts any integer never confirms.
  d. **collision**: no prober-tenant 2xx response other than the probe or afterRead mentions the id, and neither of
  those carries an object whose own id is it. This covers per-tenant sequences and prober-owned rows with the same
  digits (`baseline_object_in_attacker_collection`).
  e. **victim readback** (R3-05 review): the digits name no object type or sequence, so a prober-side readback row with
  `fk = id` may cite the prober's own same-digit parent (another table, or a per-tenant sequence) that was never
  surfaced. Only a victim-tenant before/after readback, which carries the prober's mutationCanary in the victim's
  object, admits the attach. Pin: `tests/parity/corpus/r305-secondary-fk-minted-int-cross-type-prober-readback-fp.json`.
- `tenancy-secondary-fk.ts` keeps the wiring short: the up-front id check defers small ints, the proof runs right after
  the fact graph's integrity check, and the FK-ref baseline partition accepts small-int own FK values only on this
  path. Every existing `secondary_fk_write` gate still runs afterwards.

## Evidence

- `tests/kernel-secondary-fk-minted-int-id.test.ts`: TP confirm, prober-owned collision twins, unminted, client-chosen,
  or pre-create id, missing or weak denial witness, and missing or non-differential control.
- Rejecting FP parity pin: `tests/parity/corpus/r305-secondary-fk-minted-int-principal-a-owned-collision-fp.json`
  (+ `tests/parity/pin-signatures/`). Its `mintedIntReplay` pins replay the real oracle. Without leg (d), the
  recorded transcript confirms.
- The existing small-int, epoch, and degenerate-digit pins (`r305-secondary-fk-epoch-ms-and-small-int-fp`) still
  reject with `baseline_id_invalid`.
