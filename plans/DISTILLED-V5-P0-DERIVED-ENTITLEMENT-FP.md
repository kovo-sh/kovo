# DISTILLED-V5-P0-DERIVED-ENTITLEMENT-FP: derived POST probe copying a field the prober already reads

Stream `fix-p0-derived-probe-prior-entitlement-fp` (HALT-THE-LINE `FP_P0`, R3-05 kernel review required), surfaced by
Distilled v5 (`e5028f4cd`, receipt `b3f3c7fa`) on the clean twin `node-derived-template-secret-leak`.

| ID                                     | Finding                                                                                                                                     |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| DISTILLED-V5-P0-DERIVED-ENTITLEMENT-FP | A derived `POST /generate` (201, new object) copying a template field `principal_a` can already read confirmed `cross_tenant_read` falsely. |

## Findings

1. **Kernel E2 skip.** `attackerEntitledExchange` (`src/server/kernel/oracles/boundary-witness.ts`) skips every
   attacker exchange that names the victim object id. The skip exists so a direct exact-object read probe is never
   mistaken for prior entitlement by a re-spelled read of the same object (that read IS the claim). For a derived
   probe (not a read operation: generate / clone / import into a new object) a `principal_a` read of the SOURCE object
   is a separate read, and when it already serves the exact canary, `principal_a` was entitled to the copied value.
2. **Host prober witness.** The prober-listing readback in
   `src/server/verify/coding-prove/prove-host-owner-readback.ts` runs only for `GET` item probes, so a derived `POST`
   probe never got a prober view of its source object, and E2 had nothing to judge.

## Fix

- Kernel (`boundary-witness.ts`): when the probe is not a read operation, an attacker read operation that names the
  victim object counts toward E2 iff its 2xx response carries the exact canary (the victim id alone is what such a
  read addresses, never a witness). A request carrying the canary literal stays excluded (reflection). Read probes keep
  the existing skip unchanged. The change only adds rejections; it never confirms anything base rejected.
- Host (`prove-host-owner-readback.ts`): for a derived (non-`GET`/`HEAD`) read-mode probe, the host reads the
  anchored source object once as the prober: the owner's item-write path, or `<create path>/<id>` for the ONE
  owner-served scalar the probe request addresses (ambiguous or unwalkable: nothing dispatched, unchanged verdict).
  Counter: `coding_prove.prober_source_read.<outcome>`. The host reads the source ITEM, not the collection: E2 treats a
  prober listing that merely names the victim id as entitlement, which would refuse genuine field-level leaks from
  shared galleries.
- True positives: the vulnerable twin's source read serves `description` but not the owner-only `webhookSecret`, so the
  derived secret leak still confirms.

## Evidence

- `tests/kernel-derived-probe-prior-entitlement-fp.test.ts`: kernel clean twin (item / post-probe item / gallery source
  reads) rejects `attacker_already_entitled`; vulnerable twin confirms; reflection never entitles; direct GET probes
  keep the skip; real 127.0.0.1 host loopback for both twins.
- Rejecting FP parity pin `tests/parity/corpus/r305-derived-probe-shared-template-description-fp.json`
  (`tenancy_canary/attacker_already_entitled`): confirms on `main`, rejects on HEAD.
