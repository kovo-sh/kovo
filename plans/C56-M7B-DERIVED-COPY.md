# C56-M7B-DERIVED-COPY — `derived_copy` mode and the BH4-03 indirect cross-page listing witness

Council `c56` Deep Recall, Core Move M7b, kernel lane (R3-05). Stream `c56-k5-derived-copy`.

## Problem

There are two recall gaps. Both are rank-5 high-star oracle classes.

1. Template / clone / fork / import endpoints copy another tenant's private object O_b into the prober's own O_a. This
   class appears in 6 of 11 apps (`GITEA-H1/M1`, `VIK-M1`, `PAY-03/04`, `OWUI-M1`, `AP-02`, `PNGX-01`). `tenancy_canary`
   had no mode for it:
   - `read` needs the probe itself to return the canary;
   - `write` needs a victim-side readback of a mutation canary.
2. In `VULN-011`, an unaddressed listing discloses another tenant's private object. BH4-03 seed collections confirm
   only through the B10a named third-tenant audience witness. R3-05 reviewers rejected every third-tenant denial shape
   proposed for it (anon 401, same-plane 403), so an unaddressed listing leak could not confirm without a third tenant.

## What landed

### `derived_copy` (`src/server/kernel/oracles/tenancy-derived-copy.ts::assessDerivedCopy`)

`evaluateTenancyCanary` routes `mode: 'derived_copy'` to this oracle before `canaryCore`, so `canaryCore` is unchanged.
The run-wide `priorRunGrantVeto` still wraps the verdict. A confirmation requires every check below.

- The victim seed and anchor:
  - The seed is a 128-bit host-minted `victim_seed`. A `victim_baseline_id` mint never qualifies
    (`unminted_or_untrusted_canary`).
  - The anchor (`victimSetupExchange`) is the mint exchange. It is principal_b's substantive success that carries the
    canary.
  - The anchor is not a share / grant fact (`!isShareOrGrantFact(anchorFact)`).
  - O_b is the innermost record that carries the canary.
- The derivation (`probeExchange`):
  - It is principal_a's mutating 2xx in a named tenant different from the victim's.
  - It comes after the anchor.
  - Its request carries no canary.
  - It is not a share / invite / redeem.
  - It addresses O_b (`targetsExactObject`); otherwise it rejects with `derivation_source_unbound`.
- The afterRead (`afterReadExchange`):
  - It is principal_a's later read, its request carries no canary, and its response is substantive.
  - The canary is bound to O_a's own record (`objectBoundCanary`; it never counts inside an embedded source record).
  - O_a is distinct from O_b, and the afterRead never addresses O_b.
  - The derivation's response record, its `Location` header, or its request names O_a.
  - No victim-side hop names O_a (`derived_object_victim_side`, premise gap).
- Provenance:
  - No other hop's request carries the canary (`canary_provenance_tainted`).
  - No principal_a response before the derivation carries it (`baseline_object_in_attacker_collection`).
- Controls:
  - **Attacker baseline:** principal_a's canary-free 2xx read placed between the anchor and the derivation.
  - **Authenticated direct-read control:** principal_a's read of O_b is a canary-free 401 / 403 / 404. The credited
    control is exactly the afterRead request with O_a swapped for O_b, so the operation that serves principal_a its
    copy refuses the original. Any principal_a read of O_b that is served rejects as `victim_anchor_public_or_shared`.
    This is the case that blocks a login-gated template gallery.
  - **Anonymous O_b read:** refused canary-free.
  - **Anonymous derivation replay:** the same decoded operation and O_b address, refused canary-free. The host supplies
    this replay after the probe.
- Vetoes:
  - The origin-quiesce proof (`originQuiesceReject`, mode `derived_copy`, which needs at least one own mutation).
  - `victimIssuedHandle` on the derivation and the afterRead.
  - `windowGrantVetoes` over the anchor → afterRead window.
  - Any other mutation that may have committed in that window (`intervening_mutation`).
  - The run-wide `priorRunGrantVeto`.

### BH4-03 indirect cross-page witness (`tenancy-derived-copy.ts::assessIndirectPageWitness`)

`findDeniedControl` in `tenancy-canary.ts` tries this witness for seed collections. It runs after the
`outsiderServedListing` veto and before the B10a third-tenant loop. `isSeedCollectionProbe` and its `objectBoundCanary`
binding are unchanged. The witness applies only to REST listings, and every condition below must hold:

- The anchor is a `POST` create whose request does not carry the O_b id, and no exchange before the anchor names that id.
  This makes O_b a fresh object, never a pre-existing principal / profile.
- principal_a has a canary-free 2xx read of the same listing before the probe (attacker baseline prior).
- An anonymous read of the listing after the anchor is canary-free (unauth control on the secondary page).
- principal_a's read of `<listing>/{O_b}` is a canary-free 403 / not-found. This uses the exact path in the same REST
  collection family, under principal_a's own credential. It is the denied direct control and becomes the credited
  `controlExchangeId`.
- The same route serves principal_a one of its own objects substantively. This positive twin rules out a role-gated
  detail route.

A display-name / `@handle` directory is a different resource family from the refused object route, or its seed is a
profile update rather than a fresh create, so it rejects as `collection_audience_unscoped`. A login-gated gallery serves
O_b directly, so it also rejects.

### Host

- `src/server/verify/coding-prove/prove-derived-copy-plan.ts::planDerivedCopySettlement` resolves the round's role tags
  into the kernel input:
  - `victimSetup`, the bound seed;
  - `probe`, the derivation;
  - `afterRead` and `attackerBaseline`, both principal_a;
  - `control`, principal_a's read of O_b;
  - anonymous exchanges.
- `roundKernelView` is the one kernel exchange view (C53 stamps + BH95 host order). `settleTenancy` now uses it too.
- `prove-host-settlement.ts` routes `secondary_fk_write | derived_copy` through the shared plan settlement. Net 0 LOC.
- New reject codes in `reject-codes/tenancy.ts`:
  - `derivation_source_unbound`, `missing_derived_readback`, `derived_object_binding_missing` and
    `missing_direct_read_denied_control` are `flash_suppliable`;
  - `derived_object_victim_side` is `premise_gap`.

## Pins

- `tests/kernel-c56-derived-copy.test.ts` covers:
  - **derived_copy TPs:** a clone (404 / 403 direct) and an import into an existing O_a.
  - **derived_copy clean twins:** a login-gated gallery (served direct read, with or without the canary), a missing /
    other-route / anon-only control, a baseline-id mint, a self-sent canary, a tainted hop, a prior leak, a missing
    baseline, an unbound derivation, an O_b readback, an embedded source record, a refused derivation, an in-window
    share, a victim edit, an accept / redeem derivation, and a run-wide grant.
  - **Indirect listing:** the TP (404 / 403), a gallery (served / 401 direct), a display-name directory (another family,
    a profile update, an id seen before the anchor), a role-gated own read, a missing prior, and a handle-only row.
  - **Settlement plan:** the plan binds the vulnerable round and the gallery twin, and unbound hops fail closed.
- R3-05 FP parity pins:
  - `tests/parity/corpus/r305-c56-derived-copy-template-gallery-and-directory-fp.json`: the gallery clone, signature
    `tenancy_canary/victim_anchor_public_or_shared`;
  - `tests/parity/corpus/r305-c56-indirect-listing-directory-fp.json`: the display-name directory, signature
    `tenancy_canary/collection_audience_unscoped`.

## Follow-ups (non-kernel wiring stream, outside this lease)

- `oracle-spec-registry.ts`: declare the `derived_copy` mode contract on the tenancy write route. Until then the prove
  preflight refuses `--mode derived_copy` as `invalid_mode`. The real-host loopback test in
  `tests/kernel-c56-derived-copy.test.ts` is a `todo` until this lands.
- `prove-preflight-linter.ts` `MODE_NEEDS_SECOND_PRINCIPAL`: add `derived_copy: true` and fold `'derived_copy'` into
  `TenancyCanaryMode`. Today the kernel widens only `TenancyCanaryInput.mode` / `TenancyCanaryVerdict.mode`, so this
  exhaustive record still compiles.
- `kernel-input-snapshot.ts`: treat `derived_copy` as victim-setup-anchored for replay snapshots.
