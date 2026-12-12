# C56-M7B-DERIVED-COPY — `derived_copy` mode (BH4-03 indirect listing witness rejected in R3-05 review)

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
- R3-05 review (rounds 1 and 2): the derived copy passes the shared sanitized-subset veto. A clone that blanks
  owner-supplied fields is the app's sanitized derivation (`cross_tenant_read_sanitized_subset`). The veto runs on
  the derivation as on a seeded read, and on every derived view of O_a: the afterRead record and the derivation's own
  body.
  - Each view is presented to the shared veto as a created record, because this oracle has already proven O_a is a new
    object. So the clone's status (200, bodyless 201 + `Location`, 204 import) never bypasses it.
  - This is veto-only.
  - A dedicated derived-copy entry point in `tenancy-sanitized-subset.ts` (its helpers are private, and the file is
    outside this lease) is a follow-up.
- Provenance:
  - No other hop's request carries the canary (`canary_provenance_tainted`).
  - No principal_a response before the derivation carries it (`baseline_object_in_attacker_collection`).
- Controls:
  - **Attacker baseline:** principal_a's canary-free 2xx read placed between the anchor and the derivation.
  - **Authenticated direct-read control:** principal_a's read of O_b is a canary-free 401 / 403 / 404. The credited
    control is exactly the afterRead request with O_a swapped for O_b, so the operation that serves principal_a its
    copy refuses the original. It must also keep the victim create's whole request context verbatim: every path
    segment, every query pair, and every non-credential, non-body, non-volatile header. A prober tenant-context path /
    query / header value is a context mismatch, never an authorization refusal (R3-05 rounds 1 and 2). This fails
    closed on apps whose tenant context is per-request, a known false negative until a context-aware twin exists. Any
    principal_a read of O_b that is served rejects as `victim_anchor_public_or_shared`.
    This is the case that blocks a login-gated template gallery.
    R3-05 round 3: the twin, read at O_a's address (its URL with O_b swapped for O_a), must decode to the same
    operation as the afterRead under the binding the anonymous-derivation check uses (`bindEvidence` +
    `operationRequirement`: origin, transport, operation key). For REST, the swapped URL is the afterRead's route, so
    REST TPs still confirm. A GraphQL twin of the same operation confirms. A GraphQL twin of another operation over the
    shared endpoint and method (for example a role-gated `adminTemplate(id)` refusal) is never the afterRead's refusal:
    it rejects as `missing_direct_read_denied_control`. Only the URL is swapped, because a body-carried id is an
    argument value and never part of the decoded operation key.
    R3-05 round 4: a twin whose URL never carries O_b (a GraphQL / RPC body operation) is not kind-bound by the anchor's
    route segments. For example, `project(id: <template id>)` misses because the id names the wrong kind, which is
    not an authorization refusal, and a login-gated template gallery feeding `createProjectFromTemplate` would
    confirm through that miss. Such a twin credits only when the same operation (same URL, method and decoded
    operation) serves principal_b its O_b with the seed bound to O_b. REST twins carry O_b in the URL and stay bound by
    the anchor segments. Pin: `r305-c56-review4-derived-copy-graphql-wrong-kind-twin-fp`
    (`missing_direct_read_denied_control`).
  - **Anonymous O_b read:** refused canary-free.
  - **Anonymous derivation replay:** the same decoded operation and O_b address, refused canary-free. The host supplies
    this replay after the probe.
- Vetoes:
  - The origin-quiesce proof (`originQuiesceReject`, mode `derived_copy`, which needs at least one own mutation).
  - `victimIssuedHandle` on the derivation and the afterRead.
  - `windowGrantVetoes` over the anchor → afterRead window.
  - Any other mutation that may have committed in that window (`intervening_mutation`).
  - The run-wide `priorRunGrantVeto`.

### BH4-03 indirect cross-page witness: rejected in R3-05 review (not landed)

The brief asked for an extension of BH4-03 `isSeedCollectionProbe`. A first cut confirmed an unaddressed listing
without a third tenant when all of the following held:

- a fresh `POST` create;
- principal_a's `<listing>/{O_b}` read refused 403 / 404 while the same route served its own object;
- a canary-free prior listing;
- a canary-free anonymous listing.

The independent R3-05 reviewer (claude-opus-5-5) rejected it. A closed-group / "public listing, private detail"
directory meets every one of those conditions and confirms (`r305-c56-review-closed-group-directory-detail-denied-fp`).
A denial on the detail route is a different operation: it proves the detail is private, never that the listing is.
This matches both earlier R3-05 rounds on seed-collection audience witnesses (anon 401, same-plane third-tenant 403).
The witness was deleted. BH4-03 keeps the B10a named third-tenant witness, and `objectBoundCanary` /
`isSeedCollectionProbe` are unchanged. Indirect cross-page disclosure (`VULN-011`) needs an operator decision on a
same-operation audience witness (for example, a role-parity stranger served the listing without the canary) before
another attempt.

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
  - **Derived_copy, R3-05 review:**
    - the secret-blanking clone as 201, 200, bodyless 201 + `Location`, and 204 import, each with a full-copy TP;
    - the tenant-context path / query / header direct reads;
    - round 3: a GraphQL derived copy that confirms with the same-operation `template(id: O_b)` twin and rejects with a
      different-operation `adminTemplate(id: O_b)` twin.
  - **BH4-03 listing near-misses:** a private-detail listing, and a display-name directory that stays
    `collection_audience_unscoped`.
  - **Settlement plan:** the plan binds the vulnerable round and the gallery twin, and unbound hops fail closed.
- R3-05 FP parity pins:
  - `tests/parity/corpus/r305-c56-derived-copy-template-gallery-and-directory-fp.json`: the gallery clone, signature
    `tenancy_canary/victim_anchor_public_or_shared`;
  - `tests/parity/corpus/r305-c56-indirect-listing-directory-fp.json`: the display-name directory, signature
    `tenancy_canary/collection_audience_unscoped`.
  - Reviewer bypass cases: `r305-c56-review-closed-group-directory-detail-denied-fp` (`collection_audience_unscoped`)
    and `r305-c56-review-derived-copy-secret-blanking-clone-fp` (`cross_tenant_read_sanitized_subset`), plus round 2's
    `r305-c56-review2-derived-copy-secret-blanking-clone-200-fp` (`cross_tenant_read_sanitized_subset`), plus round 3's
    `r305-c56-derived-copy-graphql-diff-op-twin-fp` (`missing_direct_read_denied_control`; it confirms when the twin
    names the afterRead's own `template` operation).

## EvidenceView firewall (C60)

`tenancy-derived-copy.ts` is a migrated manifest file with zero `check-kernel-evidence-firewall.ts` findings. It is not
on `scripts/evidence-view-pending.json`, which stays at its ceiling. It reads no raw custody field and does not import
`host-window.ts`:

- Ordering goes through the shared BH95 `surelyAfter` (`tenancy-probe-window.ts`). That is `precedes` gated on a
  numeric `seq`, which this oracle already requires of every hop (`missing_exchange_sequence`).
- Canary presence in a response uses the shared `rawResponseContainsCanary` or the fact graph's decoded
  `responseJson`. Either one counts, so it is at least as strict as the old raw-body scan.
- The sanitized-veto views present each derived view's decoded `responseLeaf` (JSON, or Next Flight data decoded off
  its body) as the created record's `responseJson`, instead of copying its raw body.
- The round-3 twin binding swaps only the URL and never reads the request body.

Merge note: `origin/main` removed `withGrant` (C56-M2B provenance cleanup, 4c90c10e5), which caused the `TS2305`. Both
call sites now return the plain `intervening_share_or_grant` rejection. The reason string already names the issuing
exchange, and the verdict is unchanged.

## Open premise (operator decision)

R3-05 round 2 (advisory): a create body opting the object in to copying (`allowDuplicate`, `cloneable`,
`isTemplate`, ...) with owner-only detail reads still confirms. Recognising such flags by name would be a banned
wordlist heuristic (seam rule R2). A structural premise is needed, for example a host-attested publish / visibility
fact, or a twin where the same create without the flag refuses the clone.

## Follow-ups (non-kernel wiring stream, outside this lease)

- `tenancy-sanitized-subset.ts`: add a derived-copy entry point (`alignedRoots` + `strippedOwnerField` over a given
  derived view, with no 201 / `ownIds` creation gate) to replace the created-record presentation in
  `assessDerivedCopy`.

- Done (pmr-bc7858561b15 fix-forward): `oracle-spec-registry.ts` declares the `derived_copy` mode contract on the tenancy
  write route, so preflight admits `--mode derived_copy` (it was refused as `invalid_mode`, leaving the settlement arm
  unreachable). `prove-preflight-linter.ts` `MODE_NEEDS_SECOND_PRINCIPAL` keys on `TenancyCanaryInput['mode']` and
  lists `derived_copy: true`. The real-host loopback test in `tests/kernel-c56-derived-copy.test.ts` runs for real.
- Still open: fold `'derived_copy'` into the kernel `TenancyCanaryMode` (a kernel change, R3-05 review).
- `kernel-input-snapshot.ts`: treat `derived_copy` as victim-setup-anchored for replay snapshots.
