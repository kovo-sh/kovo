# TENANCY-HTML-PRG-COLLECTION-QUERY-ID: server-rendered created-object bindings for `tenancy_canary`

Stream `fix-tenancy-html-prg-collection-and-query-id` (`@oss-finder-judge` Two-Strike P0 Item 1, Janeway v2 J-N1 / J-N1b /
J-N2).

| ID                          | Finding                                                                                                       |
| --------------------------- | ------------------------------------------------------------------------------------------------------------- |
| TENANCY-PRG-COLLECTION-LOC  | 1a: a PRG create redirecting to a collection `Location` (no item id) never bound a created object.            |
| TENANCY-HTML-TENANT-SELECT  | 1b: an HTML listing probe differing from the prober's baseline only by a tenant selector never bound.         |
| TENANCY-QUERY-CARRIED-ID    | 1c: a probe carrying the created id in a query parameter (`?copy_task=N`, `?q=id N`) never bound.             |
| TENANCY-TENANT-REF-SEGMENTS | J-N1: tenant-prefixed routes (`/<tenant_a>/items/:id` vs `/<tenant_b>/...`) failed exact segment equality.    |
| TENANCY-PRG-WRITE-MODE      | J-N1b: PRG HTML created-id binding was `read`-only; cross-tenant HTML writes stayed unbound.                  |
| TENANCY-HTML-SEED-SEGMENT   | J-N2: an HTML / text victim-seed before-read (no JSON id record) never bound its path id in `write`/`delete`. |

## Fix

All logic lives in `src/server/kernel/oracles/tenancy-created-id.ts`. `canaryCore` stays the same size. The only change in
`tenancy-canary.ts` is that `isSeedCollectionProbe` now also accepts a `collection` created-object binding.

- **J-N1 `tenantRefSegmentsMatch`**: owner and probe path segments are compared one to one. A segment may differ only
  where the owner's segment is the owner's attested `actorTenant` (the declared `tenant_ref`) and the probe's segment is
  the prober's own distinct, named `tenant_ref`. There is no vocabulary list. Any other mismatch rejects: a third
  tenant's prefix, an unrelated prefix, a differing non-tenant segment, or a same-tenant mismatch.
- **`prgCreatedObject`** (shared by read and write): handles a non-JSON, canary-free, canary-carrying PRG create in one
  of two ways.
  - It already bound the `extractPrgRedirectId` Location id. The owner readback must be exactly that `Location`.
  - (1a) `collectionLocationObject`: the create redirects to a digit-free collection `Location`. The id is the ONE
    distinct id among the owner's id-addressed show-page readbacks. Each such page sits below the collection, has
    static tails, and echoes the canary. The create request must never name the id as a whole token, and nothing at or
    before the create may mention it.

  Readbacks must be later exchanges on the create's credential lineage, and never the first exchange after the redirect
  (that one can be a flash replay).

- **Read probes** (`prgHtmlReadBinding`): the probe addresses the id by path, with J-N1 prefix equivalence and a static
  tail. Otherwise it sits on the object's collection route and differs from the prober's own canary-free baseline of the
  same target in exactly ONE query parameter. The baseline runs after the create and before the probe, and is bound by
  decoded operation through `bindEvidence`. That one parameter must do one of these:
  - (1c) carry the id as a whole token next to digit-free words only, where the baseline value did not carry it;
  - (1b) select the owner's `tenant_ref`, where the baseline named no tenant or the prober's own.

  Both of these bind with `collection: true`, so the B10a collection audience witness applies: a named third tenant
  denied on the exact request plane, and no outsider served the canary. Anon-only login controls never scope them. The
  share, public and anon vetoes all still run.

- **J-N1b `prgHtmlWriteBinding`**: the before-read is an owner lineage readback of the object path that echoes the victim
  canary. The write probe addresses the id by path. In `htmlReadbackHolds`, the after-read must be an owner non-JSON read
  of that path, recorded after the probe, that echoes the mutation canary. No owner-tenant request may ever have sent
  that canary (self-submit or flash).
- **J-N2 `htmlSeedPathBinding`**: handles `write`/`delete` with an HTML victim-seed before-read. That before-read must
  never be the owner's first exchange after the mint. The id is the one templated segment the before-read shares with the
  probe at the same position. The probe has a J-N1 prefix and a static tail. The binding is vetoed when a named non-owner
  tenant mentioned the id before the probe.

## Pins

- `tests/tenancy-html-prg-collection-and-query-id.test.ts`: the 6 vulnerable shapes confirm, and their clean twins reject.
- FP corpus with per-pin signatures:
  - `r305-tenancy-prg-collection-flash-replay-fp`
  - `r305-tenancy-query-id-unrelated-page-fp` (`collection_audience_unscoped`)
  - `r305-tenancy-tenant-prefix-third-tenant-fp`

## Follow-ups (outside this lease)

- J-N1 in the JSON `echoedCreateBinding` / `structuralAnchorId` path (`tenancy-context-swap.ts`): exact segment
  equality still applies there.
- 1c on routes without a tenant prefix: if a real IDOR also serves an outsider, the B10a audience witness has no
  scoping denial, so it stays a false negative. This is the fail-closed choice: query-carried ids are indistinguishable
  from `?page=N` listings without a scoped-audience witness.
