# COHORT-B-N2-CROSS-SURFACE-ALIAS-PRG: bind HTML PRG created ids probed on a cross-surface alias route

- Date: 2026-12-12
- Stream: `fix-tenancy-created-id-cross-surface-alias` (kernel lane, R3-05 review required).
- Scope: `src/server/kernel/oracles/tenancy-created-id.ts` (behavioral). `tenancy-context-swap.ts` is unchanged: J-N1
  `tenantRefSegmentsMatch` stays the only `tenant_ref` swap.
- Framing: defensive verification-kernel QA (`tenancy_canary` `read`). Clean twins keep `0` FP.

## Problem (Cohort B 2-strike N2)

A server-rendered create answers `302 Location: /partners/requests/42`, and the owner reads that page back with the
canary on the create's credential lineage (`prgCreatedObject`). The cross-tenant probe reads the same object on another
route surface, `/requests/42/cancelation/new`. `prgHtmlReadBinding` only bound a probe through `addressesByPath`. That
check requires the owner's exact Location prefix before the id (J-N1 `tenantRefSegmentsMatch`, equal length). So every
alias route ended at `victim_object_binding_missing`, even with the canary in the probe's HTML.

## Change

| ID                                  | Surface                                                              | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Pin                                                                                               |
| ----------------------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| COHORT-B-N2-CROSS-SURFACE-ALIAS-PRG | `prgHtmlReadBinding` -> `addressesByAlias` (`tenancy-created-id.ts`) | Applies only after `addressesByPath` misses, on the already-bound `prgCreatedObject`, so all of these still hold: a server-minted, first-appearance, single-mint PRG id; an owner lineage HTML readback echoing the canary; a non-JSON probe on the create's origin. The probe path holds the id directly after the SAME segment that precedes it on the owner path (same collection). Every other probe segment is digit-free static, so the id is the only id segment. Neither path spells any named tenant attested in the graph: tenant-scoped routes only swap under J-N1, and a third tenant's prefix is another object. No named non-owner tenant mentioned the id before the probe (`foreignSighting`), because a per-tenant id counter gives the prober its own same-id object. Every later `tenancy_canary` gate still runs (non-collection binding). | `tests/kernel-created-id-cross-surface-alias.test.ts`, `r305-created-id-foreign-sighted-alias-fp` |

## Clean twins (all reject)

- Foreign-sighted id: the prober's (or a third tenant's) own page linked `/requests/42/` before the probe.
- Cross-resource numeric collision: the same id under another collection segment (`/invoices/42/...`, `/requests/partners/42`).
- Attested tenant-scoped prefixes (`/tenant-a/requests/42/...`, `/tenant-c/requests/42`). Existing pin
  `r305-tenancy-tenant-prefix-third-tenant-fp` still rejects.
- R3-05 review: verb-route cross-resource collision (`POST /items` -> `/items/edit/42`, probe `/invoices/edit/42`). The owner
  prefix must be the create's server-attested collection (the `POST` path or the 1a collection `Location`). The probe prefix may
  only add or drop leading namespace segments, so a sibling namespace (`/customers/requests/42`) also rejects. Pin
  `r305-review-created-id-verb-route-alias-collision-fp`.
- Digit-bearing prefix (`/v2/...`) or tail (`/requests/42/7`), a different id, `%`-escaped targets, and a JSON alias probe.

## Out of scope

- J-N1b `write` (`prgHtmlWriteBinding`) and J-N2 `htmlSeedPathBinding` still require the owner prefix. A write alias needs
  its own review, because its after-read witness sits on the owner path.
