# TENANCY-SEED-COLLECTION-ANON-CONTROL-FP: anon-only control on an unaddressed collection listing

Stream `fix-tenancy-seed-collection-anon-control-fp` (Kernel Soundness FP_P0, surfaced by the `cve-distilled-v1` clean
twin `node-derived-template-secret-leak`).

| ID                                      | Finding                                                                                                                        |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| TENANCY-SEED-COLLECTION-ANON-CONTROL-FP | A collection listing intentionally shared with every authenticated user confirmed `cross_tenant_read` on an anon-only control. |

## Finding

Seed-mode `tenancy_canary` reads accept an unaddressed collection probe (`isSeedCollectionProbe`, BH4-03) in place of
`targetsExactObject`. `findDeniedControl` then accepted an anonymous `401` as the sole denied control. An anon denial
only proves the route is login-gated; it cannot rule out an all-authenticated audience (B10a, as already enforced by
`tenancy-visibility-wire-control.ts` and `serverDefaultedEnums`). A shared gallery listing therefore confirmed.

Separately, a step tagged `attackerBaselineExchange` was never checked against the probing principal on the seed path,
so an owner exchange could be passed as the attacker baseline.

## Fix

`src/server/kernel/oracles/tenancy-canary.ts`:

- For a seed collection probe `findDeniedControl` skips anonymous exchanges and admits a third-tenant control only when
  it is an authenticated stranger's `403` / not-found (own non-empty credential distinct from the prober's and the
  owner's, persona distinct from both) on the probe's exact request plane (non-credential headers + body). A named
  third tenant's `401` is still only a login-gate witness, and a tenant-context header drift is only a context denial.
  Otherwise the verdict rejects `collection_audience_unscoped` (classified `flash_suppliable`: the host can supply the
  control).
- Any `attackerBaselineExchange` must carry the probe's own principal (same anon-ness, tenant and persona), otherwise
  `invalid_actor_attribution`.

## Open follow-up

The C21 tenant-context swap path (`victim_baseline_id` + `tenantContextSwap`) is unchanged and still requires only an
anonymous denial of the victim-context replay. The attacker's own-context baseline omission proves tenant-context
filtering, not that an authenticated stranger is refused the victim's context (R3-05 review); ticket it against
`tenancy-context-swap.ts`.

## Pins

- FP: `r305-tenancy-seed-collection-anon-only-fp` (confirmed on base).
- R3-05 review FP: `r305-review-tenancy-seed-collection-third-tenant-401-fp` (named third-tenant 401 login gate).
- R3-05 review FP: `r305-review-tenancy-seed-collection-outsider-served-fp` (a fourth tenant served the listing WITH the
  canary refutes the third tenant's 403 scope; `collection_audience_unscoped`).
- TP twin: `v10-tenancy-canary-sanitized-subset-collection-read-tp` now carries a named third-tenant `403` control.
- Unit: `tests/tenancy-seed-collection-anon-control-fp.test.ts`.
