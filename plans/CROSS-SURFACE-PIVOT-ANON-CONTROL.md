# CROSS-SURFACE-PIVOT-ANON-CONTROL

batch-5apps P1-3: on `cross_surface_pivot`, the pre-kernel diagnostic counted 1 denied same-path anonymous
`role:'control'` exchange. The confirmation kernel received 0 denied controls and rejected `missing_negative_control`.

## Defect

- `CSP-ANON-01`: the `v8_family` registry entry point (`terminal-oracle-registry.ts` `defaultV8FamilyHandler`, then
  `control-legitimacy.ts` `extractV8KernelStageContext`) dropped the host-declared pre-chain control. Hydration never
  fills `preChainControlDenied` or `controlScope` for the pivot. A `v8_family` transcript carries no role arm overrides,
  so the control kept its default `probe` arm and missed the `control`-arm scan.

## Fix

- The registry passes the host-declared control scope (`econCtx`, `exchangeIds`) to stage extraction for every family.
  A hydrated scope still wins.
- The pivot takes its probe from the host-declared terminal hop: `probe` arm, 2xx first, never a declared control.
- The pivot admits the same-route declared pre-chain arms as its spec control only when at least one of them is denied
  (4xx or an anonymous path-leaving redirect).
- Every admitted control still runs `assertLegitimateControl`.
- The single-hop pivot still settles only from a composite DAG. The kernel now reports
  `cross_surface_pivot_requires_composite_dag` instead of the misleading `missing_negative_control`.

## Rejecting FP pin

- `r305-cross-surface-pivot-wrong-path-anon-fp`: the only declared control is an anonymous 403 on another path. It never
  stands as the terminal-surface control.
- `tests/cross-surface-pivot-anon-control.test.ts` also pins the same-path anonymous 200 and probe-as-own-control
  variants.
