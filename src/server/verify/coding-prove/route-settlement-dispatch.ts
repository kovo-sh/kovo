/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `RouteSettle`). The ONE reader of
 * `GENERATED_ROUTE_SETTLEMENTS` (flat `oracles/<name>.settle.ts` modules, keyed by snake_case settlement arm): a
 * resolved arm that a flat module claims settles there; every other arm keeps its built-in prove-host handler. A lane
 * that moves an arm out of `prove-host-settlement.ts` lands one `.settle.ts` plus a regen and never edits the hub; the
 * hub's built-in handler for a claimed arm becomes optional (shadowed) and is deleted with its legacy module later.
 */
import type { ArmedSettlementTable } from './auto-armer/engine.ts'
import type {
  ResolvedAutoArmerPlan,
  SettlementArm,
  UnroutedAutoArmerPlan,
} from './auto-armer/types.ts'
import type { RouteSettle, RouteSettlementIndex } from './oracle-module-contract.ts'
import type { RouteSettledArm } from './oracles/generated-oracle-settlements.ts'

type ArmHandler<R> = (plan: ResolvedAutoArmerPlan) => R

/**
 * The prove-host built-in arm table: a handler is required for every arm no flat route settlement claims (a missing
 * one is a tsc error) and optional for a claimed arm (the route settlement always settles it).
 */
export type BuiltInSettlementArms<R> = {
  readonly [K in Exclude<SettlementArm, RouteSettledArm>]: ArmHandler<R>
} & { readonly [K in RouteSettledArm]?: ArmHandler<R> } & {
  readonly unrouted: (plan: UnroutedAutoArmerPlan) => R
}

/** Where a resolved arm settles (closed). */
export type RouteSettlementLookup =
  | { readonly kind: 'route_module'; readonly arm: SettlementArm; readonly settle: RouteSettle }
  | { readonly kind: 'built_in'; readonly arm: SettlementArm }

/** Where `arm` settles in a route-settlement index (pure; the hub passes `GENERATED_ROUTE_SETTLEMENTS`). */
export function resolveRouteSettlement(
  arm: SettlementArm,
  index: RouteSettlementIndex,
): RouteSettlementLookup {
  const settle = Object.hasOwn(index, arm) ? index[arm] : undefined
  return settle === undefined ? { kind: 'built_in', arm } : { kind: 'route_module', arm, settle }
}

/**
 * The exhaustive auto-armer table over a route-settlement index: every arm the index claims settles through its route
 * module (counted per arm) ahead of any built-in handler; every other arm keeps its built-in handler.
 */
export function armRouteSettlements<R>(
  index: RouteSettlementIndex,
  builtIns: BuiltInSettlementArms<R>,
  settleRoute: (settle: RouteSettle, plan: ResolvedAutoArmerPlan) => R,
  onCounter: (name: string) => void,
): ArmedSettlementTable<R> {
  const routed = new Map<SettlementArm, ArmHandler<R>>()
  for (const arm of Object.keys(index) as SettlementArm[]) {
    const hit = resolveRouteSettlement(arm, index)
    if (hit.kind === 'built_in') continue
    routed.set(arm, plan => {
      onCounter(`coding_prove.route_settlement.dispatched.${arm}`)
      return settleRoute(hit.settle, plan)
    })
  }
  // Sound for the generated index: `BuiltInSettlementArms` requires a handler for every arm it leaves unclaimed.
  return Object.freeze({ ...builtIns, ...Object.fromEntries(routed) }) as ArmedSettlementTable<R>
}
