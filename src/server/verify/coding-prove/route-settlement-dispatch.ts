/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `RouteSettle`). The ONE reader of
 * `GENERATED_ROUTE_SETTLEMENTS` (flat `oracles/<name>.settle.ts` modules, keyed by snake_case settlement arm): every
 * resolved arm settles through its route module (the generated index claims every arm, so there is no built-in arm
 * table), and an unrouted plan through the caller's unrouted handler.
 */
import type { ArmedSettlementTable } from './auto-armer/engine.ts'
import type {
  ResolvedAutoArmerPlan,
  SettlementArm,
  UnroutedAutoArmerPlan,
} from './auto-armer/types.ts'
import type { RouteSettle, RouteSettlementIndex } from './oracle-module-contract.ts'

/**
 * The exhaustive auto-armer table over a route-settlement index: every arm settles through its route module (counted
 * per arm); an unrouted plan through `unrouted`.
 */
export function armRouteSettlements<R>(
  index: RouteSettlementIndex,
  unrouted: (plan: UnroutedAutoArmerPlan) => R,
  settleRoute: (settle: RouteSettle, plan: ResolvedAutoArmerPlan) => R,
  onCounter: (name: string) => void,
): ArmedSettlementTable<R> {
  const routed = (Object.keys(index) as SettlementArm[]).map(arm => {
    const settle = index[arm]
    const handler = (plan: ResolvedAutoArmerPlan): R => {
      onCounter(`coding_prove.route_settlement.dispatched.${arm}`)
      return settleRoute(settle, plan)
    }
    return [arm, handler] as const
  })
  // Sound: `RouteSettlementIndex` holds a route settlement for every `SettlementArm` (a missing module is a tsc error).
  return Object.freeze({ ...Object.fromEntries(routed), unrouted }) as ArmedSettlementTable<R>
}
