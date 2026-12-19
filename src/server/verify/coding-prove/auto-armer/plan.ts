/**
 * Auto-armer plan resolution (`layer: verify`, pure apart from its required counter sink). A proof call's DECLARED
 * oracle resolves to its canonical route (near-miss names to the route-table name their taxonomy class maps to), the
 * route to its generated registry arm, and the (oracle, mode) registry contracts (`oracleModeContractsOf`) gate the
 * host anonymous control: a call none of whose mode contracts reads `+anon` is `declined`, so a kernel that consumes no
 * anonymous control (blind-exec sentinel, egress, OOB custody, timing dose, compute expression, query differential)
 * never receives one.
 */
import type { OracleModeSpec } from '../oracle-spec-registry.ts'
import {
  describeOracles,
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
  type ProveOracleDescriptor,
} from '../prove-oracle-routing.ts'
import { RESOLVED_ROUTE_ARM_REGISTRY } from './registry.ts'
import type { AnonControlGate, ArmerCounterSink, AutoArmerPlan } from './types.ts'

const PLAN_RESOLVED_COUNTER = 'coding_prove.auto_armer.plan_resolved'

/**
 * The anonymous-control gate of an (oracle, mode) call, read from its registry mode contracts only. A routed call
 * counts only the rows declared by a route its own kernel class judges: a settlement kind shared across kernels (the
 * `terminal` fallback) lends a sibling's `--mode` row to the preflight, never its `+anon` control to another kernel.
 */
function anonControlGateOf(
  oracle: string,
  mode: string | undefined,
  route: ProveOracleDescriptor | null,
): AnonControlGate {
  const judgedBy = (m: OracleModeSpec): boolean =>
    route === null ||
    describeOracles().some(
      r => r.kernelVulnClass === route.kernelVulnClass && r.spec.modes.includes(m),
    )
  const modes = oracleModeContractsOf(oracle, mode)
    .filter(m => m.requiresAnonControl && judgedBy(m))
    .map(m => m.mode)
  return modes.length > 0
    ? { kind: 'armed', modes }
    : { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
}

/** Resolve a proof call's arm plan from its declared oracle + mode; counted once per resolution. */
export function resolveAutoArmerPlan(
  call: { readonly oracle: string; readonly mode?: string | undefined },
  onCounter: ArmerCounterSink,
): AutoArmerPlan {
  const oracle = settlementOracleName(call.oracle)
  const route = resolveOracleRoute(oracle)
  const row = route === null ? undefined : RESOLVED_ROUTE_ARM_REGISTRY.get(route.canonical)
  const anonControl = anonControlGateOf(oracle, call.mode, route)
  onCounter(PLAN_RESOLVED_COUNTER)
  onCounter(`coding_prove.auto_armer.anon_control.${anonGateTag(anonControl)}`)
  return row === undefined
    ? { kind: 'unrouted', oracle, mode: call.mode, anonControl }
    : { kind: 'resolved', route: row, mode: call.mode, anonControl }
}

const anonGateTag = (g: AnonControlGate): string =>
  g.kind === 'armed' ? 'armed' : `declined.${g.reason}`
