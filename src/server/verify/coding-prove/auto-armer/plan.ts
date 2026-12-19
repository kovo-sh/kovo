/**
 * Auto-armer plan resolution (`layer: verify`, pure apart from its required counter sink). A proof call's DECLARED
 * oracle resolves to its canonical route (near-miss names to the route-table name their taxonomy class maps to), the
 * route to its settlement-kind arm, and the (oracle, mode) registry contracts (`oracleModeContractsOf`) plus the arm
 * gate the host anonymous control ({@link hostAnonControlGateOf}): a call none of whose mode contracts reads `+anon` is
 * `declined`, so a kernel that consumes no anonymous control (blind-exec sentinel, egress, OOB custody, timing dose,
 * compute expression, query differential) never receives one; a `+anon` call on an arm outside `HOST_ANON_REPLAY_ARMS`
 * (or an unrouted one) reads its script-bound control, so the host never claims to arm it.
 */
import type { OracleModeSpec } from '../oracle-spec-registry.ts'
import {
  describeOracles,
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
  type ProveOracleDescriptor,
} from '../prove-oracle-routing.ts'
import {
  HOST_ANON_REPLAY_ARMS,
  type AnonControlGate,
  type ArmerCounterSink,
  type AutoArmerPlan,
} from './types.ts'

const PLAN_RESOLVED_COUNTER = 'coding_prove.auto_armer.plan_resolved'

/**
 * The anonymous-control gate of an (oracle, mode) call, read from its registry mode contracts and its route's arm. A
 * routed call counts only the rows declared by a route its own kernel class judges: a settlement kind shared across
 * kernels (the `terminal` fallback) lends a sibling's `--mode` row to the preflight, never its `+anon` control to
 * another kernel.
 */
function anonControlGateOf(
  oracle: string,
  mode: string | undefined,
  route: ProveOracleDescriptor | null,
): AnonControlGate {
  if (route === null) return { kind: 'declined', reason: 'unrouted_script_bound_controls' }
  const judgedBy = (m: OracleModeSpec): boolean =>
    describeOracles().some(
      r => r.kernelVulnClass === route.kernelVulnClass && r.spec.modes.includes(m),
    )
  const modes = oracleModeContractsOf(oracle, mode)
    .filter(m => m.requiresAnonControl && judgedBy(m))
    .map(m => m.mode)
  if (modes.length === 0) return { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
  const hostReplays: readonly string[] = HOST_ANON_REPLAY_ARMS
  return hostReplays.includes(route.settlement)
    ? { kind: 'armed', modes }
    : { kind: 'declined', reason: 'script_binds_anon_control' }
}

/** A declared proof call as the anonymous-control gate reads it (its oracle and optional `--mode`). */
export interface AnonControlCall {
  readonly oracle: string
  readonly mode?: string | undefined
}

/**
 * The anonymous-control gate of a declared call (pure, uncounted): the gate {@link resolveAutoArmerPlan} stamps on the
 * call's plan, and the one the negative-control planner reads before every host anonymous replay.
 */
export function hostAnonControlGateOf(call: AnonControlCall): AnonControlGate {
  const oracle = settlementOracleName(call.oracle)
  return anonControlGateOf(oracle, call.mode, resolveOracleRoute(oracle))
}

/** Resolve a proof call's arm plan from its declared oracle + mode; counted once per resolution. */
export function resolveAutoArmerPlan(
  call: AnonControlCall,
  onCounter: ArmerCounterSink,
): AutoArmerPlan {
  const oracle = settlementOracleName(call.oracle)
  const route = resolveOracleRoute(oracle)
  const anonControl = anonControlGateOf(oracle, call.mode, route)
  onCounter(PLAN_RESOLVED_COUNTER)
  onCounter(`coding_prove.auto_armer.anon_control.${anonGateTag(anonControl)}`)
  if (route === null) return { kind: 'unrouted', oracle, mode: call.mode, anonControl }
  const resolved = Object.freeze({ canonical: route.canonical, settlement: route.settlement })
  return { kind: 'resolved', route: resolved, mode: call.mode, anonControl }
}

const anonGateTag = (g: AnonControlGate): string =>
  g.kind === 'armed' ? 'armed' : `declined.${g.reason}`
