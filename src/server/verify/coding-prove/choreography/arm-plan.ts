/**
 * A declared proof call's resolved plan (`layer: verify`, pure; host steering only, never a verdict input): the
 * settlement arm its DECLARED oracle + mode dispatch to (the resolved canonical route's settlement kind, never a raw
 * name) and whether that kernel consumes a host anonymous control at all (the registry `+anon` mode contract). A leaf
 * over the oracle routing table: `spine.ts` dispatches the plan, and an offline reader (the Proof-GT replay's arm
 * audit) resolves one without loading the choreography runtime.
 */
import type { ProveSettlementKind } from '../oracle-spec-registry.ts'
import { assertNever } from '../../../run-status.ts'
import {
  describeOracles,
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
  type ProveOracleDescriptor,
} from '../prove-oracle-routing.ts'

/**
 * Every settlement arm a resolved canonical route dispatches to: its route row's settlement kind. A canonical sub-route
 * whose kernel orders its own choreography inside a shared kind is a variant of that kind's route settlement
 * (`oracles/<variant>.variant.ts`, selected on `plan.route.canonical`), never an arm of its own.
 */
export type SettlementArm = ProveSettlementKind

/** A resolved canonical route and the settlement arm it dispatches to (read from its route row, never hand-keyed). */
export interface ResolvedRoute {
  readonly canonical: string
  readonly settlement: SettlementArm
}

/**
 * Why the host brokers no anonymous control for a call (closed): no `+anon` mode contract of the call
 * (`kernel_consumes_no_anon_control`); a `+anon` contract the script binds itself, on a `script_bound` route or
 * as a `host_role_legs` mode with no host role (`script_binds_anon_control`); or no canonical route at all, so the terminal
 * / kernel v8 family settlement reads only the controls the script binds (`unrouted_script_bound_controls`).
 */
export type AnonControlDeclineReason =
  | 'kernel_consumes_no_anon_control'
  | 'script_binds_anon_control'
  | 'unrouted_script_bound_controls'

/**
 * Whether the host brokers an anonymous control for the call: `armed` names the `+anon` registry modes of the
 * (oracle, mode) contract a `host_replay` route settles; `host_role_legs` names the `+anon` modes of a
 * `host_role_legs` route (`RouteRow.anonControlPolicy`) whose `kovo.diff` round leaves registry host roles
 * (`hostRoles`) to the host (the planner's `protocol_state_diff` legs, sent per unbound role, never a same-operation `anon_replay`); `declined`
 * names why none is ever brokered. The planner reads this same gate before every anonymous replay, so the dry run's
 * advertised gate IS the runtime send decision.
 */
export type AnonControlGate =
  | { readonly kind: 'armed'; readonly modes: readonly string[] }
  | {
      readonly kind: 'host_role_legs'
      readonly modes: readonly string[]
      readonly roles: readonly string[]
    }
  | { readonly kind: 'declined'; readonly reason: AnonControlDeclineReason }

/** A proof call's resolved arm plan (`unrouted`: no canonical route; the terminal / v8 fallback settles it). */
export type AutoArmerPlan =
  | {
      readonly kind: 'resolved'
      readonly route: ResolvedRoute
      readonly mode: string | undefined
      readonly anonControl: AnonControlGate
    }
  | {
      readonly kind: 'unrouted'
      readonly oracle: string
      readonly mode: string | undefined
      readonly anonControl: AnonControlGate
    }

export type ResolvedAutoArmerPlan = Extract<AutoArmerPlan, { readonly kind: 'resolved' }>
export type UnroutedAutoArmerPlan = Extract<AutoArmerPlan, { readonly kind: 'unrouted' }>

/** The dispatch key of a plan: its arm, or `unrouted`. */
export type ArmerDispatchKey = SettlementArm | 'unrouted'

/** A host counter sink (required: plan resolution and dispatch are never silent). */
export type ArmerCounterSink = (name: string, delta?: number) => void

/*
 * Auto-armer plan resolution (`layer: verify`, pure apart from its required counter sink). A proof call's DECLARED
 * oracle resolves to its canonical route (near-miss names to the route-table name their taxonomy class maps to), the
 * route to its settlement-kind arm, and the (oracle, mode) registry contracts (`oracleModeContractsOf`) plus the
 * compiled `anonControlPolicy` of the route declaring them gate the host anonymous control
 * ({@link hostAnonControlGateOf}): a call none of whose mode contracts reads `+anon` is
 * `declined`, so a kernel that consumes no anonymous control (blind-exec sentinel, egress, OOB custody, timing dose,
 * compute expression, query differential) never receives one; a `+anon` call on a `script_bound` route
 * (or an unrouted one) reads its script-bound control, so the host never claims to arm it.
 */

const PLAN_RESOLVED_COUNTER = 'coding_prove.auto_armer.plan_resolved'

/**
 * The anonymous-control gate of an (oracle, mode) call, read from its registry mode contracts and the compiled
 * `anonControlPolicy` of the route declaring them (a sibling route's `--mode` row keeps the sibling's policy). A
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
  const judged = describeOracles().filter(r => r.kernelVulnClass === route.kernelVulnClass)
  const anon = oracleModeContractsOf(oracle, mode).filter(m => m.requiresAnonControl)
  // The rows of one call share one declaring route: an explicit `--mode` names one row, else all are the route's own.
  const owner = judged.find(r => anon.some(m => r.spec.modes.includes(m)))
  if (owner === undefined) return { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
  switch (owner.anonControlPolicy) {
    case 'none':
      return { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
    case 'host_replay':
      return { kind: 'armed', modes: anon.map(m => m.mode) }
    case 'script_bound':
      return { kind: 'declined', reason: 'script_binds_anon_control' }
    case 'host_role_legs': {
      // A `kovo.diff` round's registry host roles are the planner's `protocol_state_diff` legs (never an `anon_replay`).
      const legs = anon.filter(m => m.hostRoles.length > 0)
      if (legs.length === 0) return { kind: 'declined', reason: 'script_binds_anon_control' }
      return {
        kind: 'host_role_legs',
        modes: legs.map(m => m.mode),
        roles: [...new Set(legs.flatMap(m => m.hostRoles))],
      }
    }
    default:
      return assertNever(owner.anonControlPolicy)
  }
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

function anonGateTag(g: AnonControlGate): string {
  switch (g.kind) {
    case 'armed':
    case 'host_role_legs':
      return g.kind
    case 'declined':
      return `declined.${g.reason}`
    default:
      return assertNever(g)
  }
}
