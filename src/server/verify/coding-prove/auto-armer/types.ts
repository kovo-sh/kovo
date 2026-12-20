/**
 * Canonical-route auto-armer ADTs (`layer: verify`, pure: no I/O, no clock). One resolved plan per proof call names
 * the settlement arm its DECLARED oracle + mode dispatch to (the resolved canonical route's settlement kind, never a
 * raw name) and whether that kernel consumes a host anonymous control at all (the registry `+anon` mode contract).
 */
import type { ProveSettlementKind } from '../oracle-spec-registry.ts'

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
 * The settlement arms whose host sends the anonymous control a `+anon` kernel reads: their route settlement asks the
 * negative-control planner (`prove-neg-control-planner.ts`) for the host's anonymous replay of its probe, or (for
 * `protocol_state`) its sub-oracle's `kovo.diff` hooks send the mode's registry `hostRoles` anonymous control when the
 * round leaves it unbound (`prove-protocol-state-diff-synthesis.ts`). A call on any other arm whose kernel reads an
 * anonymous control reads the one its script binds: the planner never sends it one.
 */
export const HOST_ANON_REPLAY_ARMS = [
  'tenancy',
  'intra_tenant_rbac',
  'field_scope_rls',
  'header_contract',
  'protocol_state',
] as const satisfies readonly SettlementArm[]

/**
 * Why the host brokers no anonymous control for a call (closed): no `+anon` mode contract of the call
 * (`kernel_consumes_no_anon_control`); a `+anon` contract on an arm outside {@link HOST_ANON_REPLAY_ARMS}, whose kernel
 * reads the script-bound anonymous control (`script_binds_anon_control`); or no canonical route at all, so the terminal
 * / kernel v8 family settlement reads only the controls the script binds (`unrouted_script_bound_controls`).
 */
export type AnonControlDeclineReason =
  | 'kernel_consumes_no_anon_control'
  | 'script_binds_anon_control'
  | 'unrouted_script_bound_controls'

/**
 * Whether the host brokers an anonymous control for the call: `armed` names the `+anon` registry modes of the
 * (oracle, mode) contract its host-replay arm settles; `declined` names why none is ever brokered. The planner reads
 * this same gate before every anonymous replay, so the dry run's advertised gate IS the runtime send decision.
 */
export type AnonControlGate =
  | { readonly kind: 'armed'; readonly modes: readonly string[] }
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
