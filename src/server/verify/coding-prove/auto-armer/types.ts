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

/** Why the host brokers no anonymous control for a call (closed). */
export type AnonControlDeclineReason = 'kernel_consumes_no_anon_control'

/**
 * Whether the call's kernel consumes a host anonymous control: `armed` names the `+anon` registry modes of the
 * (oracle, mode) contract; `declined` means no mode contract of the call reads one, so none is ever brokered.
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
