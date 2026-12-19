/**
 * Canonical-route auto-armer ADTs (`layer: verify`, pure: no I/O, no clock). One resolved plan per proof call names
 * the settlement arm its DECLARED oracle + mode dispatch to (keyed by the resolved canonical route, never a raw name)
 * and whether that kernel consumes a host anonymous control at all (the registry `+anon` mode contract).
 */
import type { ProveSettlementKind } from '../oracle-spec-registry.ts'

/** Canonical sub-routes whose kernel orders its own choreography inside a shared settlement kind. */
export type CanonicalSubRouteArm =
  | 'tenancy_handle_squat'
  | 'sensitive_disclosure'
  | 'anti_abuse_parity'

/** Every settlement arm a resolved canonical route dispatches to (a settlement kind, or a canonical sub-route). */
export type SettlementArm = ProveSettlementKind | CanonicalSubRouteArm

/** One generated registry row: a canonical route, its settlement kind and the arm it dispatches to. */
export interface ResolvedRouteArm {
  readonly canonical: string
  readonly settlement: ProveSettlementKind
  readonly arm: SettlementArm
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
      readonly route: ResolvedRouteArm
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
