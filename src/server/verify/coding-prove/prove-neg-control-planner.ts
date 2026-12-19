/**
 * The unified host negative-control planner (`layer: verify`, NEG-CONTROLS Track A2). Every settlement that brokers a
 * pre-kernel host control asks this ONE planner, never a hand-rolled `ensureAnonControl` / int-control call:
 *  - `planNegControls` (pure, deterministic): a settlement path's typed request -> its ordered control arms, through the
 *    family planners (`oracles/tenancy/neg-controls.obligation.ts` for tenancy canary / handle squat / secondary FK,
 *    `auto-armer/families/auth-and-controls.ts` for the shared anonymous replay arm, `prove-redirect-benign-twin.ts`
 *    for an HTTP open-redirect variant's benign `'/'` twin). A settlement's own same-operation anonymous replay
 *    (`anon_replay`) is planned only off its declared call's armed gate (`hostAnonControlGateOf`, the gate the
 *    resolved auto-armer plan and the dry run advertise): a declined call plans no arm, so nothing is ever sent that
 *    the plan does not arm;
 *  - `armNegControls`: sends the arms strictly in plan order (each one awaited before the next, so the plan order IS
 *    the host order the kernel reads), over an exhaustive arm switch.
 *
 * The host only supplies wire facts: each arm keeps its own fail-closed primitive (a placed control already recorded is
 * never re-sent; the int-control skips and counts every ineligible premise), and the untouched kernel judges every
 * control it is handed (an accepted or missing control still rejects: 0 FP). Counts
 * `coding_prove.neg_control.<family>.<arm kind>` per planned arm, or `coding_prove.neg_control.<family>.empty`.
 */
import { assertNever } from '../../run-status.ts'
import { anonReplayArm, armAnonReplayControl } from './auto-armer/families/auth-and-controls.ts'
import { hostAnonControlGateOf, type AnonControlCall } from './auto-armer/plan.ts'
import {
  planTenancyNegControls,
  type TenancyNegControlRequest,
} from './oracles/tenancy/neg-controls.obligation.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan } from './prove-arm-plan.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { armRedirectBenignTwin } from './prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  armSmallIntFkControl,
  type SmallIntFkControlPremise,
} from './prove-secondary-fk-int-control.ts'
import { armOwnFkControl, type OwnFkControlPremise } from './prove-secondary-fk-own-control.ts'
import type { ArmerCounterSink } from './support/prove-armer-helpers.ts'

/** One host-synthesized negative control (closed). */
export type NegControlArm =
  | {
      /** The protocol-faithful anonymous replay of `probe`, on the plan's side of it. */
      readonly kind: 'anon_replay'
      readonly probe: RecordedProveExchange
      readonly plan: AnonControlPlan
    }
  | {
      /** The prober's replay of `probe` with the small-int victim FK swapped to a never-served integer (kernel leg c). */
      readonly kind: 'small_int_fk_unissued'
      readonly probe: RecordedProveExchange
      readonly premise: SmallIntFkControlPremise
    }
  | {
      /** The readback principal's two own-FK replays of `probe` + its `afterRead` replay (pmr-ffcab819c9df witness). */
      readonly kind: 'own_fk_differential'
      readonly probe: RecordedProveExchange
      readonly premise: OwnFkControlPremise
    }
  | {
      /** The variant persona's replay of `variant` with every canary-carrying parameter set to the benign `'/'`. */
      readonly kind: 'redirect_benign_twin'
      readonly variant: RecordedProveExchange
      readonly canaryOrigin: string
    }

/** A settlement path's negative-control request (closed: one variant per path that brokers host controls). */
export type NegControlRequest =
  | TenancyNegControlRequest
  | {
      /** A header-contract variant with no scripted `control` / `anon` arm: the anonymous replay of the variant. */
      readonly family: 'header_contract'
      readonly variant: RecordedProveExchange
    }
  | {
      /** An HTTP `open_redirect` variant with no scripted benign `control`: its benign `'/'` twin. */
      readonly family: 'open_redirect'
      readonly variant: RecordedProveExchange
      readonly canaryOrigin: string
    }
  | {
      /**
       * A settlement's same-operation anonymous replay of `probe` under `plan` (placement + kept secrets), planned only
       * when the declared `call`'s anonymous-control gate is armed.
       */
      readonly family: 'anon_replay'
      readonly call: AnonControlCall
      readonly probe: RecordedProveExchange
      readonly plan: AnonControlPlan
    }

export type NegControlFamily = NegControlRequest['family']

/** The ordered control arms of `req` (pure; the order is the host send order). */
export function planNegControls(req: NegControlRequest): readonly NegControlArm[] {
  switch (req.family) {
    case 'tenancy_canary':
    case 'handle_squat':
    case 'secondary_fk':
      return planTenancyNegControls(req)
    case 'header_contract':
      return [anonReplayArm(req.variant, ANY_ANON_CONTROL)]
    case 'open_redirect':
      return [
        Object.freeze({
          kind: 'redirect_benign_twin',
          variant: req.variant,
          canaryOrigin: req.canaryOrigin,
        }),
      ]
    case 'anon_replay':
      return hostAnonControlGateOf(req.call).kind === 'armed'
        ? [anonReplayArm(req.probe, req.plan)]
        : []
    default:
      return assertNever(req)
  }
}

/** The host sends behind each arm kind (`negControlPortsOf` in production). */
export interface NegControlPorts {
  readonly onCounter: ArmerCounterSink
  readonly anonReplay: (probe: RecordedProveExchange, plan: AnonControlPlan) => Promise<void>
  readonly smallIntFk: (
    probe: RecordedProveExchange,
    premise: SmallIntFkControlPremise,
  ) => Promise<void>
  readonly ownFk: (probe: RecordedProveExchange, premise: OwnFkControlPremise) => Promise<void>
  readonly redirectTwin: (variant: RecordedProveExchange, canaryOrigin: string) => Promise<void>
}

/** The production ports over `state` (every control joins the round's transcript). */
export function negControlPortsOf(core: ProveHostCore, state: RoundState): NegControlPorts {
  return {
    onCounter: (name, delta) => core.onCounter?.(name, delta),
    anonReplay: (probe, plan) => armAnonReplayControl(core, state, probe, plan),
    smallIntFk: (probe, fkControl) => armSmallIntFkControl(core, state, { probe, fkControl }),
    ownFk: (probe, premise) => armOwnFkControl(core, state, probe, premise),
    redirectTwin: (variant, canaryOrigin) =>
      armRedirectBenignTwin(core, state, variant, canaryOrigin),
  }
}

/** Sends `arms` strictly in plan order (see the module doc); counted per arm under `family`. */
export async function armNegControls(
  ports: NegControlPorts,
  family: NegControlFamily,
  arms: readonly NegControlArm[],
): Promise<void> {
  const counter = `coding_prove.neg_control.${family}`
  if (arms.length === 0) ports.onCounter(`${counter}.empty`)
  for (const arm of arms) {
    ports.onCounter(`${counter}.${arm.kind}`)
    switch (arm.kind) {
      case 'anon_replay':
        await ports.anonReplay(arm.probe, arm.plan)
        break
      case 'small_int_fk_unissued':
        await ports.smallIntFk(arm.probe, arm.premise)
        break
      case 'own_fk_differential':
        await ports.ownFk(arm.probe, arm.premise)
        break
      case 'redirect_benign_twin':
        await ports.redirectTwin(arm.variant, arm.canaryOrigin)
        break
      default:
        assertNever(arm)
    }
  }
}

/** Plans `req` and arms it on `state` before the settlement's kernel runs (the one settlement entry). */
export function armPlannedNegControls(
  core: ProveHostCore,
  state: RoundState,
  req: NegControlRequest,
): Promise<void> {
  return armNegControls(negControlPortsOf(core, state), req.family, planNegControls(req))
}

/**
 * A settlement's same-operation anonymous replay of `probe` through the planner (`anon_replay`): sent under `plan` only
 * when `call`'s anonymous-control gate is armed (the gate its resolved auto-armer plan carries); else no arm.
 */
export function armPlannedAnonReplay(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
  plan: AnonControlPlan = ANY_ANON_CONTROL,
): Promise<void> {
  return armPlannedNegControls(core, state, { family: 'anon_replay', call, probe, plan })
}
