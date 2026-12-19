/**
 * The unified host negative-control planner (`layer: verify`, NEG-CONTROLS Track A2). Every settlement that brokers a
 * pre-kernel host control asks this ONE planner, never a hand-rolled `ensureAnonControl` / int-control call:
 *  - `planNegControls` (pure, deterministic): a settlement path's typed request -> its ordered control arms, through the
 *    family planners (`oracles/tenancy/neg-controls.obligation.ts` for tenancy canary / handle squat / secondary FK,
 *    `auto-armer/families/auth-and-controls.ts` for the shared anonymous replay arm);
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
import {
  planTenancyNegControls,
  type TenancyNegControlRequest,
} from './oracles/tenancy/neg-controls.obligation.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan } from './prove-arm-plan.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  armSmallIntFkControl,
  type SmallIntFkControlPremise,
} from './prove-secondary-fk-int-control.ts'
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

/** A settlement path's negative-control request (closed: one variant per path that brokers host controls). */
export type NegControlRequest =
  | TenancyNegControlRequest
  | {
      /** A header-contract variant with no scripted `control` / `anon` arm: the anonymous replay of the variant. */
      readonly family: 'header_contract'
      readonly variant: RecordedProveExchange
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
}

/** The production ports over `state` (every control joins the round's transcript). */
export function negControlPortsOf(core: ProveHostCore, state: RoundState): NegControlPorts {
  return {
    onCounter: (name, delta) => core.onCounter?.(name, delta),
    anonReplay: (probe, plan) => armAnonReplayControl(core, state, probe, plan),
    smallIntFk: (probe, fkControl) => armSmallIntFkControl(core, state, { probe, fkControl }),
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
