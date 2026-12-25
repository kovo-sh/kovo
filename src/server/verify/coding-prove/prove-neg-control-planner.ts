/**
 * The unified host negative-control planner (`layer: verify`, NEG-CONTROLS Track A2). Every settlement that brokers a
 * pre-kernel host control asks this ONE planner, never a hand-rolled `ensureAnonControl` / int-control call:
 *  - `planNegControls` (pure, deterministic): a settlement path's typed request -> its ordered control arms, through the
 *    family planners (`oracles/tenancy/neg-controls.obligation.ts` for tenancy canary / handle squat / secondary FK,
 *    `auto-armer/families/auth-and-controls.ts` for the shared anonymous replay arm, `prove-redirect-benign-twin.ts`
 *    for an HTTP open-redirect variant's benign `'/'` twin). A settlement's own same-operation anonymous replay
 *    (`anon_replay`) is planned only off its declared call's armed gate (`hostAnonControlGateOf`, the gate the
 *    resolved auto-armer plan and the dry run advertise): a declined call plans no arm, so nothing is ever sent that
 *    the plan does not arm. A tag-free `kovo.diff` round's host role leg (`protocol_state_diff`) is planned only when
 *    its mode contract declares that role a host role (`hostRoles`, the registry field the dry-run checklist prints as
 *    `host [...]` and the auto-armer gate as `host_role_legs`);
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
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { alignProbeNegotiation } from './prove-anon-replay-headers.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan } from './choreography/control-arm-builders.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
  sendRoleAnonControl,
} from './prove-host-dispatch.ts'
import { armRedirectBenignTwin } from './prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  armSmallIntFkControl,
  type SmallIntFkControlPremise,
} from './prove-secondary-fk-int-control.ts'
import { armOwnFkControl, type OwnFkControlPremise } from './prove-secondary-fk-own-control.ts'
import {
  armSmallIntPathControl,
  type SmallIntPathControlPremise,
} from './prove-tenancy-path-int-control.ts'
import type { ArmerCounterSink } from './support/prove-armer-helpers.ts'

/** How a `kovo.diff` host role leg is sent (closed). */
export type HostRoleSend =
  | {
      /** The isolated anonymous replay of `anchor` under `plan`, its first send bound to the role. */
      readonly kind: 'anon_replay'
      readonly anchor: RecordedProveExchange
      readonly plan: AnonControlPlan
    }
  | {
      /** `request` sent as `persona` on the round jar (`disableAutoReauth`: a re-minted session never answers it). */
      readonly kind: 'persona_replay'
      readonly persona: string
      readonly request: Parameters<typeof prepareExchange>[3]
      /** The recorded exchange `request` replays: its wire `Accept` / `Accept-Language` ride the leg (W0-NEG). */
      readonly anchor: RecordedProveExchange
      readonly disableAutoReauth: boolean
    }

/** One host-synthesized negative control (closed). */
export type NegControlArm =
  | {
      /** The protocol-faithful anonymous replay of `probe`, on the plan's side of it. */
      readonly kind: 'anon_replay'
      readonly probe: RecordedProveExchange
      readonly plan: AnonControlPlan
    }
  | {
      /** The prober's replay of `probe` with the small-int owner FK swapped to a never-served integer (kernel leg c). */
      readonly kind: 'small_int_fk_unissued'
      readonly probe: RecordedProveExchange
      readonly premise: SmallIntFkControlPremise
    }
  | {
      /** The prober's replay of `probe` with the owner's small-int path / query id swapped to a never-served integer. */
      readonly kind: 'small_int_path_unissued'
      readonly probe: RecordedProveExchange
      readonly premise: SmallIntPathControlPremise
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
  | {
      /** A `kovo.diff` round's unbound host role (`hostRoles`), recorded under that role tag. */
      readonly kind: 'host_role_leg'
      readonly role: string
      readonly send: HostRoleSend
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
  | {
      /**
       * A tag-free `kovo.diff` `protocol_state` round's host leg of `role`, planned only when `contract` declares it a
       * host role (`hostRoles`): the one gate the dry-run checklist and the auto-armer plan line advertise.
       */
      readonly family: 'protocol_state_diff'
      readonly contract: OracleModeSpec
      readonly role: string
      readonly send: HostRoleSend
    }

export type NegControlFamily = NegControlRequest['family']

/** The ordered control arms of `req` (pure; the order is the host send order). */
export function planNegControls(req: NegControlRequest): readonly NegControlArm[] {
  switch (req.family) {
    case 'tenancy_canary':
    case 'tenancy_unissued_id':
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
    case 'protocol_state_diff':
      return req.contract.hostRoles.includes(req.role)
        ? [Object.freeze({ kind: 'host_role_leg', role: req.role, send: req.send })]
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
  readonly smallIntPath: (
    probe: RecordedProveExchange,
    premise: SmallIntPathControlPremise,
  ) => Promise<void>
  readonly redirectTwin: (variant: RecordedProveExchange, canaryOrigin: string) => Promise<void>
  readonly hostRoleLeg: (role: string, send: HostRoleSend) => Promise<void>
}

/**
 * Sends one host role leg: the anonymous replay through the isolated anonymous-control primitive, a persona replay as
 * one prepared exchange. A persona replay's transport failure sends nothing (counted): the kernel judges the missing
 * arm fail closed.
 */
async function sendHostRoleLeg(
  core: ProveHostCore,
  state: RoundState,
  role: string,
  send: HostRoleSend,
): Promise<void> {
  switch (send.kind) {
    case 'anon_replay':
      return sendRoleAnonControl(core, state, send.anchor, send.plan, role)
    case 'persona_replay':
      try {
        const headers = alignProbeNegotiation(core, send.request.headers, send.anchor)
        const prepared = await prepareExchange(
          core,
          state,
          send.persona,
          { ...send.request, headers, role },
          false,
        )
        await dispatchPreparedExchange(core, state, {
          ...prepared,
          ...(send.disableAutoReauth ? { disableAutoReauth: true } : {}),
        })
      } catch (err) {
        if (!(err instanceof ProveHttpTransportError)) throw err
        core.onCounter?.(
          `coding_prove.neg_control.protocol_state_diff.${role}_failed.${err.reasonCode}`,
        )
      }
      return
    default:
      return assertNever(send)
  }
}

/** The production ports over `state` (every control joins the round's transcript). */
export function negControlPortsOf(core: ProveHostCore, state: RoundState): NegControlPorts {
  return {
    onCounter: (name, delta) => core.onCounter?.(name, delta),
    anonReplay: (probe, plan) => armAnonReplayControl(core, state, probe, plan),
    smallIntFk: (probe, fkControl) => armSmallIntFkControl(core, state, { probe, fkControl }),
    ownFk: (probe, premise) => armOwnFkControl(core, state, probe, premise),
    smallIntPath: (probe, premise) => armSmallIntPathControl(core, state, probe, premise),
    redirectTwin: (variant, canaryOrigin) =>
      armRedirectBenignTwin(core, state, variant, canaryOrigin),
    hostRoleLeg: (role, send) => sendHostRoleLeg(core, state, role, send),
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
      case 'small_int_path_unissued':
        await ports.smallIntPath(arm.probe, arm.premise)
        break
      case 'redirect_benign_twin':
        await ports.redirectTwin(arm.variant, arm.canaryOrigin)
        break
      case 'host_role_leg':
        await ports.hostRoleLeg(arm.role, arm.send)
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
