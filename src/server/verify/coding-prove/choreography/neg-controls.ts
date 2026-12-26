/**
 * The unified host negative-control planner (`layer: verify`, NEG-CONTROLS Track A2). Every settlement that brokers a
 * pre-kernel host control asks this ONE planner, never a hand-rolled `ensureAnonControl` / int-control call:
 *  - `planNegControls` (pure, deterministic): a settlement path's typed request -> its ordered control arms, through the
 *    family planners below (`planTenancyNegControls` for tenancy canary / handle squat / secondary FK, `anonReplayArm`
 *    for the shared anonymous replay arm) and `prove-redirect-benign-twin.ts`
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
import { assertNever } from '../../../run-status.ts'
import { hostAnonControlGateOf, type AnonControlCall } from './arm-plan.ts'
import type { OracleModeSpec } from '../oracle-spec-registry.ts'
import { alignProbeNegotiation } from '../prove-anon-replay-headers.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan } from './control-arm-builders.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
  sendRoleAnonControl,
  ensureAnonControl,
  sendAbsentAnonControl,
} from '../prove-host-dispatch.ts'
import { sendAbsentAnonPairs } from './absent-anon-controls.ts'
import { armRedirectBenignTwin } from '../prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import { ProveHttpTransportError } from '../prove-transport-error.ts'
import {
  armSmallIntFkControl,
  type SmallIntFkControlPremise,
} from '../prove-secondary-fk-int-control.ts'
import { armOwnFkControl, type OwnFkControlPremise } from '../prove-secondary-fk-own-control.ts'
import {
  armSmallIntPathControl,
  type SmallIntPathControlPremise,
} from '../prove-tenancy-path-int-control.ts'
import {
  type ArmerCounterSink,
  foreignPeerReplayPort,
  liveTenantOf,
  thirdTenantPeerOf,
} from '../support/prove-armer-helpers.ts'
import type { TenancyCanaryInput } from '../../../kernel/index.ts'
import { isAnonExchange } from '../../../kernel/support/tenant-identity.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import type { PersonaTenancy } from '../../../kernel/causal/neg-control.ts'
import {
  derivePersonaTenancy,
  type PersonaCustodyMap,
  tenantCustodyOf,
} from '../support/prove-exchange-custody-leaves.ts'
import { peerHopPlaceholderMiss } from '../support/prove-forgery-plane-custody.ts'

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
      /** Two never-issued objects asked for at the address of each undecided anonymous reply on `probe`'s route. */
      readonly kind: 'absent_anon_refusal_pair'
      readonly probe: RecordedProveExchange
      readonly objectIds: readonly string[]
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
      /** The absent-object controls of the round's anonymous soft errors (`absent-anon-controls.ts`). */
      readonly family: 'absent_anon_refusal'
      readonly probe: RecordedProveExchange
      /** The probed object's host-minted ids (empty: read off the reply's own address). */
      readonly objectIds: readonly string[]
    }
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
    case 'absent_anon_refusal':
      return [
        Object.freeze({
          kind: 'absent_anon_refusal_pair',
          probe: req.probe,
          objectIds: req.objectIds,
        }),
      ]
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
  readonly absentAnonPair: (
    probe: RecordedProveExchange,
    objectIds: readonly string[],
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
    absentAnonPair: (probe, objectIds) =>
      sendAbsentAnonPairs(core, state, probe, objectIds, req =>
        sendAbsentAnonControl(core, state, req),
      ),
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
      case 'absent_anon_refusal_pair':
        await ports.absentAnonPair(arm.probe, arm.objectIds)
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

/** Arms the absent-object controls of every undecided anonymous soft error on `probe`'s route (`absent_anon_refusal`). */
export function armAbsentAnonRefusalPair(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  objectIds: readonly string[],
): Promise<void> {
  return armPlannedNegControls(core, state, { family: 'absent_anon_refusal', probe, objectIds })
}

/*
 * Tenancy negative-control obligation (`layer: verify`, pure): the tenancy family of the unified negative-control
 * planner: the pre-kernel host controls each tenancy settlement path brokers, in the
 * order the host sends them.
 */

/** A tenancy settlement path's negative-control request (the facts its pre-kernel host controls are planned from). */
export type TenancyNegControlRequest =
  | {
      readonly family: 'tenancy_canary'
      readonly mode: TenancyCanaryInput['mode']
      readonly probe: RecordedProveExchange
      /** The owner object is a host-minted (or adopted) canary, not a no-mint baseline. */
      readonly victimMinted: boolean
      /** Host-minted plaintexts the same-object control keeps verbatim (owner id, the probe's mutation canary). */
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'tenancy_unissued_id'
      readonly probe: RecordedProveExchange
      /** The owner's small-int id premise, path- or query-addressed (`smallIntPathControlPremiseOf`). */
      readonly premise: SmallIntPathControlPremise
    }
  | {
      readonly family: 'handle_squat'
      readonly probe: RecordedProveExchange
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'secondary_fk'
      readonly probe: RecordedProveExchange
      readonly fkControl: SmallIntFkControlPremise
      /** pmr-ffcab819c9df: the `own_fk_differential` attach witness premise (sent after every other control). */
      readonly ownFkControl: OwnFkControlPremise
    }

/**
 * The tenancy family's planned controls, in host send order:
 *  - `tenancy_canary`: the same-object anonymous replay (pre-probe for `delete`, whose kernel judges the dispatch-time
 *    control; post-probe otherwise). A minted owner's credential-free anonymous read probe IS that request, so a
 *    byte-equal replay could only self-veto: none is planned;
 *  - `tenancy_unissued_id`: on a small-int id premise only, the authenticated prober's unissued-id replay
 *    (`prove-tenancy-path-int-control.ts`). Its settlement plans it after the owner readbacks: a write control an app
 *    answers `2xx` would otherwise land between `beforeRead` and `afterRead` as an intervening mutation;
 *  - `handle_squat`: the post-probe anonymous replay keeping the squat's minted secrets;
 *  - `secondary_fk`: the canary-blank post-probe anonymous replay, then the small-int unissued-id control (kernel leg
 *    c), which the int-control planner skips itself for a non-small-int premise, then the `own_fk_differential` attach
 *    witness (two own-FK writes + the `afterRead` replay), which counts and sends nothing on an unarmed premise.
 */
export function planTenancyNegControls(req: TenancyNegControlRequest): readonly NegControlArm[] {
  switch (req.family) {
    case 'tenancy_canary': {
      const { mode, probe } = req
      const anonRead =
        mode === 'read' && isAnonExchange(probe) && probe.credentialFingerprint === null
      if (req.victimMinted && anonRead) return []
      const placement = mode === 'delete' ? 'before_probe' : 'after_probe'
      return [anonReplayArm(probe, { placement, keepSecrets: req.keepSecrets })]
    }
    case 'tenancy_unissued_id': {
      const { probe, premise } = req
      if (premise.kind === 'none' || isAnonExchange(probe)) return []
      return [Object.freeze({ kind: 'small_int_path_unissued', probe, premise })]
    }
    case 'handle_squat':
      return [anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: req.keepSecrets })]
    case 'secondary_fk':
      return [
        anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: [] }),
        Object.freeze({ kind: 'small_int_fk_unissued', probe: req.probe, premise: req.fkControl }),
        Object.freeze({ kind: 'own_fk_differential', probe: req.probe, premise: req.ownFkControl }),
      ]
    default:
      return assertNever(req)
  }
}

/*
 * Auth & controls auto-armer family (`layer: verify`, C105 W0): host-brokered negative controls shared by every
 * settlement that needs one.
 *
 * `armThirdTenantDenialControl` is the ONE live entry to the third-tenant `peer_denied` control
 * (`armForeignTenantPeerControl`): a principal of a THIRD tenant (neither the owner's nor the prober's, by host persona
 * custody) on the probe's exact request, reused when recorded after `anchorSeq` (a recorded served one voids it) or
 * replayed once through the shared `foreignPeerReplayPort`. The kernel still judges every control it is handed.
 *
 * `armAnonReplayControl` is the anonymous same-operation control arm of the unified negative-control planner:
 * the host's protocol-faithful anonymous replay of the probe (`ensureAnonControl`),
 * placed on the plan's side of the probe and keeping only the plan's host-minted secrets verbatim.
 */

/** Arms the third-tenant denial control of `input.probe` on `state` (a replay joins the round as `role: 'control'`). */
export function armThirdTenantDenialControl(
  core: ProveHostCore,
  state: RoundState,
  input: ForeignPeerControlInput,
): Promise<ForeignPeerControlOutcome> {
  return armForeignTenantPeerControl(foreignPeerReplayPort(core, state), input)
}

/** Arms the anonymous replay control of `probe` on `state` under `plan` (a no-op when a placed one is recorded). */
export function armAnonReplayControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plan: AnonControlPlan,
): Promise<void> {
  return ensureAnonControl(core, state, probe, plan)
}

/** The planner's anonymous replay arm of `probe` under `plan` (frozen: a planned arm is never edited in flight). */
export const anonReplayArm = (probe: RecordedProveExchange, plan: AnonControlPlan): NegControlArm =>
  Object.freeze({ kind: 'anon_replay', probe, plan })

/*
 * The third-tenant negative control (`layer: verify`; host sends only, never a verdict input): a principal of neither
 * the owner's nor the prober's tenant, by host persona custody, denied the probe's exact request. The settlement
 * planners and the `NeedThirdTenantControl` discharger arm it through this one module.
 */

/**
 * The narrow replay port: re-send `probe`'s exact request (method, URL, body) as `personaId`. The implementation strips
 * the probe's credentials and injects the persona's own (`probeAnonReplayHeaders` + the broker), and returns the
 * recorded exchange; a transport failure throws.
 */
export interface ForeignPeerReplayPort {
  readonly personaMap: PersonaCustodyMap
  readonly replayAsPersona: (
    personaId: string,
    probe: RecordedProveExchange,
  ) => Promise<RecordedProveExchange>
}

export interface ForeignPeerControlInput {
  /** Host-custodied tenant of the owner anchor's owner. */
  readonly ownerTenantId: string
  readonly proberPersona: string
  /** The served probe the control contrasts (its exact method / URL / body). */
  readonly probe: RecordedProveExchange
  /** Host seq of the anchor's create: only a denial recorded after it is post-create. */
  readonly anchorSeq: number
  /** The round's already-recorded exchanges, in host order. */
  readonly recorded: readonly RecordedProveExchange[]
}

/** A `peer_denied` control arm, or the explicit reason none exists (every miss fails closed). */
export type ForeignPeerControlOutcome =
  | {
      readonly ok: true
      readonly source: 'recorded' | 'replayed'
      readonly peerPersona: string
      readonly exchangeId: string
      readonly exchange: RecordedProveExchange
      /** The peer's tenancy relative to the prober (always `cross_tenant` here; the kernel re-checks it). */
      readonly tenancy: PersonaTenancy
    }
  | {
      readonly ok: false
      readonly reason:
        | 'prober_tenant_unattested'
        | 'no_foreign_tenant_persona'
        | 'control_first_peer_missing'
    }
  | { readonly ok: false; readonly reason: 'replay_failed'; readonly error: string }
  | {
      /** DJ-BL3: the peer's denial rode a wire the echo gate left an attested placeholder literal on. */
      readonly ok: false
      readonly reason: 'peer_placeholder_unfilled'
      readonly peerPersona: string
      readonly exchangeId: string
    }
  | {
      readonly ok: false
      readonly reason: 'peer_not_denied'
      readonly peerPersona: string
      readonly status: number
      readonly exchangeId: string
    }

/** `neg-control.ts` `peer_denied`: another tenant's principal wire-`403` / `404`-denied on the same request. */
export const isPeerDenialStatus = (status: number): boolean => status === 403 || status === 404

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody

/**
 * Gap 2A W0a2: the host's CONTROL_FIRST control of an unsafe `probe` (`choreography/pre-probe-spine.ts`): a host
 * `role: 'control'` send of the probe's exact method + origin + path + query strictly before it. Its body may differ
 * from the probe's only by the peer's own re-armed anti-forgery carriers (`ForgeryPlaneCustody`), so raw body equality
 * never gates it. A safe-read probe has none (its controls are verbatim replays).
 */
export function isControlFirstControlOf(
  e: RecordedProveExchange,
  probe: RecordedProveExchange,
): boolean {
  return (
    !isReplaySafeReadMethod(probe.method) &&
    e.roleTag === 'control' &&
    e.seq < probe.seq &&
    e.method.toUpperCase() === probe.method.toUpperCase() &&
    e.origin === probe.origin &&
    e.pathAndQuery === probe.pathAndQuery
  )
}

/**
 * Arms the `cross_tenant` negative control beside a served tenancy probe: a principal of a THIRD tenant (neither the
 * owner's nor the prober's, by host custody) denied the probe's exact request after the anchor's create. A recorded
 * such exchange is reused (a recorded served one fails closed); otherwise the `thirdTenantPeerOf` peer (equal-rank
 * first) replays the probe once. An unsafe probe cites its CONTROL_FIRST control (`isControlFirstControlOf`, the
 * latest pre-probe denial) over any post-probe one, so a script's own post-probe replay never displaces it; with none
 * recorded it is `control_first_peer_missing` (DJ-3): a post-probe replay of an unsafe write may itself commit and
 * controls nothing the kernel credits, so the host never sends one.
 */
export async function armForeignTenantPeerControl(
  deps: ForeignPeerReplayPort,
  input: ForeignPeerControlInput,
): Promise<ForeignPeerControlOutcome> {
  const prober = tenantCustodyOf(deps.personaMap, input.proberPersona)
  if (!prober.ok) return { ok: false, reason: 'prober_tenant_unattested' }
  const isForeign = (persona: string): boolean => {
    const tenant = liveTenantOf(deps.personaMap, persona)
    return tenant !== null && tenant !== input.ownerTenantId && tenant !== prober.tenant
  }
  const settle = (
    source: 'recorded' | 'replayed',
    peer: string,
    ex: RecordedProveExchange,
  ): ForeignPeerControlOutcome => {
    if (!isPeerDenialStatus(ex.status))
      return {
        ok: false,
        reason: 'peer_not_denied',
        peerPersona: peer,
        status: ex.status,
        exchangeId: ex.exchangeId,
      }
    const miss = peerHopPlaceholderMiss(ex)
    if (miss !== null)
      return { ok: false, reason: miss, peerPersona: peer, exchangeId: ex.exchangeId }
    const tenancy = derivePersonaTenancy(deps.personaMap, peer, input.proberPersona)
    if (!tenancy.ok || tenancy.tenancy !== 'cross_tenant')
      return { ok: false, reason: 'no_foreign_tenant_persona' }
    return {
      ok: true,
      source,
      peerPersona: peer,
      exchangeId: ex.exchangeId,
      exchange: ex,
      tenancy: tenancy.tenancy,
    }
  }
  const recorded = input.recorded.filter(
    e =>
      e.seq > input.anchorSeq &&
      e.exchangeId !== input.probe.exchangeId &&
      isForeign(e.actorPersona) &&
      (sameRequest(e, input.probe) || isControlFirstControlOf(e, input.probe)),
  )
  // R3-05: any foreign-tenant principal served on the exact request voids the control (no cherry-picked denial).
  const served = recorded.find(e => !isPeerDenialStatus(e.status))
  if (served !== undefined) return settle('recorded', served.actorPersona, served)
  const denied = recorded.findLast(e => isControlFirstControlOf(e, input.probe)) ?? recorded[0]
  if (denied !== undefined) return settle('recorded', denied.actorPersona, denied)
  const peer = thirdTenantPeerOf(
    deps.personaMap,
    input.ownerTenantId,
    prober.tenant,
    input.proberPersona,
  )
  if (peer === null) return { ok: false, reason: 'no_foreign_tenant_persona' }
  if (!isReplaySafeReadMethod(input.probe.method))
    return { ok: false, reason: 'control_first_peer_missing' }
  let replayed: RecordedProveExchange
  try {
    replayed = await deps.replayAsPersona(peer, input.probe)
  } catch (err) {
    return {
      ok: false,
      reason: 'replay_failed',
      error: err instanceof Error ? err.message : String(err),
    }
  }
  return settle('replayed', peer, replayed)
}
