/**
 * The unified host negative-control planner (`layer: verify`, NEG-CONTROLS Track A2). Every settlement that brokers a
 * pre-kernel host control asks this ONE planner, never a hand-rolled `ensureAnonControl` call:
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
 * never re-sent), and the untouched kernel judges every
 * control it is handed (an accepted or missing control still rejects: 0 FP). Counts
 * `coding_prove.neg_control.<family>.<arm kind>` per planned arm, or `coding_prove.neg_control.<family>.empty`.
 */
import { isErr, type Result } from '../../../core/fx/result.ts'
import { assertNever } from '../../../run-status.ts'
import { hostAnonControlGateOf, type AnonControlCall } from './arm-plan.ts'
import type { OracleModeSpec } from '../oracle-spec-registry.ts'
import { alignProbeNegotiation } from '../prove-anon-replay-headers.ts'
import { ANY_ANON_CONTROL, type AnonControlPlan } from './control-arm-builders.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { sendExchange, sendRoleAnonControl, ensureAnonControl } from '../prove-host-dispatch.ts'
import { armRedirectBenignTwin } from '../prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { NoAnswer } from '../prove-transport-error.ts'
import type { ForgeryPlaneCustody } from '../support/prove-forgery-plane-custody.ts'
import {
  type ArmerCounterSink,
  foreignPeerReplayPort,
  liveTenantOf,
  isThirdTenantPeer,
  thirdTenantPeerOf,
} from '../support/prove-armer-helpers.ts'
import type { TenancyCanaryInput } from '../../../kernel/index.ts'
import { isSessionUnattested } from '../../../kernel/fact-graph/types.ts'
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
      readonly request: Parameters<typeof sendExchange>[3]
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
    case 'persona_replay': {
      const headers = alignProbeNegotiation(core, send.request.headers, send.anchor)
      const request = { ...send.request, headers, role }
      const pins = send.disableAutoReauth ? { disableAutoReauth: true } : {}
      const sent = await sendExchange(core, state, send.persona, request, pins)
      if (isErr(sent))
        core.onCounter?.(
          `coding_prove.neg_control.protocol_state_diff.${role}_failed.${sent.error.reasonCode}`,
        )
      return
    }
    default:
      return assertNever(send)
  }
}

/** The production ports over `state` (every control joins the round's transcript). */
export function negControlPortsOf(core: ProveHostCore, state: RoundState): NegControlPorts {
  return {
    onCounter: (name, delta) => core.onCounter?.(name, delta),
    anonReplay: (probe, plan) => armAnonReplayControl(core, state, probe, plan),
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
      readonly family: 'handle_squat'
      readonly probe: RecordedProveExchange
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'secondary_fk'
      readonly probe: RecordedProveExchange
    }

/**
 * The tenancy family's planned controls, in host send order:
 *  - `tenancy_canary`: the same-object anonymous replay (pre-probe for `delete`, whose kernel judges the dispatch-time
 *    control; post-probe otherwise). A minted owner's credential-free anonymous read probe IS that request, so a
 *    byte-equal replay could only self-veto: none is planned;
 *  - `handle_squat`: the post-probe anonymous replay keeping the squat's minted secrets;
 *  - `secondary_fk`: the canary-blank post-probe anonymous replay.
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
    case 'handle_squat':
      return [anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: req.keepSecrets })]
    case 'secondary_fk':
      return [anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: [] })]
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
 * recorded exchange, or why there is none.
 */
export interface ForeignPeerReplayPort {
  readonly personaMap: PersonaCustodyMap
  readonly replayAsPersona: (
    personaId: string,
    probe: RecordedProveExchange,
  ) => Promise<Result<RecordedProveExchange, PeerReplayFailure>>
}

/** No peer answer a control may stand on: none came, or its refusal could be the prober's anti-forgery token's. */
export type PeerReplayFailure =
  | NoAnswer
  | {
      readonly kind: 'forgery_plane_unattested'
      readonly reason: Extract<ForgeryPlaneCustody, { readonly kind: 'unattested' }>['reason']
    }

/** What a hint says of a failed peer replay. */
export function peerReplayFailureText(failure: PeerReplayFailure): string {
  switch (failure.kind) {
    case 'no_answer':
      return failure.message
    case 'forgery_plane_unattested':
      return `${failure.kind}:${failure.reason}`
    default:
      return assertNever(failure, 'PeerReplayFailure')
  }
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
      /**
       * DJ-BL3: the peer's denial rode a wire the echo gate left an attested placeholder literal on; or the broker tagged
       * its hop as stale or its session as doubted (`isSessionUnattested`), so the refusal is session loss.
       */
      readonly ok: false
      readonly reason: 'peer_placeholder_unfilled' | 'peer_session_unattested'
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
 * denial is reused only from a peer the host itself could pick (`isThirdTenantPeer`: a lower-ranked member's refusal may
 * be a role gate), while any recorded served foreign principal fails closed; otherwise the `thirdTenantPeerOf` peer (equal-rank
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
    const miss = isSessionUnattested(ex) ? 'peer_session_unattested' : peerHopPlaceholderMiss(ex)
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
  // A stale or session-doubted refusal denies nobody: it is never cited, and never displaces a sound denial.
  // A denial counts only from a peer the host could pick itself: an ineligible one never displaces the host's replay.
  const claim = {
    ownerTenant: input.ownerTenantId,
    proberTenant: prober.tenant,
    prober: input.proberPersona,
  }
  const sound = recorded.filter(
    e => !isSessionUnattested(e) && isThirdTenantPeer(deps.personaMap, claim, e.actorPersona),
  )
  const denied = sound.findLast(e => isControlFirstControlOf(e, input.probe)) ?? sound[0]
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
  const failed = (error: string) => ({ ok: false, reason: 'replay_failed', error }) as const
  let replayed: Awaited<ReturnType<ForeignPeerReplayPort['replayAsPersona']>>
  try {
    replayed = await deps.replayAsPersona(peer, input.probe)
  } catch (err) {
    return failed(err instanceof Error ? err.message : String(err))
  }
  if (isErr(replayed)) return failed(peerReplayFailureText(replayed.error))
  return settle('replayed', peer, replayed.value)
}
