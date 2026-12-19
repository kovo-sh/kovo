/**
 * CONTROL_FIRST tenancy write arms (`layer: verify`, Gap 2A W0a). A tenancy `write` round's unsafe-method
 * `role: 'probe'` hop, before it reaches the wire, has the host send the negative controls the causal kernel judges
 * against the authorization state the probe is served in, then re-read the target:
 *
 * 0. `forgery_plane_render` (a safe read, only when the probe presents an attested anti-forgery placeholder): the
 *    peer's render of the prober's form page;
 * 1. `control_first_anon`: the probe's exact request, credential-free (`role: 'anon'`), on the round's isolated
 *    `control` jar (its own anti-forgery pair warmed pre-window; the probe's foreign carriers stripped exactly as the
 *    post-probe isolated control does, `withoutForeignAntiForgery`), so a token refusal is never an anon denial;
 * 2. `control_first_peer`: the probe's exact request as a THIRD-tenant principal (neither the owner's nor the prober's
 *    tenant by host persona custody; the lexicographically first, as `armForeignTenantPeerControl` picks), on the
 *    peer's own `ForgeryPlaneCustody` (`armPeerForgeryPlane`: its anti-forgery carriers re-armed from the peer's own
 *    `forgery_plane_render`, never the prober's token), recorded as `role: 'control'`;
 * 3. `post_control_reread`: the owner's latest `beforeRead` replayed (its credential-free headers, untagged; the
 *    broker re-injects the owner's credentials), the host-recorded witness that the controls left the target as the
 *    owner's baseline read it.
 *
 * Scope: a CANARY-LESS write round (no `victimCanary` mint), the one the causal kernel settles alone
 * (`prove-canaryless-write-settlement.ts`). A victim-canary round settles on the legacy canary kernel (the causal
 * kernel only vetoes it): there a SERVED pre-probe peer control (an app every tenant may write) would land the probe's
 * own mutation canary before the probe (`intervening_mutation`) and erase a true finding, so it keeps its post-probe
 * controls (counted `coding_prove.control_first.unarmed.victim_canary_round`).
 * The owner is the ONE authenticated non-prober persona of the round's pre-probe `victimSetup` / `beforeRead` tags;
 * none (or several) brokers nothing (counted): settlement keeps its post-probe controls. Every arm rides the shared
 * round-local sandwich (one dispatch per demand per round); a failed send is counted and never blocks the probe.
 * Settlement cites these controls (`anonControlOf`, the peer replay port's adoption); only the kernel judges them.
 */
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { anonReplayBodyOf, type PreProbeHop } from './prove-pre-probe-arms.ts'
import { withoutForeignAntiForgery } from './auto-armer/anon-control.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import {
  armPeerForgeryPlane,
  type ForgeryPlanePort,
} from './support/prove-forgery-plane-custody.ts'

/** The arm sends: the round's own jar, and the round's credential-free `control` jar (the anonymous control). */
export interface ControlFirstDispatch {
  readonly round: ArmDispatch<CausalArm>
  readonly control: ArmDispatch<CausalArm>
}

/** The round's owner anchor: its persona and latest replayable `beforeRead` (else the reason none is brokered). */
type OwnerBaseline =
  | { readonly kind: 'held'; readonly owner: string; readonly baseline: RecordedProveExchange }
  | {
      readonly kind: 'none'
      readonly reason: 'owner_unattested' | 'owner_ambiguous' | 'baseline_missing'
    }

function ownerBaselineOf(state: RoundState, prober: string): OwnerBaseline {
  const tagged = state.exchanges.filter(
    e =>
      (e.roleTag === 'victimSetup' || e.roleTag === 'beforeRead') &&
      e.actorPersona !== prober &&
      e.actorPersona !== ANONYMOUS_PERSONA,
  )
  const owners = new Set(tagged.map(e => e.actorPersona))
  const [owner] = owners
  if (owner === undefined) return { kind: 'none', reason: 'owner_unattested' }
  if (owners.size > 1) return { kind: 'none', reason: 'owner_ambiguous' }
  const baseline = tagged.findLast(
    e =>
      e.roleTag === 'beforeRead' &&
      isReplaySafeReadMethod(e.method) &&
      (e.requestBody === undefined || e.requestBody === ''),
  )
  return baseline === undefined
    ? { kind: 'none', reason: 'baseline_missing' }
    : { kind: 'held', owner, baseline }
}

/** The lexicographically first authenticated persona of a tenant that is neither the owner's nor the prober's. */
function thirdTenantPeerOf(core: ProveHostCore, owner: string, prober: string): string | null {
  const ownerTenant = personaInfoOf(core, owner).tenant
  const proberTenant = personaInfoOf(core, prober).tenant
  if (ownerTenant === null || proberTenant === null) return null
  const peers = [...core.personaMap.entries()]
    .filter(
      ([id, p]) =>
        id !== ANONYMOUS_PERSONA &&
        p.authenticated &&
        p.tenant !== null &&
        p.tenant !== '' &&
        p.tenant !== ownerTenant &&
        p.tenant !== proberTenant,
    )
    .map(([id]) => id)
    .sort()
  return peers[0] ?? null
}

/** The pre-probe forgery-plane seams: the round ledger and the peer's form render as a sandwich arm. */
function preProbeForgeryPlanePort(
  state: RoundState,
  hop: PreProbeHop,
  demandKey: string,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): ForgeryPlanePort {
  return {
    prober: hop.persona,
    recorded: [...state.exchanges],
    operationKeyOf: proveOperationKeyOf,
    render: async (persona, url) => {
      const arm = {
        code: 'forgery_plane_render',
        placement: 'pre_probe',
        persona,
        role: null,
        request: { method: 'GET', url },
        demandKey: `${demandKey}\0${persona}\0${url}`,
      } as const
      const plan = { intent: { kind: 'tenancy', mode: 'write' }, arms: [arm], onCounter } as const
      const [outcome] = await runArmSandwich(state.exchanges, plan, dispatch)
      switch (outcome?.kind) {
        case 'dispatched':
        case 'adopted':
          return { kind: 'rendered', exchange: outcome.exchange }
        case 'failed':
        case undefined:
          return { kind: 'failed' }
        default:
          return assertNever(outcome, 'SandwichArmOutcome')
      }
    },
    onCounter,
  }
}

/**
 * Brokers the CONTROL_FIRST arms of a tenancy `write` round's unsafe-method probe hop (module doc); a no-op for any
 * other hop, round or intent.
 */
export async function brokerControlFirstWriteArms(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  dispatch: ControlFirstDispatch,
): Promise<void> {
  const intent = state.settlementIntent
  if (hop.role !== 'probe' || state.explore || isReplaySafeReadMethod(hop.method)) return
  if (intent.kind !== 'tenancy' || intent.mode !== 'write') return
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  if (state.canaries.some(c => c.kind === 'victimCanary'))
    return onCounter('coding_prove.control_first.unarmed.victim_canary_round')
  const anchor = ownerBaselineOf(state, hop.persona)
  if (anchor.kind === 'none')
    return onCounter(`coding_prove.control_first.unarmed.${anchor.reason}`)
  const { owner, baseline } = anchor
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  const demandKey = `${decoded.operationKey}\0${hop.resolvedHref}`
  const method = hop.method.toUpperCase()
  const blank = (t: string): string => blankSecretsExcept(t, state, []) ?? t
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const anonHeaders = await withoutForeignAntiForgery(
    state,
    hop.resolvedUrl.origin,
    headers,
    onCounter,
  )
  const anonBody = anonReplayBodyOf(hop.resolvedWireBody, hop.resolvedBody, blank, onCounter)
  const base = { placement: 'pre_probe', demandKey } as const
  const peer = thirdTenantPeerOf(core, owner, hop.persona)
  // The peer's form render (a safe read) precedes every control, so the controls stay adjacent to the probe.
  const peerArm: CausalArm | null =
    peer === null
      ? null
      : await peerControlArm(
          state,
          hop,
          { peer, headers, operationKey: decoded.operationKey, demandKey },
          dispatch.round,
          onCounter,
        )
  if (peer === null) onCounter('coding_prove.control_first.peer_unavailable')
  const anon = {
    ...base,
    code: 'control_first_anon',
    persona: ANONYMOUS_PERSONA,
    role: 'anon',
    request: { method, url: hop.resolvedHref, headers: anonHeaders, ...anonBody, role: 'anon' },
  } as const
  const reRead = {
    ...base,
    code: 'post_control_reread',
    persona: owner,
    role: null,
    request: {
      method: baseline.method.toUpperCase(),
      url: `${baseline.origin}${baseline.pathAndQuery}`,
      // The baseline's own non-credential headers (Accept, routing): the reread matches the read it witnesses.
      headers: probeAnonReplayHeaders(core, baseline).headers,
    },
  } as const
  onCounter('coding_prove.control_first.armed')
  await runArmSandwich(state.exchanges, { intent, arms: [anon], onCounter }, dispatch.control)
  const arms: CausalArm[] = peerArm === null ? [reRead] : [peerArm, reRead]
  await runArmSandwich(state.exchanges, { intent, arms, onCounter }, dispatch.round)
}

/**
 * The third-tenant peer's control of the probe hop, on the peer's own forgery-plane custody; `null` (counted) when that
 * custody is `unattested`: a verbatim replay of the prober's request could be a forgery-plane refusal of the PROBER's
 * token, never a peer authorization denial (H1), so no such control is ever recorded (fail closed).
 */
async function peerControlArm(
  state: RoundState,
  hop: PreProbeHop,
  input: {
    readonly peer: string
    readonly headers: RawCallerHeaders
    readonly operationKey: string
    readonly demandKey: string
  },
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<CausalArm | null> {
  const { peer, headers, operationKey, demandKey } = input
  const method = hop.method.toUpperCase()
  const plane = preProbeForgeryPlanePort(state, hop, demandKey, dispatch, onCounter)
  // A structured (multipart / base64) body is replayed as such; only text / header carriers are re-armed.
  const { body, ...wire } = anonReplayBodyOf(
    hop.resolvedWireBody,
    hop.resolvedBody,
    t => t,
    onCounter,
  )
  const req = { method, origin: hop.resolvedUrl.origin, operationKey }
  const armed = await armPeerForgeryPlane(plane, { ...req, headers, body }, peer)
  if (armed.custody.kind === 'unattested') {
    onCounter(`coding_prove.control_first.peer_unarmed.${armed.custody.reason}`)
    return null
  }
  const request = {
    method,
    url: hop.resolvedHref,
    headers: armed.headers,
    ...wire,
    ...(armed.body === undefined ? {} : { body: armed.body }),
    role: 'control',
  }
  return {
    code: 'control_first_peer',
    placement: 'pre_probe',
    persona: peer,
    role: 'control',
    request,
    demandKey,
  }
}
