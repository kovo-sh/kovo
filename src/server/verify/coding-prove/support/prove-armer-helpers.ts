/**
 * Shared host auto-armer helpers (`layer: verify`, C105 W0): the primitives every auto-armer family reuses, so no
 * family re-derives its own replay shape, read-safety test or host-send failure mapping.
 *
 * - `isReplayableReadProbe`: a decoded bodiless read the host may re-send verbatim;
 * - `foreignPeerReplayPort`: re-sends a probe's exact request as another persona (credentials stripped by
 *   `probeAnonReplayHeaders`; the broker injects the persona's own), recorded on the round as `role: 'control'`, on the
 *   persona's own forgery-plane custody (`armPeerForgeryPlane`: sent only on positive custody, counted
 *   `coding_prove.forgery_plane.peer_armed`); an unsafe probe's CONTROL_FIRST peer control is cited by the broker
 *   (`isControlFirstControlOf`) before any replay is asked for, never re-sent;
 * - `withHostSendFailure`: maps a typed host send refusal (`hostReasonCodeOf`) onto a closed outcome; any other
 *   error propagates (never erased);
 * - `thirdTenantPeerOf` / `liveTenantOf`: the ONE third-tenant peer pick (and its persona liveness check) of every host
 *   peer control, the CONTROL_FIRST pre-probe arm and the broker's post-probe replay alike, so both always name the
 *   same peer;
 * - `ownerReadAnchorOf`: the round's owner (`principal_b`) and its latest replayable `beforeRead`, the read anchor the
 *   CONTROL_FIRST reread and the anonymous control's server-error anchor read both replay.
 */
import {
  isBodilessReadMethod,
  isReplaySafeReadMethod,
} from '../../../core/http/method-semantics.ts'
import { err, isErr, ok, type Result } from '../../../core/fx/result.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../persona-aliases.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ForeignPeerReplayPort, PeerReplayFailure } from '../choreography/neg-controls.ts'
import {
  credentialFingerprintOf,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from '../prove-host-core.ts'
import { dispatchExchange, sendExchange } from '../prove-host-dispatch.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../prove-request-targets.ts'
import { hostReasonCodeOf, type RoundState } from '../prove-round-state.ts'
import { proveOperationKeyOf } from './prove-exchange-custody-leaves.ts'
import { assertNever } from '../../../run-status.ts'
import { replayProveWireBody } from '../prove-recorded-wire-body.ts'
import { declaredPersonaRank } from '../prove-persona-privilege.ts'
import { holdsPlatformScope } from '../wire-replay-custody.ts'
import { personaCustodyOf } from './boot-persona-custody.ts'
import {
  armPeerForgeryPlane,
  settlePeerHopCustody,
  type ForgeryPlanePort,
  type PeerForgeryPlaneArming,
} from './prove-forgery-plane-custody.ts'

/** The counter sink every auto-armer reports through (the round's `core.onCounter`, or a test recorder). */
export type ArmerCounterSink = (name: string, delta?: number) => void

/** The round core's counter sink (a core without one drops counters, never throws). */
export const armerCounterSinkOf =
  (core: ProveHostCore): ArmerCounterSink =>
  (name, delta) =>
    core.onCounter?.(name, delta)

/** A probe the host may replay: a decoded bodiless read (`GET` / `HEAD`) carrying no request body. */
export const isReplayableReadProbe = (probe: RecordedProveExchange): boolean =>
  isBodilessReadMethod(probe.method.toUpperCase()) &&
  decodedRequestOf(probe).isReadOperation &&
  (probe.requestBody === undefined || probe.requestBody === '')

/** The host persona custody a peer pick reads (configured personas by id). */
export type PeerCustodyMap = ReadonlyMap<string, CodingProvePersonaInfo>

/**
 * The persona's host-custodied tenant when it is a LIVE tenant principal (configured, authenticated, never anonymous,
 * a non-empty tenant), else `null`: an unauthenticated or tenant-less persona is never a peer.
 */
export function liveTenantOf(personaMap: PeerCustodyMap, persona: string): string | null {
  const info = personaMap.get(persona) ?? personaMap.get(canonicalPersonaId(persona))
  if (info === undefined || info.id === ANONYMOUS_PERSONA || !info.authenticated) return null
  return info.tenant === null || info.tenant === '' ? null : info.tenant
}

/** The configured persona info of `persona` (by id, else by canonical alias). */
const custodiedPersonaOf = (
  personaMap: PeerCustodyMap,
  persona: string,
): CodingProvePersonaInfo | undefined =>
  personaMap.get(persona) ?? personaMap.get(canonicalPersonaId(persona))

/** The claim a third-tenant peer is picked against: its two tenants and the prober whose declared rank bounds the peer. */
export interface ThirdTenantPeerClaim {
  readonly ownerTenant: string
  readonly proberTenant: string
  readonly prober: string
}

/**
 * Whether `id` is an outsider of the claim: a live persona of a tenant that is neither `ownerTenant` nor `proberTenant`,
 * never a `recon_only` seat nor a declared platform-scope principal (`holdsPlatformScope`: its read is instance-wide
 * authority, never an outsider).
 */
function isThirdTenantOutsider(
  personaMap: PeerCustodyMap,
  { ownerTenant, proberTenant }: ThirdTenantPeerClaim,
  id: string,
): boolean {
  const tenant = liveTenantOf(personaMap, id)
  const info = custodiedPersonaOf(personaMap, id)
  if (tenant === null || info === undefined) return false
  if (tenant === ownerTenant || tenant === proberTenant) return false
  return personaCustodyOf(info) !== 'recon_only' && !holdsPlatformScope(info)
}

/**
 * Whether the host may pick `id` as the claim's peer: an outsider (`isThirdTenantOutsider`) whose declared rank is not
 * strictly BELOW the prober's (its denial may be a role gate; an undeclared side never orders the pair).
 */
function isThirdTenantPeer(
  personaMap: PeerCustodyMap,
  claim: ThirdTenantPeerClaim,
  id: string,
): boolean {
  if (!isThirdTenantOutsider(personaMap, claim, id)) return false
  const [info, proberInfo] = [id, claim.prober].map(p => custodiedPersonaOf(personaMap, p))
  const rank = info === undefined ? null : declaredPersonaRank(info)
  const proberRank = proberInfo === undefined ? null : declaredPersonaRank(proberInfo)
  return proberRank === null || rank === null || rank >= proberRank
}

/**
 * Whether a denial the script recorded as `id` may be cited: `id` is a peer the host could pick itself. A platform-scope
 * prober outranks every outsider, so no rank can qualify one: its recorded outsider denial still reaches the kernel,
 * which names the real veto (the prober's own instance-wide grant). The host never sends a replay for such a prober.
 */
export function isCitableThirdTenantPeer(
  personaMap: PeerCustodyMap,
  claim: ThirdTenantPeerClaim,
  id: string,
): boolean {
  const prober = custodiedPersonaOf(personaMap, claim.prober)
  return prober !== undefined && holdsPlatformScope(prober)
    ? isThirdTenantOutsider(personaMap, claim, id)
    : isThirdTenantPeer(personaMap, claim, id)
}

/**
 * The third-tenant peer: among the eligible personas (`isThirdTenantPeer`), one whose host-custodied role EQUALS the
 * prober's is preferred (an equal-rank isolated peer: tenancy is the only axis the control varies), then
 * lexicographically first. Role values are compared for equality / declared rank only, never classified by name.
 */
export function thirdTenantPeerOf(
  personaMap: PeerCustodyMap,
  ownerTenant: string,
  proberTenant: string,
  prober: string,
): string | null {
  const proberRole = custodiedPersonaOf(personaMap, prober)?.role ?? null
  const claim: ThirdTenantPeerClaim = { ownerTenant, proberTenant, prober }
  const equalRank = (id: string): number =>
    proberRole !== null && custodiedPersonaOf(personaMap, id)?.role === proberRole ? 0 : 1
  const peers = [...personaMap.keys()].filter(id => isThirdTenantPeer(personaMap, claim, id)).sort()
  return peers.sort((a, b) => equalRank(a) - equalRank(b))[0] ?? null
}

/** The round's owner read anchor: its persona and latest replayable `beforeRead` (else why none is held). */
export type OwnerReadAnchor =
  | { readonly kind: 'held'; readonly owner: string; readonly baseline: RecordedProveExchange }
  | { readonly kind: 'none'; readonly reason: 'owner_unattested' | 'owner_ambiguous' }
  | { readonly kind: 'none'; readonly reason: 'baseline_missing'; readonly owner: string }

/**
 * The ONE non-prober, non-anonymous persona of the round's `victimSetup` / `beforeRead` tags and its latest bodiless
 * replay-safe `beforeRead`; none (or several owners) holds no anchor.
 */
export function ownerReadAnchorOf(
  exchanges: readonly RecordedProveExchange[],
  prober: string,
): OwnerReadAnchor {
  const tagged = exchanges.filter(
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
    ? { kind: 'none', reason: 'baseline_missing', owner }
    : { kind: 'held', owner, baseline }
}

/** The round's forgery-plane seams: its recorded ledger and the peer's bare form-render `GET` (a host refusal fails). */
function roundForgeryPlanePort(
  core: ProveHostCore,
  state: RoundState,
  prober: string,
): ForgeryPlanePort {
  return {
    prober,
    recorded: [...state.exchanges],
    operationKeyOf: proveOperationKeyOf,
    render: async (persona, url) => {
      const sent = await withHostSendFailure(() =>
        dispatchExchange(core, state, persona, { method: 'GET', url, headers: {} }),
      )
      return sent.kind === 'done' ? { kind: 'rendered', exchange: sent.value } : { kind: 'failed' }
    },
    onCounter: armerCounterSinkOf(core),
  }
}

/**
 * The peer arming's wire carriers, only on positive forgery-plane custody. Fail closed (H1): an `unattested` verbatim
 * replay's refusal may be the PROBER's token, never a peer denial, so it is never sent.
 */
function attestedPeerArming(
  armed: PeerForgeryPlaneArming,
  onCounter: ArmerCounterSink,
): Result<Pick<PeerForgeryPlaneArming, 'headers' | 'body'>, PeerReplayFailure> {
  const { custody } = armed
  switch (custody.kind) {
    case 'form_submission':
    case 'session_capability':
      onCounter('coding_prove.forgery_plane.peer_armed')
      return ok({ headers: armed.headers, body: armed.body })
    case 'unattested':
      onCounter(`coding_prove.peer_replay.forgery_plane_unattested.${custody.reason}`)
      return err({ kind: 'forgery_plane_unattested', reason: custody.reason })
    default:
      return assertNever(custody, 'ForgeryPlaneCustody')
  }
}

/**
 * Replays the probe's exact request as a third-tenant persona (credentials stripped; the broker injects the peer's),
 * its anti-forgery carriers re-armed on the peer's own custody (the broker cites a CONTROL_FIRST control first).
 * An unsafe replay whose custody is `unattested` is never sent: the broker settles `replay_failed`.
 */
export function foreignPeerReplayPort(
  core: ProveHostCore,
  state: RoundState,
): ForeignPeerReplayPort {
  const onCounter = armerCounterSinkOf(core)
  return {
    personaMap: core.personaMap,
    replayAsPersona: async (persona, probe) => {
      // A structured (multipart / base64) body is replayed as such; only text / header carriers are re-armed. Every
      // non-forgery byte stays the probe's own (an actor-exclusive value is never substituted: the kernel's
      // `request_drift`), and an unsafe text body is sent only as `armPeerForgeryPlane` re-armed it.
      const wire = replayProveWireBody(probe)
      const structured = wire.multipartParts !== undefined || wire.bodyBase64 !== undefined
      const body = structured ? undefined : probe.requestBody
      const method = probe.method.toUpperCase()
      const plane = roundForgeryPlanePort(core, state, probe.actorPersona)
      const headers = probeAnonReplayHeaders(core, probe).headers
      const operationKey = proveOperationKeyOf(probe)
      // A safe read never crosses the anti-forgery plane: it replays verbatim.
      const plan = isReplaySafeReadMethod(method)
        ? null
        : await armPeerForgeryPlane(
            plane,
            { method, origin: probe.origin, operationKey, headers, body },
            { persona, credential: credentialFingerprintOf(core, persona) },
          )
      const arming = plan === null ? ok({ headers, body }) : attestedPeerArming(plan, onCounter)
      if (isErr(arming)) return arming
      const armed = arming.value
      const sent = await sendExchange(core, state, persona, {
        method,
        url: `${probe.origin}${probe.pathAndQuery}`,
        headers: armed.headers,
        ...wire,
        ...(armed.body === undefined ? {} : { body: armed.body }),
        role: 'control',
      })
      if (isErr(sent)) return sent
      // DJ-BL3: a peer hop whose wire kept an attested placeholder literal never was on the peer's own custody.
      const settled = plan === null ? null : settlePeerHopCustody(plan.custody, sent.value)
      if (settled?.kind === 'unattested') {
        onCounter(`coding_prove.peer_replay.forgery_plane_unattested.${settled.reason}`)
        return err({ kind: 'forgery_plane_unattested', reason: settled.reason })
      }
      return sent
    },
  }
}

/** A host-brokered send's closed outcome: its value, or the typed host reason code that refused it. */
export type HostSendOutcome<T> =
  | { readonly kind: 'done'; readonly value: T }
  | { readonly kind: 'failed'; readonly code: string }

/** Runs `send`; a typed host refusal becomes `failed` with its reason code, any other error propagates. */
export async function withHostSendFailure<T>(send: () => Promise<T>): Promise<HostSendOutcome<T>> {
  try {
    return { kind: 'done', value: await send() }
  } catch (cause) {
    const code = hostReasonCodeOf(cause)
    if (code === undefined) throw cause
    return { kind: 'failed', code }
  }
}
