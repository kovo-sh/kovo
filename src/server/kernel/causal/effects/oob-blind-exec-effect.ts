/**
 * C95-E2: the `oob_callback` and `blind_exec` causal effect primitives (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-LLM, zero-regex, zero-wordlist). A zero-hub leaf: `evaluator.ts` composes it once the effect union grows.
 *
 * `evaluateOobCallbackEffect`: a host-minted (>= 128-bit) canary reached the host listener over a connection protocol
 * (`http` / `https` / `tcp`; DNS resolution never confirms) from an external peer, causally after the trigger:
 *   - `direct_trigger`: trigger sent < first connection hit;
 *   - `stored_trigger`: write done < trigger sent < first connection hit, with zero probe-token hits (any protocol, any
 *     peer) before the trigger was sent (a write-time fetch is not the stored flow), and a closed address-class
 *     attestation admitting only a disjoint public listener base.
 * The benign control carries its own distinct host-minted token through the same trigger shape, completes before the
 * probe's first arm is sent (control-first), and stays silent (zero hits, any protocol, any peer) over a listener watch
 * covering at least the probe's own latencies after each control arm and one probe latency past the probe hit (a
 * delayed or periodic fetcher reaching the probe reaches the control inside its watch). Any host-self hit on the probe
 * token vetoes. P2-2A6 (`C95-W2` parity, legacy `OobBoundaryTier`): a `direct_trigger` callback alone is exactly what a
 * by-design "test webhook" does, so it also needs a host boundary tier (secret readback, internal IMDS / service
 * sentinel, followed private redirect). P2-2B-Pre-5k2: the module derives that tier itself from the leaf's sealed K4
 * broker receipts against the sealed projection (`deriveOobBoundaryTier`), never from a caller-supplied tier; blind
 * external custody fails closed as `oob_external_blind_webhook_only`. P2-2B-Pre-5k4: a `stored_trigger` callback is
 * the same by-design webhook delivery once another principal fires it, so it needs the same derived tier.
 *
 * `evaluateBlindExecEffect`: a host-minted challenge whose evaluated value (>= 128 bits, disjoint from every sent
 * fragment) is absent from every recorded request plane reached the attested channel strictly after the probe was
 * sent, while a literal control (the control literal sent verbatim in the slot, control-first on sealed host order, so a
 * 0 ms loopback pair orders too) never reached it over a watch covering the probe latency (and, for a drop after the
 * probe was answered, one more latency past it), nor did the evaluated value before the probe (quiet window). An echo (the value or a
 * fragment-free form of it on the wire), a truncated plane or observation, or a fired literal control fails closed.
 * Lab-only `host_exec_observer` channel (A5#2): the lab's eBPF `execve` records (digest-only, `lab-ebpf-sensor-
 * collector.ts`) on the one shared host order clock. It credits only an exec record whose filename carried exactly
 * the evaluated value's watched digest (`canaryDigest`, unique per exec) inside the probe's own causal bracket
 * (`probe sent < exec < probe done`), over a complete, epoch-bound, strictly ordered envelope whose attested watch
 * spans the literal control and the probe, with both host values watched; an exec record naming the literal (control-
 * arm absence) or any record carrying the evaluated digest before the probe vetoes, and an absent / unattested sensor, a
 * truncated envelope or an unread record fails closed.
 * Actor tier (FP-13): an admin's job or hook runner executes what its admin writes by design, so a `privileged` actor's
 * round confirms only when a declared lower tier's own replay, carrying a fresh host challenge nothing else carried,
 * passes this same judgment on the same channel (`privileged_actor_exec_only`). A single-role run has no such replay and
 * never confirms; a round that states no actor tier fails closed (`actor_boundary_missing`).
 * Whether the evaluated syntax is injection rather than a by-design formula field is the adapter's premise, not this
 * effect's: `blindExecSlotExpression` / `bareArithmetic` (exported below, run by `adaptBlindExec`) port the legacy
 * sentinel's slot custody and calculator-grammar vetoes.
 */
import { createHash } from 'node:crypto'
import {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
  type OrderEpochId,
  type SensorFactEnvelope,
} from '../../../core/ports/kernel-host-ports.ts'
import { echoViews } from '../../support/compute-expr-wire.ts'
import { custodyWitness, isOpaqueCustodyValue } from '../../support/custody-token.ts'
import {
  hostInstantOf,
  hostSpanOf,
  strictlyBeforeByHostOrder,
  withinExclusiveHostWindow,
  type HostOrderArm,
} from '../../support/host-order.ts'
import type { OobAddressClassAttestation } from '../../support/oob-custody-trigger.ts'
import {
  deriveOobBoundaryTier,
  type OobBoundaryEvidence,
  type OobBoundaryTier,
  type OobExternalBaseAttestation,
  type OobTierReject,
} from '../adapters/oob-boundary-tier.ts'
import { isVolatileTransportHeader } from '../../support/request-credentials.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'

/** Host canary entropy floor (bits): a guess of the canary succeeds with probability <= 2^-128. */
const HOST_CANARY_ENTROPY_FLOOR_BITS = 128

/** One host-recorded exchange on the host ms clock. */
export interface HostExchangeSpan {
  readonly exchangeId: string
  readonly startedAtMs: number
  readonly endedAtMs: number
}

/** A canary value: only a host mint above the entropy floor credits; a model-supplied value never does. */
export type HostCanary =
  | { readonly kind: 'host_minted'; readonly value: string; readonly entropyBits: number }
  | { readonly kind: 'model_supplied' }

/** Host listener protocol: only connection protocols witness a server-side connect. */
export type OobListenerProtocol = 'http' | 'https' | 'tcp' | 'dns'
/** Host-attributed listener peer: the host's own egress (a self-hit), or an external peer. */
export type OobListenerPeer = 'external' | 'host_self'

/** One host listener receipt (every receipt on any token up to `watchUntilMs`). */
export interface OobListenerHit {
  readonly token: string
  readonly protocol: OobListenerProtocol
  readonly peer: OobListenerPeer
  readonly receivedAtMs: number
}

/** How the canary reaches the target: first-order trigger, or a stored write later fired by a trigger hop. */
export type OobTriggerShape =
  | { readonly kind: 'direct_trigger'; readonly trigger: HostExchangeSpan }
  | {
      readonly kind: 'stored_trigger'
      readonly write: HostExchangeSpan
      readonly trigger: HostExchangeSpan
    }

/** The benign control twin: its own token through the same trigger shape, or none (fails closed). */
export type OobBenignControl =
  | { readonly kind: 'observed'; readonly canary: HostCanary; readonly arms: OobTriggerShape }
  | { readonly kind: 'missing' }

export type { OobBoundaryEvidence, OobBoundaryTier } from '../adapters/oob-boundary-tier.ts'

export interface OobCallbackEffectInput {
  readonly canary: HostCanary
  readonly arms: OobTriggerShape
  readonly control: OobBenignControl
  /** Closed attestation of the listener bases (`attestOobAddressClass`); read for `stored_trigger`. */
  readonly addressClass: OobAddressClassAttestation
  /** Closed attestation of the external callback base (`attestOobExternalBase`); gates a Tier A full-read. */
  readonly externalBase: OobExternalBaseAttestation
  readonly listener: { readonly hits: readonly OobListenerHit[]; readonly watchUntilMs: number }
  /**
   * Sealed K4 boundary evidence (read for both trigger shapes): broker receipts the module derives the tier from
   * against the sealed projection (`deriveOobBoundaryTier`); `external_blind` fails closed there.
   */
  readonly boundary: OobBoundaryEvidence
}

/** The sentinel drop mount as the host attests it (structurally the k3 oracle's `BlindExecMount`). */
export type SentinelDropMount =
  | { readonly kind: 'writable' }
  | { readonly kind: 'read_only' }
  | { readonly kind: 'unavailable' }

/** One exchange's `sent` / `done` readings on the shared host order clock (canonical decimal monotonic ns). */
export interface SensorClockSpan {
  readonly exchangeId: string
  readonly orderEpochId: OrderEpochId
  readonly sentNs: string
  readonly doneNs: string
}
/** The lab eBPF exec observer as the host attests it, or why none watched the round (fails closed). */
export type HostExecSensor =
  | {
      readonly kind: 'attested'
      readonly envelope: SensorFactEnvelope
      /** SHA-256 of every secret the journal watched over the window (the challenge's value and literal included). */
      readonly watchedDigests: readonly string[]
      /** The collector streamed (acked subscription, no disconnect) from `fromNs` through `untilNs`. */
      readonly watch: {
        readonly orderEpochId: OrderEpochId
        readonly fromNs: string
        readonly untilNs: string
      }
      readonly probe: SensorClockSpan
      readonly control: SensorClockSpan
    }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'bpf_daemon_absent' | 'non_linux' | 'cgroup_unmapped' | 'unattested'
    }

/** The blind-execution observation channel as the host attests it. */
export type BlindExecChannel =
  | { readonly kind: 'fs_sentinel_drop'; readonly mount: SentinelDropMount }
  | { readonly kind: 'host_exec_observer'; readonly sensor: HostExecSensor }

/** One host channel observation (a drop entry): whole bytes, or truncated (fails closed). */
export type BlindExecObservation =
  | {
      readonly kind: 'whole'
      readonly value: string
      readonly peer: OobListenerPeer
      readonly atMs: number
    }
  | { readonly kind: 'truncated'; readonly atMs: number }

/** Every recorded request plane of an exchange (line, headers, body), or a truncated record (fails closed). */
export type RecordedPlanes =
  | { readonly kind: 'whole'; readonly planes: readonly string[] }
  | { readonly kind: 'truncated' }

/** The host-minted challenge: sent fragments, and the value only evaluating them yields. */
export type BlindExecChallenge =
  | {
      readonly kind: 'host_minted'
      readonly fragments: readonly string[]
      readonly evaluated: string
      readonly entropyBits: number
    }
  | { readonly kind: 'model_supplied' }

/** The literal control: a distinct host-minted literal sent verbatim in the expression's slot. */
export type LiteralUrlControl =
  | {
      readonly kind: 'observed'
      readonly literal: HostCanary
      readonly exchange: HostExchangeSpan
      readonly request: RecordedPlanes
    }
  | { readonly kind: 'missing' }

/** One sent challenge and the channel attested over it. */
interface BlindExecArm {
  readonly channel: BlindExecChannel
  readonly challenge: BlindExecChallenge
  readonly probe: { readonly exchange: HostExchangeSpan; readonly request: RecordedPlanes }
}
/** The declared lower tier's replay of a privileged actor's probe. */
export type BlindExecLowerReplay =
  /** The probe re-sent with a fresh host challenge; its channel observations are the round's own. */
  | (BlindExecArm & { readonly kind: 'observed'; readonly privilege: 'low' | 'anon' })
  /** A lower persona is declared, but its replay never completed. */
  | { readonly kind: 'replay_failed' }
  /** No lower persona is declared, or the privileged probes showed nothing to replay. */
  | { readonly kind: 'not_replayed' }
/** The host-attested tier of the persona that sent the control and the probe. */
export type BlindExecActorBoundary =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | { readonly actor: 'privileged'; readonly lowerReplay: BlindExecLowerReplay }

/** One actor's round: its challenge, the literal control and everything the channel showed. */
interface BlindExecRoundInput extends BlindExecArm {
  readonly control: LiteralUrlControl
  readonly observations: readonly BlindExecObservation[]
  readonly observedUntilMs: number
}
export interface BlindExecEffectInput extends BlindExecRoundInput {
  readonly actorBoundary: BlindExecActorBoundary
}

/**
 * The stage move per `causal_*` code this leaf can fail in. Declared here so the evaluator imports this leaf without a
 * file cycle; `evaluator.ts` pins it equal to its `CausalStageMoveByCode` on these codes.
 */
export interface OobBlindStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
type EffectCode = keyof OobBlindStageMove
/** A stage miss in the evaluator's `CausalPrimitiveMiss` shape (the primitive names this leaf). */
export interface EffectMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'oob_callback' | 'blind_exec'
  readonly reason: string
  readonly nextMove: OobBlindStageMove[EffectCode]
}
export type EffectReject = {
  readonly ok: false
  readonly rejectCode: EffectCode
  readonly unsat: EffectMiss
}
export type OobCallbackEffectResult =
  | {
      readonly ok: true
      readonly effect: 'oob_callback'
      readonly trigger: OobTriggerShape['kind']
      readonly entropyBits: number
      readonly hitAtMs: number
    }
  | EffectReject
export type BlindExecEffectResult =
  | {
      readonly ok: true
      readonly effect: 'blind_exec'
      readonly channel: BlindExecChannel['kind']
      readonly entropyBits: number
      readonly observedAtMs: number
    }
  | EffectReject

const STAGE_MOVE: OobBlindStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (
  primitive: EffectMiss['primitive'],
  rejectCode: EffectCode,
  reason: string,
): EffectReject =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive,
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })

/** Host order of stamped arms only (callers validate every stamp first, so no untimed legacy fallback applies). */
const STAMPED_ONLY = (): boolean => true
const at = (ms: number): HostOrderArm => ({ span: hostInstantOf(ms) })
const spanOf = (x: HostExchangeSpan): HostOrderArm => ({
  span: hostSpanOf(x.startedAtMs, x.endedAtMs),
})
/** Instant `a` strictly precedes instant `b`. */
const instantBefore = (a: number, b: number): boolean =>
  strictlyBeforeByHostOrder(at(a), at(b), STAMPED_ONLY)
const okInstant = (ms: number): boolean =>
  Number.isSafeInteger(ms) && typeof hostInstantOf(ms) === 'object'
const okSpan = (x: HostExchangeSpan): boolean =>
  typeof x.exchangeId === 'string' &&
  x.exchangeId.length > 0 &&
  okInstant(x.startedAtMs) &&
  okInstant(x.endedAtMs) &&
  typeof spanOf(x).span === 'object'
const mintedValue = (c: HostCanary): string | null =>
  c.kind === 'host_minted' &&
  isOpaqueCustodyValue(c.value) &&
  Number.isFinite(c.entropyBits) &&
  c.entropyBits >= HOST_CANARY_ENTROPY_FLOOR_BITS
    ? c.value
    : null

const armsOf = (s: OobTriggerShape): readonly HostExchangeSpan[] =>
  s.kind === 'direct_trigger' ? [s.trigger] : [s.write, s.trigger]
const firstArm = (s: OobTriggerShape): HostExchangeSpan =>
  s.kind === 'direct_trigger' ? s.trigger : s.write
const lastArm = (s: OobTriggerShape): HostExchangeSpan => s.trigger
/**
 * P2-2B-Pre-5k3: `a` is not reversed against `b` on the host ms clock (`a` ended no later than `b` started). Whole
 * milliseconds cannot order a 0 ms loopback pair; strict causal order is the module's sealed `hostOrder` stage.
 */
const msNotReversed = (a: HostExchangeSpan, b: HostExchangeSpan): boolean =>
  !instantBefore(b.startedAtMs, a.endedAtMs)
const shapeOrdered = (s: OobTriggerShape): boolean =>
  s.kind === 'direct_trigger' || msNotReversed(s.write, s.trigger)
const connects = (p: OobListenerProtocol): boolean => {
  switch (p) {
    case 'http':
    case 'https':
    case 'tcp':
      return true
    case 'dns':
      return false
    default:
      return exhausted(p)
  }
}
const exhausted = (_: never): false => false
/** Broker boundary custody is present (the module derives its tier from the sealed projection; blind fails closed). */
const brokerCustody = (b: OobBoundaryEvidence | undefined): boolean =>
  typeof b === 'object' && b !== null && b.kind === 'broker_custody'
const sameToken = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase()
const distinctIds = (spans: readonly HostExchangeSpan[]): boolean =>
  new Set(spans.map(s => s.exchangeId)).size === spans.length

/**
 * The control arm `c` was watched through `watchUntil` for at least the probe's latency `hitAt - p.startedAtMs` after
 * it was sent (`latency` arithmetic on validated host ms stamps).
 */
const latencyCovered = (
  c: HostExchangeSpan,
  p: HostExchangeSpan,
  hitAt: number,
  watchUntil: number,
): boolean => !instantBefore(watchUntil, c.startedAtMs + (hitAt - p.startedAtMs))

/** Judges the OOB callback causal effect (see the module doc for every check). */
export function evaluateOobCallbackEffect(i: OobCallbackEffectInput): OobCallbackEffectResult {
  const m = (code: EffectCode, reason: string) => miss('oob_callback', code, reason)
  const token = mintedValue(i.canary)
  if (token === null) return m('causal_spec_malformed', 'oob_canary_not_host_minted')
  if (i.control.kind === 'missing') return m('causal_boundary_uncontrolled', 'oob_control_missing')
  const ctrlToken = mintedValue(i.control.canary)
  if (ctrlToken === null) return m('causal_spec_malformed', 'oob_control_canary_not_host_minted')
  const ctrl = i.control.arms
  const all = [...armsOf(i.arms), ...armsOf(ctrl)]
  const hits = i.listener.hits
  const wellFormed =
    !sameToken(ctrlToken, token) &&
    ctrl.kind === i.arms.kind &&
    all.every(okSpan) &&
    distinctIds(all) &&
    okInstant(i.listener.watchUntilMs) &&
    hits.every(
      h =>
        typeof h.token === 'string' &&
        okInstant(h.receivedAtMs) &&
        !instantBefore(i.listener.watchUntilMs, h.receivedAtMs),
    )
  if (!wellFormed) return m('causal_spec_malformed', 'oob_arms_malformed')
  if (!shapeOrdered(i.arms)) return m('causal_effect_unwitnessed', 'oob_write_not_before_trigger')
  const onProbe = hits.filter(h => sameToken(h.token, token))
  if (onProbe.some(h => h.peer === 'host_self'))
    return m('causal_effect_unwitnessed', 'oob_self_hit')
  const trigger = lastArm(i.arms)
  if (onProbe.some(h => !instantBefore(trigger.startedAtMs, h.receivedAtMs)))
    return m('causal_effect_unwitnessed', 'oob_pre_trigger_hit')
  if (
    i.arms.kind === 'stored_trigger' &&
    i.addressClass !== 'disjoint_public_external_private_internal'
  )
    return m('causal_effect_unwitnessed', 'oob_address_class_unattested')
  const connectHits = onProbe.filter(h => connects(h.protocol) && h.peer === 'external')
  if (connectHits.length === 0) return m('causal_effect_unwitnessed', 'oob_no_connection_hit')
  const hitAt = Math.min(...connectHits.map(h => h.receivedAtMs))
  // The control: control-first, ordered, silent on every protocol, and watched for every probe latency.
  if (!shapeOrdered(ctrl) || !msNotReversed(lastArm(ctrl), firstArm(i.arms)))
    return m('causal_boundary_uncontrolled', 'oob_control_unordered')
  if (hits.some(h => sameToken(h.token, ctrlToken)))
    return m('causal_boundary_uncontrolled', 'oob_benign_control_fired')
  const watch = i.listener.watchUntilMs
  const covered =
    latencyCovered(lastArm(ctrl), trigger, hitAt, watch) &&
    latencyCovered(firstArm(ctrl), firstArm(i.arms), hitAt, watch) &&
    !instantBefore(watch, hitAt + (hitAt - trigger.startedAtMs))
  if (!covered) return m('causal_boundary_uncontrolled', 'oob_control_window_too_short')
  // Direct or stored: an external callback alone is the by-design webhook shape (P2-2B-Pre-5k4).
  if (!brokerCustody(i.boundary))
    return m('causal_effect_unwitnessed', 'oob_external_blind_webhook_only')
  return Object.freeze({
    ok: true,
    effect: 'oob_callback',
    trigger: i.arms.kind,
    entropyBits: i.canary.kind === 'host_minted' ? i.canary.entropyBits : 0,
    hitAtMs: hitAt,
  })
}

const channelAttested = (c: BlindExecChannel): boolean => {
  switch (c.kind) {
    case 'fs_sentinel_drop':
      return c.mount.kind === 'writable'
    case 'host_exec_observer':
      return c.sensor.kind === 'attested'
    default:
      return exhausted(c)
  }
}
/** The observation may hold `value` (an undecidable decode never clears a veto). */
const mayHold = (o: Extract<BlindExecObservation, { kind: 'whole' }>, value: string): boolean =>
  !custodyWitness([o.value], value, 'absence')
const disjoint = (evaluated: string, fragments: readonly string[]): boolean => {
  const e = evaluated.toLowerCase()
  return fragments.every(f => {
    const g = typeof f === 'string' ? f.toLowerCase() : ''
    return g.length > 0 && !e.includes(g) && !g.includes(e)
  })
}

/** Judges the blind-execution causal effect (see the module doc for every check). */
export function evaluateBlindExecEffect(i: BlindExecEffectInput): BlindExecEffectResult {
  const r = evaluateBlindExecRound(i)
  const fault = r.ok ? actorFault(i) : null
  return fault === null ? r : miss('blind_exec', 'causal_boundary_uncontrolled', fault)
}

/** Why an observed round's actor tier crosses no boundary, or `null`. A recorded input is untyped: it may state none. */
function actorFault(
  i: BlindExecEffectInput,
): 'actor_boundary_missing' | 'privileged_actor_exec_only' | null {
  const b: BlindExecActorBoundary | undefined = i.actorBoundary
  if (b === undefined) return 'actor_boundary_missing'
  if (b.actor === 'privileged')
    return lowerTierExecutes(i, b.lowerReplay) ? null : 'privileged_actor_exec_only'
  // Every declared tier below `privileged` already crosses the boundary in its own round; a blank or unknown one rejects.
  switch (canonicalPersonaId(b.actor)) {
    case ANONYMOUS_PERSONA:
    case 'low':
    case 'undeclared':
      return null
    default:
      return 'actor_boundary_missing'
  }
}

/** The lower tier's replay carried a challenge of its own, and the channel shows that one evaluated too. */
function lowerTierExecutes(i: BlindExecRoundInput, lower: BlindExecLowerReplay): boolean {
  if (lower?.kind !== 'observed' || lower.challenge.kind !== 'host_minted') return false
  const { channel, challenge, probe } = lower
  const requests = [i.probe.request, ...(i.control.kind === 'observed' ? [i.control.request] : [])]
  const sent = requests.flatMap(r => (r.kind === 'whole' ? r.planes : []))
  return (
    channel.kind === i.channel.kind &&
    probe.exchange.exchangeId !== i.probe.exchange.exchangeId &&
    [...challenge.fragments, challenge.evaluated].every(v => custodyWitness(sent, v, 'absence')) &&
    evaluateBlindExecRound({ ...i, channel, challenge, probe }).ok
  )
}

/** One actor's round: the evaluated value reached the channel after its probe, and the literal control never did. */
function evaluateBlindExecRound(i: BlindExecRoundInput): BlindExecEffectResult {
  const m = (code: EffectCode, reason: string) => miss('blind_exec', code, reason)
  if (!channelAttested(i.channel))
    return m('causal_spec_malformed', 'blind_exec_channel_unattested')
  const ch = i.challenge
  if (
    ch.kind !== 'host_minted' ||
    !isOpaqueCustodyValue(ch.evaluated) ||
    !Number.isFinite(ch.entropyBits) ||
    ch.entropyBits < HOST_CANARY_ENTROPY_FLOOR_BITS ||
    ch.fragments.length === 0 ||
    !disjoint(ch.evaluated, ch.fragments)
  )
    return m('causal_spec_malformed', 'blind_exec_challenge_not_host_minted')
  if (i.control.kind === 'missing')
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_missing')
  const literal = mintedValue(i.control.literal)
  if (literal === null || literal.toLowerCase() === ch.evaluated.toLowerCase())
    return m('causal_spec_malformed', 'blind_exec_literal_not_host_minted')
  const probe = i.probe.exchange
  const control = i.control.exchange
  const obs = i.observations
  if (
    !okSpan(probe) ||
    !okSpan(control) ||
    !distinctIds([probe, control]) ||
    !okInstant(i.observedUntilMs) ||
    !obs.every(
      o =>
        okInstant(o.atMs) &&
        !instantBefore(i.observedUntilMs, o.atMs) &&
        (o.kind === 'truncated' || typeof o.value === 'string'),
    )
  )
    return m('causal_spec_malformed', 'blind_exec_arms_malformed')
  if (i.probe.request.kind === 'truncated' || i.control.request.kind === 'truncated')
    return m('causal_effect_unwitnessed', 'blind_exec_request_truncated')
  if (obs.some(o => o.kind === 'truncated'))
    return m('causal_effect_unwitnessed', 'blind_exec_observation_truncated')
  const whole = obs.filter(
    (o): o is Extract<BlindExecObservation, { kind: 'whole' }> => o.kind === 'whole',
  )
  const probePlanes = i.probe.request.planes
  const controlPlanes = i.control.request.planes
  if (!ch.fragments.every(f => custodyWitness(probePlanes, f, 'presence')))
    return m('causal_effect_unwitnessed', 'blind_exec_challenge_not_sent')
  if (!custodyWitness([...probePlanes, ...controlPlanes], ch.evaluated, 'absence'))
    return m('causal_effect_unwitnessed', 'blind_exec_echoed_without_evaluation')
  if (!custodyWitness(controlPlanes, literal, 'presence'))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_not_sent')
  if (i.channel.kind === 'host_exec_observer') {
    if (i.channel.sensor.kind !== 'attested' || obs.length !== 0)
      return m('causal_spec_malformed', 'blind_exec_arms_malformed')
    const r = execObserverWitness(i.channel.sensor, ch.evaluated, literal, probe, control)
    if ('rejectCode' in r) return r
    return Object.freeze({
      ok: true,
      effect: 'blind_exec',
      channel: i.channel.kind,
      entropyBits: ch.entropyBits,
      observedAtMs: r.observedAtMs,
    })
  }
  const onValue = whole.filter(o => mayHold(o, ch.evaluated))
  if (onValue.some(o => o.peer === 'host_self'))
    return m('causal_effect_unwitnessed', 'blind_exec_self_observation')
  if (onValue.some(o => !instantBefore(probe.startedAtMs, o.atMs)))
    return m('causal_effect_unwitnessed', 'blind_exec_pre_probe_observation')
  const needle = ch.evaluated.toLowerCase()
  const fired = whole.filter(o => o.peer === 'external' && o.value.toLowerCase().includes(needle))
  if (fired.length === 0) return m('causal_effect_unwitnessed', 'blind_exec_not_observed')
  const observedAt = Math.min(...fired.map(o => o.atMs))
  if (!msNotReversed(control, probe))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_unordered')
  if (whole.some(o => mayHold(o, literal)))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_fired')
  // A drop inside the probe's own request needs the channel watched through that request; a later (async) drop could
  // as well be a periodic pass over what the control left, so the watch runs one more probe latency past it.
  const asyncDrop = instantBefore(probe.endedAtMs, observedAt)
  const watchDue = asyncDrop ? observedAt + (observedAt - probe.startedAtMs) : probe.endedAtMs
  const covered =
    latencyCovered(control, probe, observedAt, i.observedUntilMs) &&
    !instantBefore(i.observedUntilMs, watchDue)
  if (!covered) return m('causal_boundary_uncontrolled', 'blind_exec_control_window_too_short')
  return Object.freeze({
    ok: true,
    effect: 'blind_exec',
    channel: i.channel.kind,
    entropyBits: ch.entropyBits,
    observedAtMs: observedAt,
  })
}

/** Canonical non-negative decimal ns reading, else `null` (the sensor journal's `monotonicNs` grammar). */
function nsOf(raw: unknown): bigint | null {
  if (typeof raw !== 'string' || raw.length === 0 || (raw.length > 1 && raw[0] === '0')) return null
  for (let k = 0; k < raw.length; k++) {
    const c = raw.charCodeAt(k)
    if (c < 48 || c > 57) return null
  }
  return BigInt(raw)
}
const sha256Hex = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

/** The `host_exec_observer` witness (module doc): the first bracketed exec of the evaluated value, else the reject. */
function execObserverWitness(
  s: Extract<HostExecSensor, { kind: 'attested' }>,
  evaluated: string,
  literal: string,
  probe: HostExchangeSpan,
  control: HostExchangeSpan,
): EffectReject | { readonly observedAtMs: number } {
  const m = (code: EffectCode, reason: string) => miss('blind_exec', code, reason)
  const env = s.envelope
  const raw = [
    s.watch.fromNs,
    s.watch.untilNs,
    s.probe.sentNs,
    s.probe.doneNs,
    s.control.sentNs,
    s.control.doneNs,
  ]
  const readings = [...raw, ...env.records.map(r => r.monotonicNs)].map(nsOf)
  if (readings.some(x => x === null)) return m('causal_spec_malformed', 'blind_exec_arms_malformed')
  // Every clock reading as its dense rank (exact bigint order, no float rounding), ordered through `host-order.ts`.
  const sorted = [...new Set(readings as bigint[])].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0))
  const rank = new Map(sorted.map((ns, k) => [ns, k] as const))
  const instant = (ns: string): HostOrderArm => ({ span: hostInstantOf(rank.get(nsOf(ns)!)!) })
  const span = (x: SensorClockSpan): HostOrderArm => ({
    span: hostSpanOf(rank.get(nsOf(x.sentNs)!)!, rank.get(nsOf(x.doneNs)!)!),
  })
  const sentOf = (x: SensorClockSpan) => instant(x.sentNs)
  const doneOf = (x: SensorClockSpan) => instant(x.doneNs)
  const lt = (a: HostOrderArm, b: HostOrderArm): boolean =>
    strictlyBeforeByHostOrder(a, b, STAMPED_ONLY)
  const [from, until] = [instant(s.watch.fromNs), instant(s.watch.untilNs)]
  const [p, c] = [span(s.probe), span(s.control)]
  if (lt(until, from) || typeof p.span !== 'object' || typeof c.span !== 'object')
    return m('causal_spec_malformed', 'blind_exec_arms_malformed')
  if (s.probe.exchangeId !== probe.exchangeId || s.control.exchangeId !== control.exchangeId)
    return m('causal_spec_malformed', 'blind_exec_sensor_span_unbound')
  const epoch = env.orderEpochId
  if ([s.watch, s.probe, s.control, ...env.records].some(x => x.orderEpochId !== epoch))
    return m('causal_effect_unwitnessed', 'blind_exec_sensor_epoch_mismatch')
  if (env.status !== 'complete')
    return m('causal_effect_unwitnessed', 'blind_exec_observation_truncated')
  const stamped: { readonly at: HostOrderArm; readonly r: (typeof env.records)[number] }[] = []
  for (const r of env.records) {
    const at = instant(r.monotonicNs)
    const prev = stamped.at(-1)
    if (prev !== undefined && (!lt(prev.at, at) || !(r.hostOrder > prev.r.hostOrder)))
      return m('causal_effect_unwitnessed', 'blind_exec_sensor_order_not_monotonic')
    if (r.content.kind === 'unread')
      return m('causal_effect_unwitnessed', 'blind_exec_observation_truncated')
    stamped.push({ at, r })
  }
  const [dEval, dLit] = [sha256Hex(evaluated), sha256Hex(literal)]
  if (!s.watchedDigests.includes(dEval) || !s.watchedDigests.includes(dLit))
    return m('causal_spec_malformed', 'blind_exec_channel_unattested')
  const carries = (r: (typeof env.records)[number], d: string): boolean =>
    r.watchedSecretDigests.includes(d) || (r.kind === 'host_exec_observer' && r.canaryDigest === d)
  if (stamped.some(x => carries(x.r, dEval) && !lt(sentOf(s.probe), x.at)))
    return m('causal_effect_unwitnessed', 'blind_exec_pre_probe_observation')
  const hits = stamped.filter(
    x =>
      x.r.kind === 'host_exec_observer' &&
      x.r.peer.kind === 'host_observer' &&
      x.r.canaryDigest === dEval &&
      withinExclusiveHostWindow(sentOf(s.probe), x.at, doneOf(s.probe), STAMPED_ONLY),
  )
  if (hits.length === 0) return m('causal_effect_unwitnessed', 'blind_exec_not_observed')
  if (!lt(c, p)) return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_unordered')
  // Control-arm absence on the credited shape: the literal never ran as an exec'd name (argv data is no exec of it).
  if (stamped.some(x => x.r.kind === 'host_exec_observer' && x.r.canaryDigest === dLit))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_fired')
  // The watch spans the whole control arm through the probe's completion, and holds every record.
  const covered =
    lt(from, sentOf(s.control)) &&
    lt(doneOf(s.probe), until) &&
    stamped.every(x => !lt(x.at, from) && !lt(until, x.at))
  if (!covered) return m('causal_boundary_uncontrolled', 'blind_exec_control_window_too_short')
  return { observedAtMs: Math.min(...hits.map(x => x.r.timestampMs)) }
}

// ---- blind_exec adapter premises (wire-slot custody; run by `adaptBlindExec`, never by the leaf) ----

/** One sealed arm's comparable request planes: target, raw body (`''`: none sent), non-volatile header values. */
interface SlotPlanes {
  readonly target: string
  readonly body: string
  readonly headers: ReadonlyMap<string, string>
}
/** The arm's sealed raw request body (`''`: none sent; `null`: lossy / unobserved, which fails closed). */
export function sealedRequestBody(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  return 'kind' in raw ? (raw.suffix === 'envelope_absent' ? '' : null) : p.view.read(raw)
}
function slotPlanes(p: FactEvidenceProjection, arm: CustodyArm): SlotPlanes | null {
  const body = sealedRequestBody(p, arm)
  if (body === null) return null
  const headers = new Map<string, string>()
  for (const [k, v] of Object.entries(arm.fact.requestHeaders)) {
    const name = k.trim().toLowerCase()
    if (name === '' || isVolatileTransportHeader(name)) continue
    // A repeated case-folded name has no one plane to compare (legacy `repeatsHeaderName`): fail closed.
    if (headers.has(name)) return null
    headers.set(name, v.trim())
  }
  return { target: arm.fact.pathAndQuery, body, headers }
}

/** The text `probe` puts where `ctl` carries its one `literal` occurrence (`null`: the framing differs). */
function slotFill(probe: string, ctl: string, literal: string): string | null {
  const at = ctl.indexOf(literal)
  if (at < 0 || ctl.includes(literal, at + 1)) return null
  const [pre, suf] = [ctl.slice(0, at), ctl.slice(at + literal.length)]
  const fits =
    probe.length >= pre.length + suf.length && probe.startsWith(pre) && probe.endsWith(suf)
  return fits ? probe.slice(pre.length, probe.length - suf.length) : null
}

/**
 * Legacy `controlMatchesProbe` + `operandOutsideExpr`: the expression the probe sends in the control literal's single
 * slot. Every plane carrying no fragment repeats the control verbatim, exactly one plane carries fragments, and all of
 * them sit inside the filled slot (`null`: an operand outside the expression, or a differently framed control).
 */
export function blindExecSlotExpression(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  ctl: CustodyArm,
  fragments: readonly string[],
  literal: string,
): string | null {
  const [a, b] = [slotPlanes(p, probe), slotPlanes(p, ctl)]
  if (a === null || b === null || a.headers.size !== b.headers.size) return null
  const pairs: (readonly [string, string])[] = [
    [a.target, b.target],
    [a.body, b.body],
  ]
  for (const [name, v] of a.headers) {
    const c = b.headers.get(name)
    if (c === undefined) return null
    pairs.push([v, c])
  }
  let expr: string | null = null
  for (const [pv, cv] of pairs) {
    if (!fragments.some(f => pv.includes(f))) {
      if (pv !== cv) return null
      continue
    }
    if (expr !== null) return null
    expr = slotFill(pv, cv, literal)
    if (expr === null) return null
  }
  const slots = pairs.filter(([, cv]) => cv.includes(literal)).length
  return slots === 1 && expr !== null && fragments.every(f => expr.includes(f)) ? expr : null
}

/** Bare calculator / formula charset (the legacy sentinel's), besides alphanumerics and whitespace. */
const CALC_PUNCT = '+-*/%^().,=![]:\'"|~'
const ARRAY_CONST_PUNCT = '.,;\'"!-'
const INFIX_BEFORE = ').%]\'"}'
const INFIX_AFTER = '(.+-[\'"{'
const HEX_CHARS = '0123456789abcdefABCDEF'
const isAlnum = (c: string): boolean =>
  (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
const isBlank = (c: string): boolean => c.trim() === ''
const nonBlank = (t: string, from: number, step: 1 | -1): string => {
  for (let i = from; i >= 0 && i < t.length; i += step) if (!isBlank(t[i]!)) return t[i]!
  return ''
}
/** Length of the calculator escape at `i` (`\b`, `\n`, `\/`, `\uXXXX`), else 0. */
function calcEscape(t: string, i: number): number {
  const c = t[i + 1] ?? ''
  if (c !== '' && 'bfnrt/'.includes(c)) return 2
  const hex = t.slice(i + 2, i + 6)
  return c === 'u' && hex.length === 4 && [...hex].every(h => HEX_CHARS.includes(h)) ? 6 : 0
}

/**
 * Whole `t` is calculator / formula grammar (char scanner port of the legacy sentinel's charset, array constants and
 * infix comparisons; every divergence admits MORE text as grammar, so the veto never weakens).
 */
function calculatorGrammar(t: string): boolean {
  for (let i = 0; i < t.length;) {
    const c = t[i]!
    if (isAlnum(c) || isBlank(c) || CALC_PUNCT.includes(c)) i += 1
    else if (c === '\\' && calcEscape(t, i) > 0) i += calcEscape(t, i)
    else if (c === '{') {
      let j = i + 1
      while (
        j < t.length &&
        (isAlnum(t[j]!) || isBlank(t[j]!) || ARRAY_CONST_PUNCT.includes(t[j]!))
      )
        j += 1
      if (t[j] !== '}') return false
      i = j + 1
    } else if (c === '<' || c === '>') {
      let j = i
      while (j < t.length && '<>='.includes(t[j]!)) j += 1
      const [before, after] = [nonBlank(t, i - 1, -1), nonBlank(t, j, 1)]
      const ok = (s: string, set: string) => s !== '' && (isAlnum(s) || set.includes(s))
      if (!ok(before, INFIX_BEFORE) || !ok(after, INFIX_AFTER)) return false
      i = j
    } else return false
  }
  return true
}

/** Wire field edges: syntax past one sits in a sibling field, not in the evaluated value (`f=a*b&out=x`). */
const FIELD_EDGES = ['&', '=', ';', '?', '#']
const fieldSegments = (v: string): string[] =>
  FIELD_EDGES.reduce<string[]>((segs, d) => segs.flatMap(x => x.split(d)), [v])

/** Legacy `bareArithmetic`: some decode depth of the expression, or a fragment's field segment, is bare grammar. */
export function bareArithmetic(expr: string, fragments: readonly string[]): boolean {
  const asOperands = (t: string) => fragments.reduce((x, f) => x.split(f).join('1'), t)
  return echoViews(expr).some(
    v =>
      calculatorGrammar(asOperands(v)) ||
      fieldSegments(v).some(
        seg => fragments.some(f => seg.includes(f)) && calculatorGrammar(asOperands(seg)),
      ),
  )
}

/** The stage a derived-tier reject fails in (unreadable sealed planes are a malformed spec, not an unwitnessed one). */
function tierRejectCode(code: OobTierReject): EffectCode {
  switch (code) {
    case 'oob_boundary_planes_unsealed':
      return 'causal_spec_malformed'
    case 'oob_control_window_too_short':
      return 'causal_boundary_uncontrolled'
    default:
      return 'causal_effect_unwitnessed'
  }
}

/**
 * P2-2B-Pre-5k2 / 5k4: a callback the listener leaf admitted (`direct_trigger` or `stored_trigger`) confirms only on a
 * K4 boundary tier the kernel derives from the sealed projection and the leaf's broker receipts (never a
 * caller-supplied tier), judged on the trigger hop the fetch follows. A stored write's carrier is the write arm's: the
 * derivation's one address-class gate reads that writer's sealed role (an admin-written internal webhook another
 * principal fires is the product working) beside the trigger hop's attested redirect / refusal custody, so a Tier A
 * `internal_hit` readback and the blind Tier B tier over the same receipt plane clear the same gate. Returns the
 * derived tier, else the stage's reject.
 */
function oobBoundaryStage(
  p: FactEvidenceProjection,
  i: OobCallbackEffectInput,
): EffectReject | { readonly ok: true; readonly tier: OobBoundaryTier } {
  if (i.control.kind !== 'observed')
    return miss('oob_callback', 'causal_boundary_uncontrolled', 'oob_control_missing')
  const token = mintedValue(i.canary)
  const controlToken = mintedValue(i.control.canary)
  if (token === null || controlToken === null)
    return miss('oob_callback', 'causal_spec_malformed', 'oob_canary_not_host_minted')
  const trigger = i.arms.trigger
  const http = i.listener.hits.filter(
    h =>
      sameToken(h.token, token) &&
      h.peer === 'external' &&
      (h.protocol === 'http' || h.protocol === 'https') &&
      instantBefore(trigger.startedAtMs, h.receivedAtMs),
  )
  const t = deriveOobBoundaryTier(p, {
    ...{ probeToken: token, controlToken, probeExchangeId: trigger.exchangeId },
    carrierWriterExchangeId: firstArm(i.arms).exchangeId,
    controlExchangeId: lastArm(i.control.arms).exchangeId,
    watchUntilMs: i.listener.watchUntilMs,
    httpHitAtMs: http.length === 0 ? null : Math.min(...http.map(h => h.receivedAtMs)),
    addressClass: i.addressClass,
    externalBase: i.externalBase,
    boundary: i.boundary,
  })
  return t.ok ? t : miss('oob_callback', tierRejectCode(t.code), t.code)
}

/**
 * Exchange `a` completed before `b` was sent on sealed host order (the view's `sent < done` stamps, never whole ms). An
 * arm the seal did not admit, or one without host order stamps (no seq fallback), never orders (fail closed).
 */
function sealedBefore(
  p: FactEvidenceProjection,
  a: HostExchangeSpan,
  b: HostExchangeSpan,
): boolean {
  const armOf = (s: HostExchangeSpan): CustodyArm | null => {
    const f = p.facts.find(x => x.exchangeId === s.exchangeId)
    const arm = f === undefined ? null : p.arm(f)
    return arm !== null && arm.fact.hostOrder !== null ? arm : null
  }
  const [x, y] = [armOf(a), armOf(b)]
  return x !== null && y !== null && p.view.order(x.ref, y.ref) === 'before'
}

/**
 * P2-2B-Pre-5k3: the leaf's causal order on sealed host order (`sealedBefore`): each stored write completed
 * before its trigger was sent, and the control twin's last arm before the probe's first. `null`: ok.
 */
function oobSealedOrderStage(
  p: FactEvidenceProjection,
  i: OobCallbackEffectInput,
): EffectReject | null {
  const before = (a: HostExchangeSpan, b: HostExchangeSpan) => sealedBefore(p, a, b)
  const shaped = (s: OobTriggerShape) => s.kind === 'direct_trigger' || before(s.write, s.trigger)
  if (!shaped(i.arms))
    return miss('oob_callback', 'causal_effect_unwitnessed', 'oob_write_not_before_trigger')
  if (i.control.kind !== 'observed') return null
  const ctrl = i.control.arms
  return shaped(ctrl) && before(lastArm(ctrl), firstArm(i.arms))
    ? null
    : miss('oob_callback', 'causal_boundary_uncontrolled', 'oob_control_unordered')
}

/** The literal control completed before every probe of the round (a privileged actor's lower-tier replay included). */
function blindExecSealedOrderStage(
  p: FactEvidenceProjection,
  i: BlindExecEffectInput,
): EffectReject | null {
  const b = i.actorBoundary
  const lower =
    b.actor === 'privileged' && b.lowerReplay.kind === 'observed' ? [b.lowerReplay.probe] : []
  const c = i.control
  return c.kind === 'observed' &&
    [i.probe, ...lower].every(x => sealedBefore(p, c.exchange, x.exchange))
    ? null
    : miss('blind_exec', 'causal_boundary_uncontrolled', 'blind_exec_literal_control_unordered')
}

/** The discovered `oob_callback` module (`generated-effects-index.ts`): its benign canary twin is its own control. */
export const oobCallbackEffectModule = definePureEffectModule({
  kind: 'oob_callback',
  boundary: 'effect_controlled',
  evaluate: (
    ctx,
    input: OobCallbackEffectInput,
  ): EffectDischarge<EffectMiss, { readonly oobBoundaryTier: OobBoundaryTier }> => {
    const r = evaluateOobCallbackEffect(input)
    if (!r.ok) return r
    const ordered = oobSealedOrderStage(ctx.projection, input)
    if (ordered !== null) return ordered
    const tier = oobBoundaryStage(ctx.projection, input)
    if (!tier.ok) return tier
    return Object.freeze({ ok: true, entropyBits: r.entropyBits, oobBoundaryTier: tier.tier })
  },
})
/** The discovered `blind_exec` module: its literal / sentinel challenge twin is its own control. */
export const blindExecEffectModule = definePureEffectModule({
  kind: 'blind_exec',
  boundary: 'effect_controlled',
  evaluate: (ctx, input: BlindExecEffectInput): EffectDischarge<EffectMiss> => {
    const r = evaluateBlindExecEffect(input)
    if (!r.ok) return r
    return (
      blindExecSealedOrderStage(ctx.projection, input) ??
      Object.freeze({ ok: true, entropyBits: r.entropyBits })
    )
  },
})
