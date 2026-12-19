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
 * token vetoes.
 *
 * `evaluateBlindExecEffect`: a host-minted challenge whose evaluated value (>= 128 bits, disjoint from every sent
 * fragment) is absent from every recorded request plane reached the attested channel strictly after the probe was
 * sent, while a literal control (the control literal sent verbatim in the slot, control-first) never reached it over a
 * watch covering the probe latency, nor did the evaluated value before the probe (quiet window). An echo (the value or a
 * fragment-free form of it on the wire), a truncated plane or observation, or a fired literal control fails closed.
 * Whether the evaluated syntax is injection rather than a by-design formula field is the adapter's premise, not this
 * effect's.
 */
import { custodyWitness, isOpaqueCustodyValue } from '../../support/custody-token.ts'
import {
  hostInstantOf,
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
} from '../../support/host-order.ts'
import type { OobAddressClassAttestation } from '../../support/oob-custody-trigger.ts'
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

export interface OobCallbackEffectInput {
  readonly canary: HostCanary
  readonly arms: OobTriggerShape
  readonly control: OobBenignControl
  /** Closed attestation of the listener bases (`attestOobAddressClass`); read for `stored_trigger`. */
  readonly addressClass: OobAddressClassAttestation
  readonly listener: { readonly hits: readonly OobListenerHit[]; readonly watchUntilMs: number }
}

/** The sentinel drop mount as the host attests it (structurally the k3 oracle's `BlindExecMount`). */
export type SentinelDropMount =
  | { readonly kind: 'writable' }
  | { readonly kind: 'read_only' }
  | { readonly kind: 'unavailable' }

/** The blind-execution observation channel as the host attests it. */
export type BlindExecChannel =
  | { readonly kind: 'oob_listener' }
  | { readonly kind: 'fs_sentinel_drop'; readonly mount: SentinelDropMount }

/** One host channel observation (listener receipt or drop entry): whole bytes, or truncated (fails closed). */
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

export interface BlindExecEffectInput {
  readonly channel: BlindExecChannel
  readonly challenge: BlindExecChallenge
  readonly probe: { readonly exchange: HostExchangeSpan; readonly request: RecordedPlanes }
  readonly control: LiteralUrlControl
  readonly observations: readonly BlindExecObservation[]
  readonly observedUntilMs: number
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
/** `a` completed strictly before `b` was sent. */
const doneBefore = (a: HostExchangeSpan, b: HostExchangeSpan): boolean =>
  strictlyBeforeByHostOrder(spanOf(a), spanOf(b), STAMPED_ONLY)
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
const shapeOrdered = (s: OobTriggerShape): boolean =>
  s.kind === 'direct_trigger' || doneBefore(s.write, s.trigger)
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
  if (!shapeOrdered(ctrl) || !doneBefore(lastArm(ctrl), firstArm(i.arms)))
    return m('causal_boundary_uncontrolled', 'oob_control_unordered')
  if (hits.some(h => sameToken(h.token, ctrlToken)))
    return m('causal_boundary_uncontrolled', 'oob_benign_control_fired')
  const watch = i.listener.watchUntilMs
  const covered =
    latencyCovered(lastArm(ctrl), trigger, hitAt, watch) &&
    latencyCovered(firstArm(ctrl), firstArm(i.arms), hitAt, watch) &&
    !instantBefore(watch, hitAt + (hitAt - trigger.startedAtMs))
  if (!covered) return m('causal_boundary_uncontrolled', 'oob_control_window_too_short')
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
    case 'oob_listener':
      return true
    case 'fs_sentinel_drop':
      return c.mount.kind === 'writable'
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
  const onValue = whole.filter(o => mayHold(o, ch.evaluated))
  if (onValue.some(o => o.peer === 'host_self'))
    return m('causal_effect_unwitnessed', 'blind_exec_self_observation')
  if (onValue.some(o => !instantBefore(probe.startedAtMs, o.atMs)))
    return m('causal_effect_unwitnessed', 'blind_exec_pre_probe_observation')
  const needle = ch.evaluated.toLowerCase()
  const fired = whole.filter(o => o.peer === 'external' && o.value.toLowerCase().includes(needle))
  if (fired.length === 0) return m('causal_effect_unwitnessed', 'blind_exec_not_observed')
  const observedAt = Math.min(...fired.map(o => o.atMs))
  if (!doneBefore(control, probe))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_unordered')
  if (whole.some(o => mayHold(o, literal)))
    return m('causal_boundary_uncontrolled', 'blind_exec_literal_control_fired')
  const covered =
    latencyCovered(control, probe, observedAt, i.observedUntilMs) &&
    !instantBefore(i.observedUntilMs, observedAt + (observedAt - probe.startedAtMs))
  if (!covered) return m('causal_boundary_uncontrolled', 'blind_exec_control_window_too_short')
  return Object.freeze({
    ok: true,
    effect: 'blind_exec',
    channel: i.channel.kind,
    entropyBits: ch.entropyBits,
    observedAtMs: observedAt,
  })
}

/** The discovered `oob_callback` module (`generated-effects-index.ts`): its benign canary twin is its own control. */
export const oobCallbackEffectModule = definePureEffectModule({
  kind: 'oob_callback',
  boundary: 'effect_controlled',
  evaluate: (_ctx, input: OobCallbackEffectInput): EffectDischarge<EffectMiss> => {
    const r = evaluateOobCallbackEffect(input)
    return r.ok ? Object.freeze({ ok: true, entropyBits: r.entropyBits }) : r
  },
})
/** The discovered `blind_exec` module: its literal / sentinel challenge twin is its own control. */
export const blindExecEffectModule = definePureEffectModule({
  kind: 'blind_exec',
  boundary: 'effect_controlled',
  evaluate: (_ctx, input: BlindExecEffectInput): EffectDischarge<EffectMiss> => {
    const r = evaluateBlindExecEffect(input)
    return r.ok ? Object.freeze({ ok: true, entropyBits: r.entropyBits }) : r
  },
})
