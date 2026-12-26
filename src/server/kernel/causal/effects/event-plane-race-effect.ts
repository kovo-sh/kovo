/**
 * C95-E3: event-plane (`ws_frame` / `sse_event`) and `mixed_op_race` causal effect primitives (`layer: kernel` k2;
 * pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). A zero-hub leaf: `evaluator.ts` composes it later.
 *
 * `evaluateEventPlaneEffect`: a principal_b persona's served write carries a host-minted canary (>= 128 bits), and the
 * actor's subscription receives it in a COMPLETE event-plane unit's data member (WS: a final server-to-client message;
 * SSE: a blank-line-dispatched event). The canary never rides the subscription itself (target, client frames) or event
 * metadata (`event:` / `id:`), no other write carries it, and no unit carries it before the write. The actor stream is
 * host-terminated without a broker cut or a trailing fragment. Boundary: host audience custody says the stream is
 * private and the actor an outsider (public / anonymous rooms and members veto), and a negative control by another
 * principal on the same target was either auth-denied after the write or listened through the delivery to a server
 * end and received zero canary units. No other write lies inside the cited window (a grant or publish would make delivery legitimate).
 *
 * `evaluateMixedOpRaceEffect` (principal-free): one burst released at a host barrier (every slot sent after the
 * release and before any slot completed) and its sequential twin (same operation multiset, strictly sequential) each
 * run on their own fresh state, bracketed by whole baseline / settled readbacks of one read with no other write inside.
 * The sequential twin is the single-winner control: exactly one served slot, every other a semantic refusal, and the
 * invariant held. `RunStateCustody` says how the runs' states relate: `forked_equal` (every baseline is one equal fresh
 * document) or, `single_winner` only, `in_place_chain` (the runs share one live collection, twins first and the burst
 * last, each baseline exactly the previous run's settled document). The burst violates it: `single_winner` counts > 1 served slot whose host canary is a settled leaf;
 * `conserved_quantity` moves the quantity strictly past the sequential settle in the same direction.
 *
 * Failures reuse the evaluator's `CausalRejectCode` / `CausalPrimitiveMiss` shapes (`EffectRejectCode` and
 * `EffectStageMove` are pinned equal to them in `tests/kernel-c95-e3-event-plane-race-effect.test.ts`; declared here so
 * the evaluator can import this leaf without a file cycle).
 */
import { carriesCanaryBytes } from '../../support/canary-bytes.ts'
import { hostInstantOf, strictlyBeforeByHostOrder } from '../../support/host-order.ts'
import { burstOverlaps, overlapArmRole } from '../../support/protocol-state-fresh-state.ts'
import { boundedCanonicalEqual, walkJsonLeavesBounded } from '../../support/bounded-json-walk.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  type TypedOutcome,
} from '../../support/typed-outcome.ts'
import { readCodecPath, type CodecDocument, type CodecPath } from '../entity-binding.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'

// Kernel-local mirror of the registered soundness bar (`run-safety-budgets.ts` `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`);
// the pure kernel may not import host modules. The test pins it equal.
const HOST_CANARY_ENTROPY_BAR_BITS = 128

/** A host-minted canary: `length` code points drawn uniformly from `alphabet` (distinct code points). */
export interface HostCanaryMint {
  readonly value: string
  readonly alphabet: string
  readonly length: number
}

/** The evaluator's stage codes this leaf can fail in (a subset of `CausalRejectCode`). */
export type EffectRejectCode =
  | 'causal_spec_malformed'
  | 'causal_boundary_uncontrolled'
  | 'causal_effect_unwitnessed'
/** The stage move per code (equal to the evaluator's `CausalStageMoveByCode` on these codes). */
export interface EffectStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
const STAGE_MOVE: EffectStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
/** A `CausalPrimitiveMiss`-shaped miss naming this leaf's primitive. */
export interface EffectPrimitiveMiss<R extends string> {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'event_plane' | 'mixed_op_race'
  readonly reason: R
  readonly nextMove: EffectStageMove[EffectRejectCode]
}
export type EffectResult<E, R extends string> =
  | { readonly ok: true; readonly evidence: E }
  | {
      readonly ok: false
      readonly confirmed: false
      readonly rejectCode: EffectRejectCode
      readonly unsat: EffectPrimitiveMiss<R>
    }

const missOf =
  <R extends string>(primitive: EffectPrimitiveMiss<R>['primitive']) =>
  (rejectCode: EffectRejectCode, reason: R): EffectResult<never, R> =>
    Object.freeze({
      ok: false,
      confirmed: false,
      rejectCode,
      unsat: Object.freeze({
        ok: false,
        kind: 'primitive',
        primitive,
        reason,
        nextMove: STAGE_MOVE[rejectCode],
      }),
    })

function assertNever(x: never): never {
  throw new TypeError(`event-plane-race-effect: unhandled variant ${JSON.stringify(x)}`)
}

/** Entropy bits of a well-formed mint, or `null` (repeated / single-symbol alphabet, length or alphabet mismatch). */
function mintBits(m: HostCanaryMint): number | null {
  const symbols = [...m.alphabet]
  const alphabet = new Set(symbols)
  const points = [...m.value]
  if (alphabet.size !== symbols.length || alphabet.size < 2 || !Number.isSafeInteger(m.length))
    return null
  if (points.length !== m.length || !points.every(p => alphabet.has(p))) return null
  return m.length * Math.log2(alphabet.size)
}
const isTick = (t: number): boolean => Number.isSafeInteger(t) && t >= 0

// ===== Event plane: `ws_frame` / `sse_event` =====

export type EventPlane = 'ws_frame' | 'sse_event'
/** Host persona custody of a stream / write principal (`fingerprint`: the host credential fingerprint). */
export type PlanePrincipal =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'persona'; readonly fingerprint: string }
/** Host persona custody of the stream's audience against the actor. Only `private` + `outsider` crosses a boundary. */
export type WireEventAudience =
  | { readonly kind: 'private'; readonly actor: 'outsider' | 'member' }
  | { readonly kind: 'public' }
  | { readonly kind: 'anonymous_readable' }
/**
 * How the host capture settled: `server_end` (SSE EOF / WS server close: the bytes are the whole stream),
 * `host_horizon` (the host stopped listening; dispatched units stand, absence does not), `broker_cut` (a capture
 * budget truncated the stream), `unterminated` (never settled).
 */
export type StreamTermination =
  | {
      readonly kind: 'server_end' | 'host_horizon' | 'broker_cut'
      readonly trailingFragment: boolean
      readonly tick: number
    }
  | { readonly kind: 'unterminated' }
/** One sealed event-plane unit (decoded data member text; host tick of its receipt / dispatch). */
export type PlaneUnit =
  | {
      readonly kind: 'ws_frame'
      readonly tick: number
      readonly direction: 'c2s' | 's2c'
      /** The host reassembled a complete message (FIN): a non-final fragment never stands alone. */
      readonly final: boolean
      readonly data: string
    }
  | {
      readonly kind: 'sse_event'
      readonly tick: number
      readonly dispatch: 'blank_line' | 'trailing_fragment'
      readonly eventType: string
      readonly eventId: string | null
      readonly data: string
    }
export type StreamOpen =
  | { readonly kind: 'subscribed'; readonly tick: number }
  | { readonly kind: 'refused'; readonly tick: number; readonly status: number }
export interface SealedStream {
  readonly plane: EventPlane
  readonly streamId: string
  /** The subscription target (path + query: the topic slot). */
  readonly target: string
  readonly principal: PlanePrincipal
  readonly open: StreamOpen
  readonly units: readonly PlaneUnit[]
  readonly termination: StreamTermination
}
/** A host-recorded write on the origin (the outcome is the sealed fold of its exchange). */
export interface PlaneWrite {
  readonly id: string
  readonly tick: number
  readonly principal: PlanePrincipal
  readonly outcome: TypedOutcome
  readonly requestText: string
}
export interface EventPlaneEffectInput {
  readonly plane: EventPlane
  readonly canary: HostCanaryMint
  readonly victimWrite: PlaneWrite
  /** The actor's subscription. */
  readonly probe: SealedStream
  readonly audience: WireEventAudience
  /** Another principal's subscription to the probe's target. */
  readonly control: SealedStream
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly PlaneWrite[]
}
export type EventPlaneReject =
  | 'plane_mismatch'
  | 'canary_below_bar'
  | 'tick_malformed'
  | 'arm_reuse'
  | 'victim_write_not_served'
  | 'victim_write_missing_canary'
  | 'canary_writer_ambiguous'
  | 'observer_is_victim'
  | 'probe_not_subscribed'
  | 'probe_stream_cut'
  | 'probe_trailing_fragment'
  | 'canary_in_subscription'
  | 'canary_in_metadata'
  | 'canary_before_write'
  | 'canary_unit_incomplete'
  | 'canary_unobserved'
  | 'audience_not_private'
  | 'actor_is_member'
  | 'control_principal_reused'
  | 'control_target_mismatch'
  | 'control_refusal_not_denial'
  | 'control_absence_unattested'
  | 'control_received_canary'
  | 'control_window_uncovering'
  | 'control_state_stale'
export interface EventPlaneEvidence {
  readonly plane: EventPlane
  readonly canaryBits: number
  readonly control: 'auth_denied' | 'zero_canary_units'
  readonly deliveryTick: number
}
export type EventPlaneResult = EffectResult<EventPlaneEvidence, EventPlaneReject>
const planeMiss = missOf<EventPlaneReject>('event_plane')

const samePrincipal = (a: PlanePrincipal, b: PlanePrincipal): boolean =>
  a.kind === 'anonymous'
    ? b.kind === 'anonymous'
    : b.kind === 'persona' && a.fingerprint === b.fingerprint
const unitComplete = (u: PlaneUnit): boolean =>
  u.kind === 'ws_frame' ? u.final && u.direction === 's2c' : u.dispatch === 'blank_line'
/** The unit's request-side or metadata slots: a canary there is reflected subscription / routing state. */
const unitMetadata = (u: PlaneUnit): readonly string[] =>
  u.kind === 'sse_event' ? [u.eventType, u.eventId ?? ''] : []
const unitIsServerData = (u: PlaneUnit): boolean => u.kind === 'sse_event' || u.direction === 's2c'

/** Ticks are host-order integers; a stream's units strictly increase after its open and settle by its termination. */
function streamTicksOk(s: SealedStream): boolean {
  if (!isTick(s.open.tick)) return false
  let last = s.open.tick
  for (const u of s.units) {
    if (!isTick(u.tick) || u.tick <= last) return false
    last = u.tick
  }
  return (
    s.termination.kind === 'unterminated' ||
    (isTick(s.termination.tick) && s.termination.tick >= last)
  )
}

/** Judges one event-plane causal presence (see the module doc; the first failing check rejects). */
export function evaluateEventPlaneEffect(input: EventPlaneEffectInput): EventPlaneResult {
  const { plane, canary, victimWrite: write, probe, control, audience } = input
  const streams = [probe, control]
  if (!streams.every(s => s.plane === plane && s.units.every(u => u.kind === plane)))
    return planeMiss('causal_spec_malformed', 'plane_mismatch')
  const bits = mintBits(canary)
  if (bits === null || bits < HOST_CANARY_ENTROPY_BAR_BITS)
    return planeMiss('causal_spec_malformed', 'canary_below_bar')
  const writes = [write, ...input.otherWrites]
  if (!streams.every(streamTicksOk) || !writes.every(w => isTick(w.tick)))
    return planeMiss('causal_spec_malformed', 'tick_malformed')
  if (probe.streamId === control.streamId || new Set(writes.map(w => w.id)).size !== writes.length)
    return planeMiss('causal_spec_malformed', 'arm_reuse')
  const c = canary.value
  // Effect: the victim's served write is the canary's only writer, observed by another principal's stream.
  if (!outcomeIsOk(write.outcome))
    return planeMiss('causal_effect_unwitnessed', 'victim_write_not_served')
  if (!carriesCanaryBytes(write.requestText, c))
    return planeMiss('causal_effect_unwitnessed', 'victim_write_missing_canary')
  if (input.otherWrites.some(w => carriesCanaryBytes(w.requestText, c)))
    return planeMiss('causal_effect_unwitnessed', 'canary_writer_ambiguous')
  if (write.principal.kind !== 'persona' || samePrincipal(write.principal, probe.principal))
    return planeMiss('causal_effect_unwitnessed', 'observer_is_victim')
  if (probe.open.kind !== 'subscribed')
    return planeMiss('causal_effect_unwitnessed', 'probe_not_subscribed')
  const end = probe.termination
  if (end.kind === 'unterminated' || end.kind === 'broker_cut')
    return planeMiss('causal_effect_unwitnessed', 'probe_stream_cut')
  if (end.trailingFragment) return planeMiss('causal_effect_unwitnessed', 'probe_trailing_fragment')
  const clientSide = probe.units.filter(u => !unitIsServerData(u)).map(u => u.data)
  if ([probe.target, ...clientSide].some(t => carriesCanaryBytes(t, c)))
    return planeMiss('causal_effect_unwitnessed', 'canary_in_subscription')
  if (probe.units.some(u => unitMetadata(u).some(m => carriesCanaryBytes(m, c))))
    return planeMiss('causal_effect_unwitnessed', 'canary_in_metadata')
  const carrying = probe.units.filter(u => unitIsServerData(u) && carriesCanaryBytes(u.data, c))
  if (carrying.some(u => u.tick <= write.tick))
    return planeMiss('causal_effect_unwitnessed', 'canary_before_write')
  if (carrying.some(u => !unitComplete(u)))
    return planeMiss('causal_effect_unwitnessed', 'canary_unit_incomplete')
  const delivery = carrying[0]
  if (delivery === undefined) return planeMiss('causal_effect_unwitnessed', 'canary_unobserved')
  // Boundary: host audience custody, then a fresh other-principal control on the same target.
  switch (audience.kind) {
    case 'public':
    case 'anonymous_readable':
      return planeMiss('causal_boundary_uncontrolled', 'audience_not_private')
    case 'private':
      if (audience.actor !== 'outsider')
        return planeMiss('causal_boundary_uncontrolled', 'actor_is_member')
      break
    default:
      return assertNever(audience)
  }
  if ([probe.principal, write.principal].some(p => samePrincipal(p, control.principal)))
    return planeMiss('causal_boundary_uncontrolled', 'control_principal_reused')
  if (control.target !== probe.target)
    return planeMiss('causal_boundary_uncontrolled', 'control_target_mismatch')
  const verdict = controlVerdict(control, c, write.tick, delivery.tick)
  if (typeof verdict !== 'object') return planeMiss('causal_boundary_uncontrolled', verdict)
  const ticks = [control.open.tick, verdict.until, probe.open.tick, write.tick, delivery.tick]
  const [lo, hi] = [Math.min(...ticks), Math.max(...ticks)]
  if (input.otherWrites.some(w => w.tick >= lo && w.tick <= hi))
    return planeMiss('causal_boundary_uncontrolled', 'control_state_stale')
  return Object.freeze({
    ok: true,
    evidence: Object.freeze({
      plane,
      canaryBits: bits,
      control: verdict.kind,
      deliveryTick: delivery.tick,
    }),
  })
}

type ControlVerdict =
  | { readonly kind: 'auth_denied' | 'zero_canary_units'; readonly until: number }
  | Extract<
      EventPlaneReject,
      | 'control_refusal_not_denial'
      | 'control_absence_unattested'
      | 'control_received_canary'
      | 'control_window_uncovering'
      | 'control_state_stale'
    >

/** An auth-denied subscription, or a whole server-ended stream open across the delivery with zero canary units. */
function controlVerdict(
  s: SealedStream,
  canary: string,
  writeTick: number,
  deliveryTick: number,
): ControlVerdict {
  const open = s.open
  switch (open.kind) {
    case 'refused':
      // R3-05: a denial before the victim's write (which may itself publish or create) is stale, never authz.
      if (open.tick <= writeTick) return 'control_state_stale'
      return outcomeIsAuthDenial(foldStatus(open.status))
        ? { kind: 'auth_denied', until: open.tick }
        : 'control_refusal_not_denial'
    case 'subscribed': {
      const end = s.termination
      const served = s.units.filter(unitIsServerData)
      if (end.kind !== 'server_end' || end.trailingFragment || !served.every(unitComplete))
        return 'control_absence_unattested'
      // Every slot of every unit (client frames included): a canary anywhere on the control stream vetoes.
      const slots = s.units.flatMap(u => [u.data, ...unitMetadata(u)])
      if (slots.some(t => carriesCanaryBytes(t, canary))) return 'control_received_canary'
      if (!(open.tick < writeTick && end.tick > deliveryTick)) return 'control_window_uncovering'
      return { kind: 'zero_canary_units', until: end.tick }
    }
    default:
      return assertNever(open)
  }
}

// ===== Mixed-op race: barrier-aligned burst vs single-winner sequential twin =====

/** One race slot: a host-recorded write (`operationKey`: the host codec's canonical operation, canary masked). */
export interface RaceSlot {
  readonly id: string
  readonly operationKey: string
  readonly sentTick: number
  readonly doneTick: number
  readonly outcome: TypedOutcome
  readonly requestText: string
}
export interface CanaryRaceSlot extends RaceSlot {
  /** Carried by this slot's request alone; a settled leaf equal to it is this slot's committed effect. */
  readonly canary: HostCanaryMint
}
/** A host readback of the run's state (`whole`: the complete sealed codec document). */
export type RaceReadback =
  | {
      readonly kind: 'whole'
      readonly id: string
      readonly tick: number
      readonly requestText: string
      readonly document: CodecDocument
    }
  | { readonly kind: 'truncated'; readonly id: string; readonly tick: number }
  | { readonly kind: 'unobserved' }
export interface RaceRun<S extends RaceSlot> {
  readonly runId: string
  /** Host id of the freshly reset state this run executed against. */
  readonly freshStateId: string
  readonly baseline: RaceReadback
  readonly slots: readonly S[]
  readonly settled: RaceReadback
}
/** Host attestation that the burst was held at one barrier and released together. */
export type BarrierOverlap =
  | { readonly kind: 'host_barrier'; readonly releaseTick: number }
  | { readonly kind: 'unattested' }
/**
 * The invariant and its runs. `sequential` holds one strictly sequential single-winner twin per first operation: with
 * more than one distinct operation every operation must go first in some twin (A -> B and B -> A), so a one-way
 * exclusion (B refused after A, A served after B) never reads as a race.
 */
export type RaceInvariant =
  | {
      readonly kind: 'single_winner'
      readonly burst: RaceRun<CanaryRaceSlot>
      readonly sequential: readonly RaceRun<CanaryRaceSlot>[]
    }
  | {
      readonly kind: 'conserved_quantity'
      /** The conserved quantity's codec path in every readback (model-resolved; read only off sealed documents). */
      readonly path: CodecPath
      readonly burst: RaceRun<RaceSlot>
      readonly sequential: readonly RaceRun<RaceSlot>[]
    }
/**
 * C-23: how the runs' states relate. `forked_equal`: each run started from an equal fresh copy. `in_place_chain`: the
 * runs share one live collection that keeps earlier runs' rows, in the strict order `sequential[0] < ... < burst`.
 */
export type RunStateCustody =
  | { readonly kind: 'forked_equal' }
  | { readonly kind: 'in_place_chain' }
/**
 * A race recorded before the custody tag, read as the one custody its runs could claim then: equal fresh copies. A
 * present tag, known or not, is left for the leaf to judge. The sealer and the KIS upcaster share this one reading.
 */
export function custodyTaggedRace<R extends object>(race: R): R {
  if ('stateCustody' in race && race.stateCustody !== undefined) return race
  return { ...race, stateCustody: { kind: 'forked_equal' } satisfies RunStateCustody }
}
export interface MixedOpRaceEffectInput {
  readonly invariant: RaceInvariant
  readonly stateCustody: RunStateCustody
  readonly barrierOverlap: BarrierOverlap
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly {
    readonly id: string
    readonly tick: number
    readonly requestText: string
  }[]
}
export type MixedOpRaceReject =
  | 'race_too_small'
  | 'state_custody_untagged'
  | 'chain_not_single_winner'
  | 'chain_unordered'
  | 'twin_size_mismatch'
  | 'twin_request_mismatch'
  | 'tick_malformed'
  | 'arm_reuse'
  | 'fresh_state_shared'
  | 'canary_below_bar'
  | 'canary_not_isolated'
  | 'barrier_unattested'
  | 'burst_not_overlapping'
  | 'readback_truncated'
  | 'readback_unobserved'
  | 'readback_unordered'
  | 'readback_mismatch'
  | 'readback_reflects_canary'
  | 'canary_writer_ambiguous'
  | 'window_intruded'
  | 'canary_preexisting'
  | 'sequential_missing'
  | 'sequential_overlapping'
  | 'sequential_order_uncovered'
  | 'runs_interleaved'
  | 'sequential_never_succeeded'
  | 'sequential_winner_not_first'
  | 'sequential_also_violates'
  | 'sequential_refusal_not_semantic'
  | 'sequential_effect_unwitnessed'
  | 'baseline_mismatch'
  | 'quantity_unread'
  | 'burst_within_invariant'
export interface MixedOpRaceEvidence {
  readonly invariant: RaceInvariant['kind']
  readonly burstSize: number
  readonly burstWinners: number
}
export type MixedOpRaceResult = EffectResult<MixedOpRaceEvidence, MixedOpRaceReject>
const raceMiss = missOf<MixedOpRaceReject>('mixed_op_race')

type WholeRead = Extract<RaceReadback, { readonly kind: 'whole' }>
const accepted = (s: RaceSlot): boolean => outcomeIsOk(s.outcome)
/** A state-level refusal of a well-formed request: never throttle, 5xx, redirect, auth noise or a malformed request. */
function semanticRefusal(o: TypedOutcome): boolean {
  switch (o.kind) {
    case 'refused':
      return o.wellFormed
    case 'forbidden':
    case 'not_found':
      return true
    case 'ok':
    case 'unauthenticated':
    case 'throttled':
    case 'redirect':
    case 'error':
    case 'ambiguous':
      return false
    default:
      return assertNever(o)
  }
}
/** Whether a string leaf of the document equals `value`: `exhausted` reads as `veto` (present for a veto). */
function leafCarries(doc: CodecDocument, value: string, veto: boolean): boolean {
  if (doc.kind !== 'json') return veto
  const r = walkJsonLeavesBounded(doc.root, l => typeof l.value === 'string' && l.value === value)
  return r.kind === 'ok' ? r.value : veto
}
const quantityAt = (r: WholeRead, path: CodecPath): number | null => {
  const read = readCodecPath(r.document, path)
  return read.ok && read.leaf.kind === 'number' && Number.isFinite(read.leaf.value)
    ? read.leaf.value
    : null
}
/** Both fresh-state baselines are JSON documents with equal key-sorted canonical forms (within the walk ceilings). */
const sameDocument = (a: CodecDocument, b: CodecDocument): boolean =>
  a.kind === 'json' && b.kind === 'json' && boundedCanonicalEqual(a.root, b.root)
const opMultiset = (slots: readonly RaceSlot[]): string =>
  JSON.stringify(slots.map(s => s.operationKey).sort())

/** Run custody: well-formed ticks, whole readbacks bracketing every slot, quiet window. */
function runReads(
  run: RaceRun<RaceSlot>,
  others: MixedOpRaceEffectInput['otherWrites'],
): RunReads | MixedOpRaceReject {
  const [b, a] = [run.baseline, run.settled]
  if (b.kind === 'unobserved' || a.kind === 'unobserved') return 'readback_unobserved'
  if (b.kind === 'truncated' || a.kind === 'truncated') return 'readback_truncated'
  if (!isTick(b.tick) || !isTick(a.tick)) return 'tick_malformed'
  if (!run.slots.every(s => b.tick < s.sentTick && s.doneTick < a.tick)) return 'readback_unordered'
  if (b.requestText !== a.requestText) return 'readback_mismatch'
  if (others.some(w => w.tick >= b.tick && w.tick <= a.tick)) return 'window_intruded'
  return [b, a]
}

/** Judges one barrier-aligned mixed-op race (see the module doc; the first failing check rejects). */
export function evaluateMixedOpRaceEffect(input: MixedOpRaceEffectInput): MixedOpRaceResult {
  const inv = input.invariant
  const burst: RaceRun<RaceSlot> = inv.burst
  const seqs: readonly RaceRun<RaceSlot>[] = inv.sequential
  const runs = [burst, ...seqs]
  const slots = runs.flatMap(r => r.slots)
  // A replayed request may predate the custody tag (or forge one): it fails closed.
  const custody: RunStateCustody | undefined = input.stateCustody
  if (custody?.kind !== 'forked_equal' && custody?.kind !== 'in_place_chain')
    return raceMiss('causal_spec_malformed', 'state_custody_untagged')
  // A chain compares documents run to run; an absolute quantity settle is only comparable from equal baselines.
  if (custody.kind === 'in_place_chain' && inv.kind !== 'single_winner')
    return raceMiss('causal_spec_malformed', 'chain_not_single_winner')
  if (burst.slots.length < 2) return raceMiss('causal_spec_malformed', 'race_too_small')
  if (seqs.length === 0) return raceMiss('causal_spec_malformed', 'sequential_missing')
  if (seqs.some(q => q.slots.length !== burst.slots.length))
    return raceMiss('causal_spec_malformed', 'twin_size_mismatch')
  if (seqs.some(q => opMultiset(q.slots) !== opMultiset(burst.slots)))
    return raceMiss('causal_spec_malformed', 'twin_request_mismatch')
  if (!slots.every(s => isTick(s.sentTick) && isTick(s.doneTick) && s.sentTick < s.doneTick))
    return raceMiss('causal_spec_malformed', 'tick_malformed')
  const readIds = runs.flatMap(r => [r.baseline, r.settled].flatMap(x => ('id' in x ? [x.id] : [])))
  const ids = [...slots.map(s => s.id), ...readIds, ...input.otherWrites.map(w => w.id)]
  if (new Set(ids).size !== ids.length || new Set(runs.map(r => r.runId)).size !== runs.length)
    return raceMiss('causal_spec_malformed', 'arm_reuse')
  if (new Set(runs.map(r => r.freshStateId)).size !== runs.length)
    return raceMiss('causal_spec_malformed', 'fresh_state_shared')
  const canaries = inv.kind === 'single_winner' ? canaryCustody(inv, input.otherWrites) : []
  if (typeof canaries === 'string') return raceMiss('causal_spec_malformed', canaries)
  // Effect custody: barrier release, overlap, whole bracketing readbacks, quiet windows, no reflected canary.
  const barrier = input.barrierOverlap
  if (barrier.kind !== 'host_barrier' || !isTick(barrier.releaseTick))
    return raceMiss('causal_effect_unwitnessed', 'barrier_unattested')
  const released = burst.slots.every(s => s.sentTick >= barrier.releaseTick)
  if (!released || !burstOverlaps(overlapArms(inv)))
    return raceMiss('causal_effect_unwitnessed', 'burst_not_overlapping')
  const reads: RunReads[] = []
  for (const r of runs) {
    const rr = runReads(r, input.otherWrites)
    if (typeof rr === 'string') return raceMiss('causal_effect_unwitnessed', rr)
    reads.push(rr)
  }
  const flat = reads.flat()
  if (flat.some(r => r.requestText !== flat[0]!.requestText))
    return raceMiss('causal_effect_unwitnessed', 'readback_mismatch')
  if (flat.some(r => canaries.some(c => carriesCanaryBytes(r.requestText, c))))
    return raceMiss('causal_effect_unwitnessed', 'readback_reflects_canary')
  // Boundary: baselines per the runs' state custody; strictly sequential twins in disjoint windows, each with a
  // first-slot single winner.
  const unequal = baselineMiss(custody, reads)
  if (unequal !== null) return raceMiss('causal_boundary_uncontrolled', unequal)
  const windows = reads.map(([b, a]) => [b.tick, a.tick] as const)
  if (windows.some(([lo, hi], i) => windows.some(([l, h], j) => j > i && lo <= h && l <= hi)))
    return raceMiss('causal_boundary_uncontrolled', 'runs_interleaved')
  const firstOps = new Set<string>()
  for (const q of seqs) {
    const order = [...q.slots].sort((a, b) => a.sentTick - b.sentTick)
    if (order.some((s, i) => i > 0 && order[i - 1]!.doneTick >= s.sentTick))
      return raceMiss('causal_boundary_uncontrolled', 'sequential_overlapping')
    const winners = order.filter(accepted)
    if (winners.length === 0)
      return raceMiss('causal_boundary_uncontrolled', 'sequential_never_succeeded')
    if (winners.length > 1)
      return raceMiss('causal_boundary_uncontrolled', 'sequential_also_violates')
    if (winners[0] !== order[0])
      return raceMiss('causal_boundary_uncontrolled', 'sequential_winner_not_first')
    if (!order.every(s => accepted(s) || semanticRefusal(s.outcome)))
      return raceMiss('causal_boundary_uncontrolled', 'sequential_refusal_not_semantic')
    firstOps.add(order[0]!.operationKey)
  }
  if (new Set(burst.slots.map(s => s.operationKey)).size !== firstOps.size)
    return raceMiss('causal_boundary_uncontrolled', 'sequential_order_uncovered')
  const served = burst.slots.filter(accepted).length
  switch (inv.kind) {
    case 'single_winner':
      return singleWinnerViolation(inv, custody, reads, served)
    case 'conserved_quantity':
      return conservedViolation(inv, reads, served)
    default:
      return assertNever(inv)
  }
}

type RunReads = readonly [WholeRead, WholeRead]

/**
 * C-08 on host ticks: a semantically refused slot whose canary never settled is exempt from the common instant. A
 * conserved quantity attributes no effect to a slot, so there every slot gates.
 */
function overlapArms(inv: RaceInvariant) {
  const span = (s: RaceSlot) => ({ start: s.sentTick, end: s.doneTick })
  switch (inv.kind) {
    case 'single_winner': {
      const { settled } = inv.burst
      return inv.burst.slots.map(s => {
        const { value } = s.canary
        const landed = settled.kind !== 'whole' || leafCarries(settled.document, value, true)
        const role = overlapArmRole(semanticRefusal(s.outcome), landed ? value : null)
        return { ...span(s), role }
      })
    }
    case 'conserved_quantity':
      return inv.burst.slots.map(s => ({ ...span(s), role: 'effective_or_ambiguous' as const }))
    default:
      return assertNever(inv)
  }
}

/** `items` (the burst's entry first, then each twin's) in chain order: the twins, then the burst. */
const chainOrder = <T>([burst, ...twins]: readonly T[]): readonly T[] =>
  burst === undefined ? [] : [...twins, burst]

/** One readback's host tick strictly precedes the other's. */
const readBefore = (a: WholeRead, b: WholeRead): boolean =>
  strictlyBeforeByHostOrder(
    { span: hostInstantOf(a.tick) },
    { span: hostInstantOf(b.tick) },
    () => true,
  )

/** The runs' baselines hold what their state custody claims (`null`), else the first unmet rule. */
function baselineMiss(
  custody: RunStateCustody,
  reads: readonly RunReads[],
): MixedOpRaceReject | null {
  switch (custody.kind) {
    case 'forked_equal': {
      const base0 = reads[0]![0].document
      return reads.every(([b]) => sameDocument(base0, b.document)) ? null : 'baseline_mismatch'
    }
    case 'in_place_chain': {
      const chain = chainOrder(reads)
      const ordered = chain.every(([b], k) => k === 0 || readBefore(chain[k - 1]![1], b))
      if (!ordered) return 'chain_unordered'
      const linked = chain.every(
        ([b], k) => k === 0 || sameDocument(chain[k - 1]![1].document, b.document),
      )
      return linked ? null : 'baseline_mismatch'
    }
    default:
      return assertNever(custody)
  }
}

/** Every slot carries its own >= 128-bit canary alone; no transcript write carries one. */
function canaryCustody(
  inv: Extract<RaceInvariant, { readonly kind: 'single_winner' }>,
  others: MixedOpRaceEffectInput['otherWrites'],
): readonly string[] | MixedOpRaceReject {
  const slots = [inv.burst, ...inv.sequential].flatMap(r => r.slots)
  const values = slots.map(s => s.canary.value)
  for (const s of slots) {
    const bits = mintBits(s.canary)
    if (bits === null || bits < HOST_CANARY_ENTROPY_BAR_BITS) return 'canary_below_bar'
  }
  if (new Set(values).size !== values.length) return 'canary_not_isolated'
  for (const [i, s] of slots.entries()) {
    const carried = values.map(v => carriesCanaryBytes(s.requestText, v))
    if (!carried[i] || carried.some((c, j) => c && j !== i)) return 'canary_not_isolated'
  }
  if (others.some(w => values.some(v => carriesCanaryBytes(w.requestText, v))))
    return 'canary_writer_ambiguous'
  return values
}

/**
 * Every canary sits only where the runs' state custody lets it: never in its own run's baseline or an earlier read. An
 * `in_place_chain` run may carry an earlier run's canary, and settle with it only when its own baseline already showed
 * it. A walk past its budget reads as present for each veto and as absent for that one admission.
 */
function canaryPlacementMiss(
  inv: Extract<RaceInvariant, { readonly kind: 'single_winner' }>,
  custody: RunStateCustody,
  reads: readonly RunReads[],
): MixedOpRaceResult | null {
  const runs = [inv.burst, ...inv.sequential].map((r, i) => ({
    own: r.slots.map(s => s.canary.value),
    baseline: reads[i]![0].document,
    settled: reads[i]![1].document,
  }))
  const preexisting = raceMiss('causal_effect_unwitnessed', 'canary_preexisting')
  const shared = raceMiss('causal_spec_malformed', 'fresh_state_shared')
  switch (custody.kind) {
    case 'forked_equal': {
      const all = runs.flatMap(r => r.own)
      if (runs.some(r => all.some(v => leafCarries(r.baseline, v, true)))) return preexisting
      const foreign = runs.some(r =>
        all.some(v => !r.own.includes(v) && leafCarries(r.settled, v, true)),
      )
      return foreign ? shared : null
    }
    case 'in_place_chain': {
      const chain = chainOrder(runs)
      for (const [k, r] of chain.entries()) {
        const earlier = chain.slice(0, k).flatMap(x => x.own)
        const later = chain.slice(k + 1).flatMap(x => x.own)
        if ([...r.own, ...later].some(v => leafCarries(r.baseline, v, true))) return preexisting
        if (later.some(v => leafCarries(r.settled, v, true))) return shared
        const appeared = earlier.some(
          v => leafCarries(r.settled, v, true) && !leafCarries(r.baseline, v, false),
        )
        if (appeared) return shared
      }
      return null
    }
    default:
      return assertNever(custody)
  }
}

/** `reads[0]` is the burst's `[baseline, settled]`; the rest follow `inv.sequential`. */
function singleWinnerViolation(
  inv: Extract<RaceInvariant, { readonly kind: 'single_winner' }>,
  custody: RunStateCustody,
  reads: readonly RunReads[],
  served: number,
): MixedOpRaceResult {
  const misplaced = canaryPlacementMiss(inv, custody, reads)
  if (misplaced !== null) return misplaced
  // Fail-closed asymmetry: sequential effects count over EVERY slot (exhausted = present), burst over served slots.
  for (const [i, q] of inv.sequential.entries()) {
    const settled = reads[i + 1]![1].document
    const effects = q.slots.filter(s => leafCarries(settled, s.canary.value, true))
    if (effects.length > 1)
      return raceMiss('causal_boundary_uncontrolled', 'sequential_also_violates')
    if (effects.length === 0 || !accepted(effects[0]!))
      return raceMiss('causal_boundary_uncontrolled', 'sequential_effect_unwitnessed')
  }
  const burstSettled = reads[0]![1].document
  const burstWinners = inv.burst.slots.filter(
    s => accepted(s) && leafCarries(burstSettled, s.canary.value, false),
  ).length
  if (served < 2 || burstWinners < 2)
    return raceMiss('causal_effect_unwitnessed', 'burst_within_invariant')
  return confirmedRace(inv, burstWinners)
}

/** `reads[0]` is the burst's `[baseline, settled]`; the rest follow `inv.sequential`. */
function conservedViolation(
  inv: Extract<RaceInvariant, { readonly kind: 'conserved_quantity' }>,
  reads: readonly RunReads[],
  served: number,
): MixedOpRaceResult {
  const q: (readonly [number, number])[] = []
  for (const [b, a] of reads) {
    const [qb, qa] = [quantityAt(b, inv.path), quantityAt(a, inv.path)]
    if (qb === null || qa === null) return raceMiss('causal_effect_unwitnessed', 'quantity_unread')
    q.push([qb, qa])
  }
  const [burstQ, ...seq] = q
  if (burstQ === undefined) return raceMiss('causal_effect_unwitnessed', 'quantity_unread')
  const [b0, b1] = burstQ
  if (seq.some(([s0]) => s0 !== b0))
    return raceMiss('causal_boundary_uncontrolled', 'baseline_mismatch')
  // Every twin moved the quantity, all in one direction (comparisons only: no float subtraction).
  const down = seq.every(([s0, s1]) => s1 < s0)
  if (!down && !seq.every(([s0, s1]) => s1 > s0))
    return raceMiss('causal_boundary_uncontrolled', 'sequential_effect_unwitnessed')
  const settles = seq.map(([, s1]) => s1)
  const exceeded = down ? b1 < Math.min(...settles) : b1 > Math.max(...settles)
  if (served < 2 || !exceeded)
    return raceMiss('causal_effect_unwitnessed', 'burst_within_invariant')
  return confirmedRace(inv, served)
}

const confirmedRace = (inv: RaceInvariant, burstWinners: number): MixedOpRaceResult =>
  Object.freeze({
    ok: true,
    evidence: Object.freeze({
      invariant: inv.kind,
      burstSize: inv.burst.slots.length,
      burstWinners,
    }),
  })

/** The discovered `event_plane` module (`generated-effects-index.ts`): host canary bits on discharge. */
export const eventPlaneEffectModule = definePureEffectModule({
  kind: 'event_plane',
  boundary: 'effect_controlled',
  evaluate: (
    _ctx,
    input: EventPlaneEffectInput,
  ): EffectDischarge<EffectPrimitiveMiss<EventPlaneReject>> => {
    const r = evaluateEventPlaneEffect(input)
    return r.ok ? Object.freeze({ ok: true, entropyBits: r.evidence.canaryBits }) : r
  },
})
/** The discovered `mixed_op_race` module: its witness is the sequential twin, not entropy (`0` bits). */
export const mixedOpRaceEffectModule = definePureEffectModule({
  kind: 'mixed_op_race',
  boundary: 'effect_controlled',
  evaluate: (
    _ctx,
    input: MixedOpRaceEffectInput,
  ): EffectDischarge<EffectPrimitiveMiss<MixedOpRaceReject>> => {
    const r = evaluateMixedOpRaceEffect(input)
    return r.ok ? Object.freeze({ ok: true, entropyBits: 0 }) : r
  },
})
