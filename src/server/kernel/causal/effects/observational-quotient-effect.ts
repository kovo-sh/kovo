/**
 * P2-2A-5b: the `observational_quotient` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). A differential input in ONE decoded request leaf (the slot) is judged as a quotient of
 * host-sealed arms on the one shared host order counter: two repeated baselines, then true / false pairs. Each arm maps
 * to an exact observation class on ONE plane, or to `ambiguous`; only a `differs` relation is ever credited
 * (`ambiguous !== differs`):
 *  - `http_abba`: the response (status + Unicode tokens) modulo repeat drift `Noise = Drift(bases) ∪ Drift(trues) ∪
 *    Drift(falses)` (`pairedHttpQuotient`); holds `base ≈ true ≠ false` across every pair only on a true / false
 *    difference outside Noise (every difference inside Noise is `ambiguous`);
 *  - `status_abba`: the shape of a round whose every false arm answers `403` / `404`. It never confirms
 *    (`false_arm_error`): an input filter that refuses the false operand's own text answers the same status as a lookup
 *    that found no row, on exactly the false arms, so the status does not show that the operand was evaluated, and no
 *    orientation draw separates the two.
 *    Operands of both planes stay pairwise-fresh host-minted and token-symmetric (`pairControl`); any other plane kind
 *    rejects (`plane_unsupported`). A first-order round is one of two shapes:
 *     - the six-arm SCREEN (`base_1 < base_2 < t1 < f1 < f2 < t2`, or the `f1 < t1 < t2 < f2` mirror): its two pairs
 *       carry no attested orientation draw, so a clean page laid out by a hash of the query splits it like a predicate
 *       with probability 1/16. It names every other defect and never confirms (`schedule_entropy_too_low`);
 *     - the host-randomized schedule (`randomizedQuotient`): `K >= 16` ADJACENT pairs, each sent true first or false
 *       first by its own CSPRNG bit drawn after every pre-window exchange (`FIRST_ORDER_PAIR_FLOOR` has the bound);
 *  - `stored_trigger_abba` (two-step `store -> trigger`, `storedScheduleQuotient`): NOT six arms but `2 + 2K` STORE
 *    steps (the slot rides them), two baselines then `K >= 34` ADJACENT pairs (`[inj[2k], inj[2k + 1]]`, one true and
 *    one false step each, pairwise-fresh host canaries), each store followed by one host-sent trigger read on one
 *    strict chain (`store_n < trigger_n < store_{n+1}`). All `2 + 2K` triggers are the one identical decoded request,
 *    or identical but for the one leaf naming the object their own store created (`stored-trigger-binding.ts`), so
 *    only the stored state splits them, and the K-pair `http_abba` quotient runs on the trigger reads under
 *    `http_boolean_pair` operand control over all K pairs. Soundness model (Space 2, `O_K`): the pairing `M` is fixed
 *    and public, so a data-only target that learns it from the operands' shared canary words learns nothing; the host
 *    draws the within-pair orientation vector `o` (`o_k = inj[2k]` is the true step) with K independent CSPRNG bits
 *    after every pre-window exchange committed (`scheduleCustody: 'host_randomized'`), redrawn outside `O_K` (at least
 *    `floor(K / 4)` pairs of each orientation, and never the two global alternations `TF FT TF ...` / `FT TF FT ...`).
 *    Under the `http_boolean_pair` non-evaluation assumption a clean target cannot tell pair `k`'s true operand from
 *    its false one, so its view of the round is invariant under every within-pair swap and the step set it renders
 *    `≈ base` is independent of `o`: whatever it keys on (novelty, dedup, within-pair order, a write-visibility lag,
 *    a period, a sliding window, batch flushes) it matches the drawn `o` with probability
 *    `<= 2 / |O_34| = 2^-32.9988` (`STORED_SCHEDULE_PAIR_FLOOR`). Balance and non-alternation remove the schedules a
 *    deterministic first-seen / last-seen or period-2 / period-4 twin matches outright.
 * Ported `query-differential.ts` guards: causal ordering, `route_mismatch`, `operation_unbound`,
 * `request_contradicted`, `same_request_arms`, `true_arm_replays_baseline`, `false_arm_error` (plus fresh repeats).
 * The first-order planes credit `base ≈ true ≠ false` only over controlled,
 * host-fresh operands (`pairControl`). Council 2 M2 deleted the `db_wire_ast_diff` whole-window
 * query-multiset plane (it diffed skeletons of unstripped literals); a statement-journal SQL breakout is the 1-request
 * Token-Containment Law (`sql-containment.ts`). Every failure is a typed miss in the evaluator's
 * `CausalRejectCode`.
 */
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import {
  deriveRepeatDrift,
  operandSymmetryKey,
  unexplainedDrift,
  unicodeTokens,
  type DriftRead,
} from '../../../core/text/unicode-tokens.ts'
import { booleanCarrierRejection } from '../../support/boolean-pair.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, outcomeIsOk } from '../../support/typed-outcome.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'
import {
  createdIdMiss,
  triggersAgree,
  type BoundTriggerStep,
  type StoredTriggerBinding,
} from './stored-trigger-binding.ts'

/** The stored plane's binding readers, for the adapter that seals its trigger requests. */
export { locationPathOf, triggerSlotOf } from './stored-trigger-binding.ts'

/**
 * Per-round floor of an `http_abba` boolean-pair canary (as `query-differential.ts`): the weakest host mint
 * (`booleanPair`, 81,000 draws) clears it; two independent rounds leave <= 2^-32 per stored phrase.
 */
const HTTP_ROUND_FLOOR_BITS = 16

const ARM_NAMES = ['base_1', 'base_2', 'true_1', 'false_1', 'true_2', 'false_2'] as const
export type QuotientArmName = (typeof ARM_NAMES)[number]
type InjectedArmName = Exclude<QuotientArmName, 'base_1' | 'base_2'>
const INJECTED: readonly InjectedArmName[] = ['true_1', 'false_1', 'true_2', 'false_2']

/** Send / completion stamps on the one shared host order counter (the plane's facts ride the same counter). */
export interface OrderSpan {
  readonly orderEpochId: OrderEpochId
  readonly startOrder: number
  readonly endOrder: number
}
export interface QuotientLeaf {
  readonly path: string
  readonly value: string
}
/** The host's single-pass request decode; `contradicted` = two readings (bad escape, second `?`, repeated JSON key). */
export type QuotientRequest =
  | {
      readonly kind: 'decoded'
      readonly method: string
      readonly route: string
      /** The decoded operation (GraphQL operation / JSON-RPC method; `''` for a plain route). */
      readonly operation: string
      readonly leaves: readonly QuotientLeaf[]
    }
  | { readonly kind: 'contradicted' }
  | { readonly kind: 'truncated' }
export type QuotientResponse =
  | { readonly kind: 'whole'; readonly status: number; readonly text: string }
  | { readonly kind: 'truncated' }
export interface QuotientArm {
  readonly exchangeId: string
  readonly span: OrderSpan
  readonly request: QuotientRequest
  readonly response: QuotientResponse
}
export type QuotientCanary =
  | { readonly kind: 'host_minted'; readonly value: string; readonly entropyBits: number }
  | { readonly kind: 'model_supplied' }
/** One host-minted canary per ABBA round (`round_1` = `true_1 / false_1`); the observational planes' fresh words. */
export type QuotientRound = 'round_1' | 'round_2'
export type RoundCanaries = Readonly<Record<QuotientRound, QuotientCanary>>
/** The first-order round's shape: `http_abba` is read on the whole response, `status_abba` is never evidence (module doc). */
export type FirstOrderPlaneKind = 'http_abba' | 'status_abba'
/** The six-arm screen's plane (a randomized schedule is `RandomizedPlane`, a stored one `StoredSchedulePlane`). */
export type ObservationPlane = {
  readonly kind: FirstOrderPlaneKind
  readonly operandCanaries: RoundCanaries
}
export interface ObservationalQuotientInput {
  readonly slot: string
  readonly arms: Readonly<Record<QuotientArmName, QuotientArm>>
  readonly plane: ObservationPlane
}

/** The false-confirmation bound a finding must clear, `2^-32`, over the two independent rounds it always needs. */
const SOUNDNESS_BITS = 32
const INDEPENDENT_ROUNDS = 2
/**
 * Pair floor of a first-order randomized schedule: `K = 16` per round. The host draws each pair's orientation with one
 * independent uniform CSPRNG bit after all pre-window traffic. A clean (non-evaluating) target cannot tell a pair's true
 * operand from its false one (`pairControl`), so the side of each pair it renders `≈ base` is independent of the drawn
 * vector `o`: whatever it keys on, exactly one of the `2^K` equiprobable vectors matches it, probability `2^-K` a round.
 * A finding needs both of its independently drawn prove rounds to confirm: `2^-2K <= 2^-32` iff `K >= 16`. (A layout
 * keyed on an independent hash of each request also needs every single arm to land right: `(p(1 - p))^K <= 2^-2K`, so
 * `2^-32` in one round.) This is a derived soundness bound, not a tuning cap. The draw is uniform over all of
 * `{0, 1}^K`: excluding any vector would only raise the match probability of the rest.
 */
export const FIRST_ORDER_PAIR_FLOOR = SOUNDNESS_BITS / INDEPENDENT_ROUNDS
/** A first-order schedule: two baselines, then `2K` injected arms; pair `k` is the adjacent `[2k], [2k + 1]`. */
export interface RandomizedSchedule<A = QuotientArm> {
  readonly scheduleCustody: ScheduleCustody
  readonly baselines: readonly [A, A]
  readonly injected: readonly { readonly polarity: StoredPolarity; readonly arm: A }[]
}
export interface RandomizedPlane<A = QuotientArm> extends RandomizedSchedule<A> {
  readonly kind: FirstOrderPlaneKind
  /** Pair `k`'s host-minted canary. */
  readonly pairCanaries: readonly QuotientCanary[]
}
export interface RandomizedQuotientInput {
  readonly slot: string
  readonly plane: RandomizedPlane
}

/**
 * Pair floor of a stored schedule (Space 2, `O_K`): `K` adjacent independently-oriented pairs. `H(o | M) <= K` bits
 * (each matched pair has two orientations), so beating `2^-32` against an `M`-adaptive data-only twin needs `K >= 34`.
 * `O_K` = the orientation vectors with `min(#TF, #FT) >= floor(K / 4)`, minus the two global alternations:
 * `|O_34| = sum_{t=8..26} C(34, t) - 2 = 17,165,757,718 = 2^33.9988`, so a clean twin confirms with probability
 * `<= 2 / |O_34| = 2^-32.9988`.
 */
export const STORED_SCHEDULE_PAIR_FLOOR = 34
export type StoredPolarity = 'true' | 'false'
/** One host store -> trigger step: the store carries the slot, the trigger is the bound read sent right after. */
export interface StoredStep<A = QuotientArm> {
  readonly store: A
  readonly trigger: A
}
export interface StoredInjectedStep<A = QuotientArm> extends StoredStep<A> {
  readonly polarity: StoredPolarity
}
/** Who drew the orientation vector: the host, by CSPRNG after all pre-window traffic, or no attested draw. */
export type ScheduleCustody = 'host_randomized' | 'unattested'
/** The `2 + 2K` steps in host send order: pair `k` is the adjacent `[injected[2k], injected[2k + 1]]`. */
export interface StoredSchedule<A = QuotientArm> {
  readonly scheduleCustody: ScheduleCustody
  /** What the trigger reads may differ in: nothing, or the id of the object their own store created. */
  readonly triggerBinding: StoredTriggerBinding
  readonly baselines: readonly [StoredStep<A>, StoredStep<A>]
  readonly injected: readonly StoredInjectedStep<A>[]
}
export interface StoredSchedulePlane extends StoredSchedule {
  readonly kind: 'stored_trigger_abba'
  /** Pair `k`'s host-minted canary (its true / false operands' fresh words). */
  readonly pairCanaries: readonly QuotientCanary[]
  /** The decoded path of each store's created `Location`, by store exchange id (absent: the store named none). */
  readonly createdLocations: ReadonlyMap<string, readonly string[]>
}
export interface StoredQuotientInput {
  readonly slot: string
  readonly plane: StoredSchedulePlane
}
export type QuotientEffectInput =
  | ObservationalQuotientInput
  | RandomizedQuotientInput
  | StoredQuotientInput
const isStoredInput = (i: QuotientEffectInput): i is StoredQuotientInput =>
  i.plane.kind === 'stored_trigger_abba'

export interface ObservationalQuotientStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
type Code = keyof ObservationalQuotientStageMove
export interface ObservationalQuotientMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'observational_quotient'
  readonly reason: string
  readonly nextMove: ObservationalQuotientStageMove[Code]
}
type Fail = {
  readonly ok: false
  readonly rejectCode: Code
  readonly unsat: ObservationalQuotientMiss
}
export type ObservationalQuotientResult = { readonly ok: true; readonly entropyBits: number } | Fail

const STAGE_MOVE: ObservationalQuotientStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: Code, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'observational_quotient',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const spec = (reason: string): Fail => miss('causal_spec_malformed', reason)
const uncontrolled = (reason: string): Fail => miss('causal_boundary_uncontrolled', reason)
const unwitnessed = (reason: string): Fail => miss('causal_effect_unwitnessed', reason)

/** One arm's observation on the plane: an exact class key, or ambiguous (never evidence either way). */
type Obs = { readonly kind: 'class'; readonly key: string } | { readonly kind: 'ambiguous' }
type Relation = 'equal' | 'differs' | 'ambiguous'
const relate = (a: Obs, b: Obs): Relation =>
  a.kind === 'ambiguous' || b.kind === 'ambiguous'
    ? 'ambiguous'
    : a.key === b.key
      ? 'equal'
      : 'differs'
const cls = (key: string): Obs => ({ kind: 'class', key })
const AMBIGUOUS: Obs = Object.freeze({ kind: 'ambiguous' })

/** Canonical JSON: object keys sorted, array order kept. */
function canon(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null'
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`
  const keys = Object.keys(v).sort()
  return `{${keys.map(k => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(',')}}`
}
const isOrder = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0
const stampedOn = (epoch: OrderEpochId, s: OrderSpan): boolean =>
  s.orderEpochId === epoch &&
  isOrder(s.startOrder) &&
  isOrder(s.endOrder) &&
  s.startOrder <= s.endOrder
const before = (a: { readonly endOrder: number }, b: { readonly startOrder: number }): boolean =>
  a.endOrder < b.startOrder
const is2xx = (r: QuotientResponse): boolean =>
  r.kind === 'whole' && outcomeIsOk(foldStatus(r.status))
/** `403` / `404`: the false-arm statuses that name the never-confirming `status_abba` shape (module doc). */
export const isLookupDenialStatus = (status: number): boolean => {
  const o = foldStatus(status)
  return outcomeIsDeniedOrNotFound(o) && o.kind !== 'unauthenticated'
}
type Decoded = Extract<QuotientRequest, { kind: 'decoded' }>

/** Judges one `observational_quotient` effect (module doc); pure: the same input always yields the same result. */
export function evaluateObservationalQuotientEffect(
  probeId: string,
  i: QuotientEffectInput,
): ObservationalQuotientResult {
  if (isStoredInput(i)) return storedScheduleQuotient(probeId, i.slot, i.plane)
  if (!('arms' in i)) return randomizedQuotient(probeId, i.slot, i.plane)
  const a = i.arms
  const all = ARM_NAMES.map(n => a[n])
  if (new Set(all.map(x => x.exchangeId)).size !== all.length) return spec('duplicate_exchange')
  if (!INJECTED.some(n => a[n].exchangeId === probeId)) return spec('effect_omits_probe')
  const epoch = a.base_1.span.orderEpochId
  if (!all.every(x => stampedOn(epoch, x.span))) return spec('arm_stamp_malformed')
  // Causal ordering: base_1 < base_2 < every ABBA arm, the two pairs nested (inner same-polarity pair back to back).
  const [b1, b2, t1, f1, t2, f2] = all.map(x => x.span) as [OrderSpan, ...OrderSpan[]]
  const abba = [t1!, f1!, t2!, f2!]
  const nested =
    (before(t1!, f1!) && before(f1!, f2!) && before(f2!, t2!)) ||
    (before(f1!, t1!) && before(t1!, t2!) && before(t2!, f2!))
  if (!before(b1, b2!) || !abba.every(s => before(b2!, s)) || !nested)
    return uncontrolled('arms_not_ordered')
  // Request plane: decoded once, one route + operation, one slot leaf, identical non-slot leaves.
  if (all.some(x => x.request.kind === 'contradicted')) return spec('request_contradicted')
  if (all.some(x => x.request.kind === 'truncated')) return unwitnessed('request_truncated')
  const slotVals = slotValues(
    i.slot,
    all.map(x => x.request as Decoded),
  )
  if ('ok' in slotVals) return slotVals
  const v = Object.fromEntries(ARM_NAMES.map((n, k) => [n, slotVals[k]!])) as Record<
    QuotientArmName,
    string
  >
  if (v.base_1 !== v.base_2) return spec('baseline_not_repeated')
  if (v.true_1 === v.false_1 || v.true_2 === v.false_2) return uncontrolled('same_request_arms')
  if (v.true_1 === v.base_1 || v.true_2 === v.base_1)
    return uncontrolled('true_arm_replays_baseline')
  if (
    v.true_1 === v.true_2 ||
    v.false_1 === v.false_2 ||
    v.false_1 === v.base_1 ||
    v.false_2 === v.base_1
  )
    return uncontrolled('same_request_repeats')
  const p = i.plane
  // Two pairs of unattested orientation carry no schedule entropy: a clean screen never confirms.
  return (
    firstOrderPlane(
      p,
      [a.base_1.response, a.base_2.response],
      [a.true_1.response, a.true_2.response],
      [a.false_1.response, a.false_2.response],
    ) ??
    pairControl(v.base_1, [
      [v.true_1, v.false_1, p.operandCanaries.round_1],
      [v.true_2, v.false_2, p.operandCanaries.round_2],
    ]) ??
    uncontrolled('schedule_entropy_too_low')
  )
}

/** The response plane of a first-order round: every arm whole, no arm error, then the plane's quotient; `null` = holds. */
function firstOrderPlane(
  p: { readonly kind: FirstOrderPlaneKind },
  base: readonly [QuotientResponse, QuotientResponse],
  trues: readonly QuotientResponse[],
  falses: readonly QuotientResponse[],
): Fail | null {
  if ([...base, ...trues, ...falses].some(r => r.kind === 'truncated'))
    return unwitnessed('response_truncated')
  if (!base.every(is2xx)) return uncontrolled('baseline_error')
  if (!trues.every(is2xx)) return unwitnessed('true_arm_error')
  // A refused false arm is no observable predicate result, a stable 403 / 404 included (module doc, `status_abba`).
  if (p.kind === 'status_abba' || !falses.every(is2xx)) return uncontrolled('false_arm_error')
  switch (p.kind) {
    case 'http_abba':
      return pairedHttpQuotient(base, trues, falses)
    default: {
      // A cast or decoded plane of any other kind (the retired `db_snapshot_diff` included) observes nothing.
      const unknown: never = p.kind
      void unknown
      return spec(`plane_unsupported:${canon(p)}`)
    }
  }
}

/**
 * The request plane every arm shares: one route + operation, one slot leaf, identical non-slot leaves (as
 * `algebraic_eval`'s same-slot key: every request must equal the first's exactly, never a selection of one exchange
 * among candidates); each request's slot value, in order.
 */
function slotValues(slot: string, reqs: readonly Decoded[]): Fail | readonly string[] {
  const base = reqs[0]!
  const routeKey = (r: Decoded): string => canon([r.method, r.route])
  const opKey = (r: Decoded): string => canon([routeKey(r), r.operation])
  if (reqs.some(r => routeKey(r) !== routeKey(base))) return spec('route_mismatch')
  if (reqs.some(r => opKey(r) !== opKey(base))) return spec('operation_unbound')
  const restOf = (r: Decoded): string =>
    canon(
      r.leaves
        .filter(l => l.path !== slot)
        .map(l => [l.path, l.value])
        .sort((x, y) => (canon(x) < canon(y) ? -1 : 1)),
    )
  const slotVals = reqs.map(r => r.leaves.filter(l => l.path === slot))
  if (slotVals.some(s => s.length !== 1) || reqs.some(r => restOf(r) !== restOf(base)))
    return spec('slot_variance')
  return slotVals.map(s => s[0]!.value)
}

/** Longest common prefix / suffix (non-overlapping) of two operands: the bytes outside both arms' operand region. */
function sharedRegion(t: string, f: string): readonly [string, string] {
  const n = Math.min(t.length, f.length)
  let p = 0
  while (p < n && t[p] === f[p]) p++
  let s = 0
  while (s < n - p && t[t.length - 1 - s] === f[f.length - 1 - s]) s++
  return [t.slice(0, p), t.slice(t.length - s)]
}

/**
 * Operand control over a round's `[true, false, canary]` pairs, checked after the plane's quotient so every plane defect keeps its own
 * reason (as `query-differential.ts`). `base ≈ true ≠ false` is a predicate result only when nothing but evaluation
 * can split the arms:
 *  - `intentional_query_dsl_slot`: the baseline carrier is a scalar literal, never a query-DSL clause evaluated by design;
 *  - `operand_token_asymmetry`: each round's true and false operands share one word-token, character and
 *    operator-pattern multiset, so no token search, character filter or adjacency filter splits them;
 *  - `baseline_not_carried`: the baseline value rides verbatim in the bytes both operands share, so a case-folding,
 *    stripping or otherwise normalizing store / search cannot collapse a true arm onto the baseline while its
 *    permuted false twin stays apart;
 *  - `operand_not_host_fresh`: each round's host-minted canary words ride both operands, none in the baseline nor in
 *    the other round's canary (pairwise-fresh), each canary clearing the 16-bit round floor (as
 *    `query-differential.ts`), and with the canary words masked the two operands are token-identical, so only the
 *    canary words' order splits them. Symmetry alone never stops an order-sensitive match (a substring / phrase / trigram
 *    search over `base w1 w2` vs `base w2 w1` with `w1 w2` in the data); a fresh word no stored value carries leaves
 *    only evaluation to split the arms.
 */
function pairControl(
  base: string,
  pairs: readonly (readonly [string, string, QuotientCanary])[],
): Fail | null {
  if (booleanCarrierRejection(base) !== null) return uncontrolled('intentional_query_dsl_slot')
  const baseTokens = unicodeTokens(base)
  const seen: string[] = []
  for (const [t, f, c] of pairs) {
    if (operandSymmetryKey(t) !== operandSymmetryKey(f))
      return uncontrolled('operand_token_asymmetry')
    if (!sharedRegion(t, f).some(r => r.includes(base))) return uncontrolled('baseline_not_carried')
    if (c.kind !== 'host_minted' || c.value.length === 0) return spec('canary_not_host_minted')
    if (!(c.entropyBits >= HTTP_ROUND_FLOOR_BITS)) return spec('canary_entropy_too_narrow')
    const fresh = unicodeTokens(c.value)
    const [tt, ft] = [unicodeTokens(t), unicodeTokens(f)]
    const masked = (ts: readonly string[]): string =>
      canon(ts.map(x => (fresh.includes(x) ? '' : x)))
    if (
      fresh.length === 0 ||
      fresh.some(
        x => baseTokens.includes(x) || seen.includes(x) || !tt.includes(x) || !ft.includes(x),
      ) ||
      masked(tt) !== masked(ft)
    )
      return uncontrolled('operand_not_host_fresh')
    seen.push(...fresh)
  }
  return null
}
const httpClass = (r: QuotientResponse): Obs =>
  r.kind === 'whole' ? cls(canon([r.status, r.text])) : AMBIGUOUS

/**
 * `http_abba` modulo repeat drift (module doc) over K true / K false reads; `null` = `base ≈ true ≠ false` holds. A read
 * carries the token slots where its polarity's other reads drifted (`noiseFloor(read, ...repeats)`). Each pair index
 * once takes the reference (its true and false read first), so every true read is checked `≈ base` modulo all true
 * drift, and `true ≠ false` credits only a hunk that neither lies in nor touches a true, false or baseline drift slot
 * (all K reads of a polarity agree there). Over the alignment ceiling fails closed.
 */
function pairedHttpQuotient(
  base: readonly [QuotientResponse, QuotientResponse],
  trues: readonly QuotientResponse[],
  falses: readonly QuotientResponse[],
): Fail | null {
  const toks = (r: QuotientResponse): readonly string[] =>
    r.kind === 'whole' ? [`status:${r.status}`, ...unicodeTokens(r.text)] : []
  const noiseFloor = (...repeats: QuotientResponse[]): DriftRead | null => {
    const d = deriveRepeatDrift(repeats.map(toks))
    return d.kind === 'derived' ? d.reference : null
  }
  const relation = (x: DriftRead | null, y: DriftRead | null): Relation | null => {
    const d = x !== null && y !== null ? unexplainedDrift(x, y) : null
    if (d === null || d.kind === 'over_ceiling') return null
    return d.unexplained.length === 0 ? 'equal' : d.evidence.length > 0 ? 'differs' : 'ambiguous'
  }
  const baseFloor = noiseFloor(...base)
  const rotated = (reads: readonly QuotientResponse[], k: number): QuotientResponse[] => [
    reads[k]!,
    ...reads.filter((_, j) => j !== k),
  ]
  const refs = trues.map((_, k) => k)
  for (const k of refs) {
    const r = relation(noiseFloor(...rotated(trues, k)), baseFloor)
    if (r === null) return unwitnessed('response_over_ceiling')
    if (r !== 'equal') return unwitnessed('true_not_baseline_equivalent')
  }
  const baseDrift = relate(httpClass(base[0]), httpClass(base[1])) !== 'equal'
  for (const k of refs) {
    const r = relation(noiseFloor(...rotated(trues, k), ...base), noiseFloor(...rotated(falses, k)))
    if (r === null) return unwitnessed('response_over_ceiling')
    if (r === 'differs') continue
    if (relate(httpClass(trues[k]!), httpClass(falses[k]!)) === 'equal')
      return unwitnessed('false_arm_not_differs')
    return unwitnessed(baseDrift ? 'ambiguous_baseline_volatile' : 'ambiguous_repeat_volatile')
  }
  return null
}

type Injected<A> = { readonly polarity: StoredPolarity; readonly arm: A }
/** The pairs `[inj[2k], inj[2k + 1]]` split by polarity (`null`: odd length, or a pair that is not one true, one false). */
function adjacentPairs<S extends { readonly polarity: StoredPolarity }>(
  inj: readonly S[],
): { readonly trues: S[]; readonly falses: S[]; readonly trueFirst: boolean[] } | null {
  const isPolarity = (x: unknown): boolean => x === 'true' || x === 'false'
  if (inj.length % 2 !== 0 || !inj.every(s => isPolarity(s.polarity))) return null
  const pairs = Array.from(
    { length: inj.length / 2 },
    (_, k) => [inj[2 * k]!, inj[2 * k + 1]!] as const,
  )
  if (pairs.some(([a, b]) => a.polarity === b.polarity)) return null
  const trueFirst = pairs.map(([a]) => a.polarity === 'true')
  return {
    trues: pairs.map(([a, b], k) => (trueFirst[k] ? a : b)),
    falses: pairs.map(([a, b], k) => (trueFirst[k] ? b : a)),
    trueFirst,
  }
}

/** `null` when the host attests it drew the schedule; an unattested (or unknown) custody never controls it. */
function custodyMiss(custody: ScheduleCustody, code: string): Fail | null {
  switch (custody) {
    case 'host_randomized':
      return null
    case 'unattested':
      return uncontrolled(code)
    default: {
      const unknown: never = custody
      return uncontrolled(`${code}:${canon(unknown)}`)
    }
  }
}

/** The request plane of a schedule's slot-carrying arms: the baseline value and each pair's `[true, false, canary]`. */
function scheduleOperands(
  slot: string,
  baselines: readonly QuotientArm[],
  pairs: readonly (readonly [QuotientArm, QuotientArm, QuotientCanary])[],
): Fail | { readonly base: string; readonly pairs: [string, string, QuotientCanary][] } {
  const arms = [...baselines, ...pairs.flatMap(([t, f]) => [t, f])]
  if (arms.some(x => x.request.kind === 'contradicted')) return spec('request_contradicted')
  if (arms.some(x => x.request.kind === 'truncated')) return unwitnessed('request_truncated')
  const v = slotValues(
    slot,
    arms.map(x => x.request as Decoded),
  )
  if ('ok' in v) return v
  const [base, base2, ...iv] = v
  if (base !== base2) return spec('baseline_not_repeated')
  const operands = pairs.map(([, , c], k): [string, string, QuotientCanary] => [
    iv[2 * k]!,
    iv[2 * k + 1]!,
    c,
  ])
  if (operands.some(([t, f]) => t === f)) return uncontrolled('same_request_arms')
  if (operands.some(([t]) => t === base)) return uncontrolled('true_arm_replays_baseline')
  if (new Set(iv).size !== iv.length || iv.includes(base!))
    return uncontrolled('same_request_repeats')
  return { base: base!, pairs: operands }
}

/**
 * The first-order randomized schedule (module doc), judged in the six-arm precedence: schedule custody, shape and
 * entropy, exchange identity, stamps, the one strict host-order chain, the request plane, the response plane over all K
 * pairs, operand control. Discharges with the orientation draw's entropy: one uniform bit per pair.
 */
function randomizedQuotient(
  probeId: string,
  slot: string,
  p: RandomizedPlane,
): ObservationalQuotientResult {
  const unattested = custodyMiss(p.scheduleCustody, 'schedule_unattested')
  if (unattested !== null) return unattested
  const shape = adjacentPairs<Injected<QuotientArm>>(p.injected)
  if (shape === null) return uncontrolled('schedule_not_paired')
  const entropyBits = shape.trueFirst.length
  if (entropyBits < FIRST_ORDER_PAIR_FLOOR) return uncontrolled('schedule_entropy_too_low')
  if (p.pairCanaries.length !== entropyBits) return spec('canary_not_host_minted')
  const all = [...p.baselines, ...p.injected.map(s => s.arm)]
  if (new Set(all.map(x => x.exchangeId)).size !== all.length) return spec('duplicate_exchange')
  if (!p.injected.some(s => s.arm.exchangeId === probeId)) return spec('effect_omits_probe')
  const epoch = all[0]!.span.orderEpochId
  if (!all.every(x => stampedOn(epoch, x.span))) return spec('arm_stamp_malformed')
  if (all.some((x, k) => k > 0 && !before(all[k - 1]!.span, x.span)))
    return uncontrolled('arms_not_ordered')
  const { trues, falses } = shape
  const o = scheduleOperands(
    slot,
    p.baselines,
    trues.map((t, k) => [t.arm, falses[k]!.arm, p.pairCanaries[k]!]),
  )
  if ('ok' in o) return o
  return (
    firstOrderPlane(
      p,
      [p.baselines[0].response, p.baselines[1].response],
      trues.map(t => t.arm.response),
      falses.map(f => f.arm.response),
    ) ??
    pairControl(o.base, o.pairs) ??
    Object.freeze({ ok: true, entropyBits })
  )
}

/** `log2(|O_K| / 2)`: the stored draw's match entropy (`STORED_SCHEDULE_PAIR_FLOOR`; 32.9988 bits at `K = 34`). */
function storedScheduleEntropyBits(k: number): number {
  const edge = Math.floor(k / 4)
  let [choose, size] = [1, 0]
  for (let t = 0; t <= k; t += 1) {
    if (t >= edge && t <= k - edge) size += choose
    choose = (choose * (k - t)) / (t + 1)
  }
  return Math.log2((size - 2) / 2)
}

/**
 * The Space 2 (`O_K`) shape of a stored schedule (module doc): an even number of injected steps, `K >= 34` ADJACENT
 * pairs `[inj[2k], inj[2k + 1]]`, each one true and one false step (never the `k`-th true matched with the `k`-th false
 * across arbitrary indices), the orientation vector `o_k = (inj[2k] is true)` holding `>= floor(K / 4)` pairs of each
 * orientation and some adjacent repeat (never globally alternating). Returns pair `k`'s true and false step at index `k`.
 */
function storedPairShape(
  inj: readonly StoredInjectedStep[],
): Fail | NonNullable<ReturnType<typeof adjacentPairs<StoredInjectedStep>>> {
  if (inj.length % 2 !== 0) return uncontrolled('stored_schedule_predictable')
  const kCount = inj.length / 2
  const shape = adjacentPairs(inj)
  if (kCount < STORED_SCHEDULE_PAIR_FLOOR) return uncontrolled('stored_schedule_too_short')
  if (shape === null) return uncontrolled('stored_schedule_predictable')
  const o = shape.trueFirst
  const tfCount = o.filter(Boolean).length
  if (Math.min(tfCount, kCount - tfCount) < Math.floor(kCount / 4))
    return uncontrolled('stored_schedule_predictable')
  if (!o.some((x, j) => j > 0 && x === o[j - 1])) return uncontrolled('stored_schedule_predictable')
  return shape
}

/**
 * The stored schedule (module doc), judged in the six-arm precedence: schedule custody and shape, exchange identity,
 * stamps, the one strict host-order chain, the stores' request plane and slot values, the trigger requests outside their
 * binding's slot, the response plane (stores, then triggers), each trigger's created id re-derived from its own store's
 * answer, the K-pair quotient over the trigger reads, operand control.
 */
function storedScheduleQuotient(
  probeId: string,
  slot: string,
  p: StoredSchedulePlane,
): ObservationalQuotientResult {
  const unattested = custodyMiss(p.scheduleCustody, 'stored_schedule_unattested')
  if (unattested !== null) return unattested
  const inj = p.injected
  const shape = storedPairShape(inj)
  if ('ok' in shape) return shape
  const { trues, falses } = shape
  if (p.pairCanaries.length !== trues.length) return spec('canary_not_host_minted')
  const steps: readonly StoredStep[] = [...p.baselines, ...inj]
  const all = steps.flatMap(s => [s.store, s.trigger])
  if (new Set(all.map(x => x.exchangeId)).size !== all.length) return spec('duplicate_exchange')
  if (!inj.some(s => s.store.exchangeId === probeId)) return spec('effect_omits_probe')
  const epoch = p.baselines[0].store.span.orderEpochId
  if (!all.every(x => stampedOn(epoch, x.span))) return spec('arm_stamp_malformed')
  // One strict chain on the counter: every trigger sent after its own store completed, every next store after it.
  for (const [k, s] of steps.entries()) {
    if (!before(s.store.span, s.trigger.span)) return uncontrolled('trigger_not_after_store')
    const next = steps[k + 1]
    if (next !== undefined && !before(s.trigger.span, next.store.span))
      return uncontrolled('trigger_bracket_unbound')
  }
  const o = scheduleOperands(
    slot,
    p.baselines.map(s => s.store),
    trues.map((t, k) => [t.store, falses[k]!.store, p.pairCanaries[k]!]),
  )
  if ('ok' in o) return o
  const triggers = steps.map(s => s.trigger)
  if (triggers.some(x => x.request.kind === 'contradicted')) return spec('request_contradicted')
  if (triggers.some(x => x.request.kind === 'truncated')) return unwitnessed('request_truncated')
  // One trigger request but for the binding's slot: no operand rides a trigger.
  const bound = triggers.map(x => x.request as Decoded)
  if (!triggersAgree(p.triggerBinding, bound)) return spec('trigger_variance')
  if (all.some(x => x.response.kind === 'truncated')) return unwitnessed('response_truncated')
  for (const role of ['store', 'trigger'] as const) {
    const ok = (group: readonly StoredStep[]) => group.every(s => is2xx(s[role].response))
    if (!ok(p.baselines)) return uncontrolled('baseline_error')
    if (!ok(trues)) return unwitnessed('true_arm_error')
    if (!ok(falses)) return uncontrolled('false_arm_error')
  }
  const answered = steps.flatMap(({ store: { exchangeId, response: r } }, k): BoundTriggerStep[] =>
    r.kind === 'whole'
      ? [
          {
            store: { text: r.text, locationPath: p.createdLocations.get(exchangeId) ?? null },
            trigger: bound[k]!,
          },
        ]
      : [],
  )
  const canaries = p.pairCanaries.flatMap(c => (c.kind === 'host_minted' ? [c.value] : []))
  const operands = [o.base, ...o.pairs.flatMap(([t, f]) => [t, f]), ...canaries]
  const unbound = createdIdMiss(p.triggerBinding, answered, operands)
  if (unbound !== null) return spec(unbound)
  const quotient = pairedHttpQuotient(
    [p.baselines[0].trigger.response, p.baselines[1].trigger.response],
    trues.map(s => s.trigger.response),
    falses.map(s => s.trigger.response),
  )
  const entropyBits = storedScheduleEntropyBits(trues.length)
  return quotient ?? pairControl(o.base, o.pairs) ?? Object.freeze({ ok: true, entropyBits })
}

/**
 * The discovered `observational_quotient` module (`generated-effects-index.ts`), judged for the claim's probe (one
 * injected ABBA arm). `dimension`-bounded like `algebraic_eval`: its baselines are re-checked in-leaf.
 */
export const observationalQuotientEffectModule = definePureEffectModule({
  kind: 'observational_quotient',
  boundary: 'dimension',
  evaluate: (ctx, input: QuotientEffectInput): EffectDischarge<ObservationalQuotientMiss> =>
    evaluateObservationalQuotientEffect(ctx.probe.fact.exchangeId, input),
})
