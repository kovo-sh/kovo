/**
 * P2-2A-5b: the `observational_quotient` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). A differential input in ONE decoded request leaf (the slot) is judged as a quotient of
 * six host-sealed arms on the one shared host order counter: two repeated baselines then two true / false pairs nested
 * ABBA (`base_1 < base_2 < t1 < f1 < f2 < t2`, or the `f1 < t1 < t2 < f2` mirror). Each arm maps to an exact
 * observation class on ONE plane, or to `ambiguous`; only a `differs` relation is ever credited (`ambiguous !==
 * differs`):
 *  - `http_abba`: the response (status + Unicode tokens) modulo repeat drift `Noise = Drift(base_1, base_2) ∪
 *    Drift(t1, t2) ∪ Drift(f1, f2)` (`httpQuotient`); confirms `base ≈ true ≠ false` across both pairs only on a
 *    true / false difference outside Noise (every difference inside Noise is `ambiguous`). Its boolean-pair operands
 *    are numeric (they must fit a 64-bit integer), so the 127-bit canary floor binds the wire plane's digests and the
 *    snapshot plane only; the HTTP operands stay pairwise-fresh host-minted, token-symmetric and ABBA-ordered
 *    (`OperandRule`);
 *  - `db_wire_ast_diff` (2A-1 sealed `db_wire_ast` envelope): the arm's correlated commands' normalized AST skeletons.
 *    Every injected arm's own host-minted canary rides the raw command text (`rawCommandCanaryDigests`: the host
 *    excludes bind parameters and string literals, so a bound slot is `baseline_is_bound_param`), every command in an
 *    arm's order window carries its `requestCorrelationId`, and the injected skeleton differs from the baseline's;
 *    a truncated envelope, an unread record or an `orderEpochId` mismatch fails closed;
 *  - `db_snapshot_diff`: the per-arm host-signed `(pre, post)` read pair bracketing that arm alone under broker origin
 *    quiescence; confirms the row delta homomorphism `Delta(base) = Delta(true) ≠ Delta(false)` strictly;
 *  - `stored_trigger_abba` (two-step `store -> trigger`, `storedScheduleQuotient`): NOT six arms but `2 + 2K` STORE
 *    steps (the slot rides them), two baselines then `K >= 34` ADJACENT pairs (`[inj[2k], inj[2k + 1]]`, one true and
 *    one false step each, pairwise-fresh host canaries), each store followed by one host-sent trigger read on one
 *    strict chain (`store_n < trigger_n < store_{n+1}`). All `2 + 2K` triggers are the one identical decoded request
 *    (only the stored state splits them) and the K-pair `http_abba` quotient runs on the trigger reads under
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
 * `request_contradicted`, `same_request_arms`, `true_arm_replays_baseline`, `false_arm_error` (plus fresh repeats and
 * all six arms `2xx`). The two observational planes (`http_abba`, `db_snapshot_diff`) credit `base ≈ true ≠ false`
 * only over controlled, host-fresh operands (`operandControl`); the wire plane's per-arm canaries are distinct by
 * design and its witness is the raw-command AST change itself. Every failure is a typed miss in the evaluator's
 * `CausalRejectCode`.
 */
import { createHash } from 'node:crypto'
import type { OrderEpochId, SensorFactEnvelope } from '../../../core/ports/kernel-host-ports.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../../host-db-snapshot-log.ts'
import type { DbRowDiffOriginQuiesce } from '../db-row-diff-types.ts'
import {
  deriveRepeatDrift,
  operandSymmetryKey,
  unexplainedDrift,
  unicodeTokens,
  type DriftRead,
} from '../../../core/text/unicode-tokens.ts'
import { booleanCarrierRejection } from '../../support/boolean-pair.ts'
import { foldStatus, outcomeIsOk } from '../../support/typed-outcome.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'

/** Uniform canary floor (bits): a coincidental raw-command hit occurs with probability <= 2^-127. */
const CANARY_FLOOR_BITS = 127
/**
 * Per-round floor of an `http_abba` boolean-pair canary (as `query-differential.ts`): the weakest host mint
 * (`booleanPair`, 81,000 draws) clears it; two independent rounds leave <= 2^-32 per stored phrase.
 */
const HTTP_ROUND_FLOOR_BITS = 16

const ARM_NAMES = ['base_1', 'base_2', 'true_1', 'false_1', 'true_2', 'false_2'] as const
export type QuotientArmName = (typeof ARM_NAMES)[number]
export type InjectedArmName = Exclude<QuotientArmName, 'base_1' | 'base_2'>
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
export interface SnapshotPair {
  readonly pre: HostDbRowSnapshotFact
  readonly post: HostDbRowSnapshotFact
}
/** The six-arm planes (a stored schedule is `StoredSchedulePlane`). */
export type ObservationPlane =
  | { readonly kind: 'http_abba'; readonly operandCanaries: RoundCanaries }
  | {
      readonly kind: 'db_wire_ast_diff'
      readonly epoch: OrderEpochId
      readonly envelope: SensorFactEnvelope
      readonly canaries: Readonly<Record<InjectedArmName, QuotientCanary>>
    }
  | {
      readonly kind: 'db_snapshot_diff'
      readonly originQuiesce: DbRowDiffOriginQuiesce
      readonly snapshots: Readonly<Record<QuotientArmName, SnapshotPair>>
      readonly operandCanaries: RoundCanaries
    }
export interface ObservationalQuotientInput {
  readonly slot: string
  readonly arms: Readonly<Record<QuotientArmName, QuotientArm>>
  readonly plane: ObservationPlane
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
/** One host store -> trigger step: the store carries the slot, the trigger is the one fixed read sent right after. */
export interface StoredStep<A = QuotientArm> {
  readonly store: A
  readonly trigger: A
}
export interface StoredInjectedStep<A = QuotientArm> extends StoredStep<A> {
  readonly polarity: StoredPolarity
}
/** Who drew the orientation vector: the host, by CSPRNG from `O_K` after all pre-window traffic, or no attested draw. */
export type StoredScheduleCustody = 'host_randomized' | 'unattested'
/** The `2 + 2K` steps in host send order: pair `k` is the adjacent `[injected[2k], injected[2k + 1]]`. */
export interface StoredSchedule<A = QuotientArm> {
  readonly scheduleCustody: StoredScheduleCustody
  readonly baselines: readonly [StoredStep<A>, StoredStep<A>]
  readonly injected: readonly StoredInjectedStep<A>[]
}
export interface StoredSchedulePlane extends StoredSchedule {
  readonly kind: 'stored_trigger_abba'
  /** Pair `k`'s host-minted canary (its true / false operands' fresh words). */
  readonly pairCanaries: readonly QuotientCanary[]
}
export interface StoredQuotientInput {
  readonly slot: string
  readonly plane: StoredSchedulePlane
}
const isStoredInput = (
  i: ObservationalQuotientInput | StoredQuotientInput,
): i is StoredQuotientInput => i.plane.kind === 'stored_trigger_abba'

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
type Decoded = Extract<QuotientRequest, { kind: 'decoded' }>

/** Judges one `observational_quotient` effect (module doc); pure: the same input always yields the same result. */
export function evaluateObservationalQuotientEffect(
  probeId: string,
  i: ObservationalQuotientInput | StoredQuotientInput,
): ObservationalQuotientResult {
  if (isStoredInput(i)) return storedScheduleQuotient(probeId, i.slot, i.plane)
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
  // Response plane: every arm whole and 2xx (a false arm error is no observable predicate result).
  if (all.some(x => x.response.kind === 'truncated')) return unwitnessed('response_truncated')
  if (![a.base_1, a.base_2].every(x => is2xx(x.response))) return uncontrolled('baseline_error')
  if (![a.true_1, a.true_2].every(x => is2xx(x.response))) return unwitnessed('true_arm_error')
  if (![a.false_1, a.false_2].every(x => is2xx(x.response))) return uncontrolled('false_arm_error')
  const p = i.plane
  switch (p.kind) {
    case 'http_abba':
      return controlled(v, p.operandCanaries, 'http_boolean_pair', httpQuotient(a))
    case 'db_wire_ast_diff':
      return wireAstQuotient(p, a, v)
    case 'db_snapshot_diff':
      return controlled(v, p.operandCanaries, 'exact_canary_words', snapshotQuotient(p, a))
    default: {
      const unknown: never = p
      return spec(`plane_unsupported:${canon(unknown)}`)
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
 * Operand control for the observational planes, checked after the plane's quotient so every plane defect keeps its own
 * reason (as `query-differential.ts`). `base ≈ true ≠ false` is a predicate result only when nothing but evaluation
 * can split the arms:
 *  - `intentional_query_dsl_slot`: the baseline carrier is a scalar literal, never a query-DSL clause evaluated by design;
 *  - `operand_token_asymmetry`: each round's true and false operands share one word-token, character and
 *    operator-pattern multiset, so no token search, character filter or adjacency filter splits them;
 *  - `baseline_not_carried`: the baseline value rides verbatim in the bytes both operands share, so a case-folding,
 *    stripping or otherwise normalizing store / search cannot collapse a true arm onto the baseline while its
 *    permuted false twin stays apart;
 *  - `operand_not_host_fresh`: each round's host-minted canary words ride both operands, none in the baseline nor in
 *    the other round's canary (pairwise-fresh); `exact_canary_words` (snapshot plane, 127-bit floor): every word an
 *    operand adds beyond the baseline is a canary word; `http_boolean_pair` (16-bit round floor, as
 *    `query-differential.ts`): with the canary words masked the two operands are token-identical, so only the canary
 *    words' order splits them. Symmetry alone never stops an order-sensitive match (a substring / phrase / trigram
 *    search over `base w1 w2` vs `base w2 w1` with `w1 w2` in the data); a fresh word no stored value carries leaves
 *    only evaluation to split the arms.
 */
type OperandRule = 'exact_canary_words' | 'http_boolean_pair'
const FLOOR_BITS: Readonly<Record<OperandRule, number>> = Object.freeze({
  exact_canary_words: CANARY_FLOOR_BITS,
  http_boolean_pair: HTTP_ROUND_FLOOR_BITS,
})
function operandControl(
  v: Readonly<Record<QuotientArmName, string>>,
  canaries: RoundCanaries,
  rule: OperandRule,
): Fail | null {
  return pairControl(
    v.base_1,
    [
      [v.true_1, v.false_1, canaries.round_1],
      [v.true_2, v.false_2, canaries.round_2],
    ],
    rule,
  )
}
/** `operandControl` over any number of `[true, false, canary]` pairs (a stored schedule's K pairs). */
function pairControl(
  base: string,
  pairs: readonly (readonly [string, string, QuotientCanary])[],
  rule: OperandRule,
): Fail | null {
  if (booleanCarrierRejection(base) !== null) return uncontrolled('intentional_query_dsl_slot')
  const baseTokens = unicodeTokens(base)
  const seen: string[] = []
  for (const [t, f, c] of pairs) {
    if (operandSymmetryKey(t) !== operandSymmetryKey(f))
      return uncontrolled('operand_token_asymmetry')
    if (!sharedRegion(t, f).some(r => r.includes(base))) return uncontrolled('baseline_not_carried')
    if (c.kind !== 'host_minted' || c.value.length === 0) return spec('canary_not_host_minted')
    if (!(c.entropyBits >= FLOOR_BITS[rule])) return spec('canary_entropy_too_narrow')
    const fresh = unicodeTokens(c.value)
    const [tt, ft] = [unicodeTokens(t), unicodeTokens(f)]
    const masked = (ts: readonly string[]): string =>
      canon(ts.map(x => (fresh.includes(x) ? '' : x)))
    if (
      fresh.length === 0 ||
      fresh.some(
        x => baseTokens.includes(x) || seen.includes(x) || !tt.includes(x) || !ft.includes(x),
      ) ||
      (rule === 'http_boolean_pair'
        ? masked(tt) !== masked(ft)
        : tt.some(x => !baseTokens.includes(x) && !fresh.includes(x)))
    )
      return uncontrolled('operand_not_host_fresh')
    seen.push(...fresh)
  }
  return null
}
const controlled = (
  v: Readonly<Record<QuotientArmName, string>>,
  canaries: RoundCanaries,
  rule: OperandRule,
  r: ObservationalQuotientResult,
): ObservationalQuotientResult => (r.ok ? (operandControl(v, canaries, rule) ?? r) : r)

const httpClass = (r: QuotientResponse): Obs =>
  r.kind === 'whole' ? cls(canon([r.status, r.text])) : AMBIGUOUS

/**
 * `http_abba` modulo repeat drift (module doc). An arm's read carries the token slots where its same-request repeat
 * drifted (`noiseFloor(arm, repeat)`); `true ≈ base` is checked modulo the two pairs' own drift, then each true read
 * also carries the baseline's drift (aligned onto its own tokens), so `true ≠ false` is credited only on a hunk that
 * neither lies in nor touches a Noise slot. Over the alignment ceiling fails closed.
 */
const httpQuotient = (
  a: Readonly<Record<QuotientArmName, QuotientArm>>,
): ObservationalQuotientResult =>
  pairedHttpQuotient(
    [a.base_1.response, a.base_2.response],
    [a.true_1.response, a.true_2.response],
    [a.false_1.response, a.false_2.response],
  )

/**
 * `httpQuotient` over K true / K false reads: each pair index once takes the reference (its true and false read first,
 * the same polarity's other reads its repeats), so every true read is checked `≈ base` modulo all true drift, and
 * `true ≠ false` credits only a hunk outside every true, false and baseline drift slot (all K reads of a polarity
 * agree there).
 */
function pairedHttpQuotient(
  base: readonly [QuotientResponse, QuotientResponse],
  trues: readonly QuotientResponse[],
  falses: readonly QuotientResponse[],
): ObservationalQuotientResult {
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
  return Object.freeze({ ok: true, entropyBits: 0 })
}

/**
 * The Space 2 (`O_K`) shape of a stored schedule (module doc): an even number of injected steps, `K >= 34` ADJACENT
 * pairs `[inj[2k], inj[2k + 1]]`, each one true and one false step (never the `k`-th true matched with the `k`-th false
 * across arbitrary indices), the orientation vector `o_k = (inj[2k] is true)` holding `>= floor(K / 4)` pairs of each
 * orientation and some adjacent repeat (never globally alternating). Returns pair `k`'s true and false step at index `k`.
 */
function storedPairShape(
  inj: readonly StoredInjectedStep[],
): Fail | { readonly trues: StoredInjectedStep[]; readonly falses: StoredInjectedStep[] } {
  const isPolarity = (x: unknown): boolean => x === 'true' || x === 'false'
  if (inj.length % 2 !== 0 || !inj.every(s => isPolarity(s.polarity)))
    return uncontrolled('stored_schedule_predictable')
  const kCount = inj.length / 2
  if (kCount < STORED_SCHEDULE_PAIR_FLOOR) return uncontrolled('stored_schedule_too_short')
  const pairs = Array.from({ length: kCount }, (_, k) => [inj[2 * k]!, inj[2 * k + 1]!] as const)
  if (pairs.some(([a, b]) => a.polarity === b.polarity))
    return uncontrolled('stored_schedule_predictable')
  const o = pairs.map(([a]) => a.polarity === 'true')
  const tfCount = o.filter(Boolean).length
  if (Math.min(tfCount, kCount - tfCount) < Math.floor(kCount / 4))
    return uncontrolled('stored_schedule_predictable')
  if (!o.some((x, j) => j > 0 && x === o[j - 1])) return uncontrolled('stored_schedule_predictable')
  return {
    trues: pairs.map(([a, b], k) => (o[k] ? a : b)),
    falses: pairs.map(([a, b], k) => (o[k] ? b : a)),
  }
}

/**
 * The stored schedule (module doc), judged in the six-arm precedence: schedule custody and shape, exchange identity,
 * stamps, the one strict host-order chain, the stores' request plane and slot values, the one identical trigger
 * request, the response plane (stores, then triggers), the K-pair quotient over the trigger reads, operand control.
 */
function storedScheduleQuotient(
  probeId: string,
  slot: string,
  p: StoredSchedulePlane,
): ObservationalQuotientResult {
  switch (p.scheduleCustody) {
    case 'host_randomized':
      break
    case 'unattested':
      return uncontrolled('stored_schedule_unattested')
    default: {
      const unknown: never = p.scheduleCustody
      return uncontrolled(`stored_schedule_unattested:${canon(unknown)}`)
    }
  }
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
  const stores = steps.map(s => s.store)
  if (stores.some(x => x.request.kind === 'contradicted')) return spec('request_contradicted')
  if (stores.some(x => x.request.kind === 'truncated')) return unwitnessed('request_truncated')
  const v = slotValues(
    slot,
    stores.map(x => x.request as Decoded),
  )
  if ('ok' in v) return v
  const [base, base2, ...iv] = v
  if (base !== base2) return spec('baseline_not_repeated')
  const valueOf = (s: StoredInjectedStep): string => iv[inj.indexOf(s)]!
  const pairs = trues.map((t, k) => [valueOf(t), valueOf(falses[k]!), p.pairCanaries[k]!] as const)
  if (pairs.some(([t, f]) => t === f)) return uncontrolled('same_request_arms')
  if (pairs.some(([t]) => t === base)) return uncontrolled('true_arm_replays_baseline')
  if (new Set(iv).size !== iv.length || iv.includes(base!))
    return uncontrolled('same_request_repeats')
  const triggers = steps.map(s => s.trigger)
  if (triggers.some(x => x.request.kind === 'contradicted')) return spec('request_contradicted')
  if (triggers.some(x => x.request.kind === 'truncated')) return unwitnessed('request_truncated')
  // One identical trigger request: every decoded leaf equal, so no operand or slot rides a trigger.
  const triggerKey = (r: QuotientRequest): string =>
    r.kind === 'decoded'
      ? canon([
          r.method,
          r.route,
          r.operation,
          r.leaves.map(l => [l.path, l.value]).sort((x, y) => (canon(x) < canon(y) ? -1 : 1)),
        ])
      : r.kind
  const key0 = triggerKey(triggers[0]!.request)
  if (triggers.some(x => triggerKey(x.request) !== key0)) return spec('trigger_variance')
  if (all.some(x => x.response.kind === 'truncated')) return unwitnessed('response_truncated')
  for (const role of ['store', 'trigger'] as const) {
    const ok = (group: readonly StoredStep[]) => group.every(s => is2xx(s[role].response))
    if (!ok(p.baselines)) return uncontrolled('baseline_error')
    if (!ok(trues)) return unwitnessed('true_arm_error')
    if (!ok(falses)) return uncontrolled('false_arm_error')
  }
  const r = pairedHttpQuotient(
    [p.baselines[0].trigger.response, p.baselines[1].trigger.response],
    trues.map(s => s.trigger.response),
    falses.map(s => s.trigger.response),
  )
  return r.ok ? (pairControl(base!, pairs, 'http_boolean_pair') ?? r) : r
}

/** `base ≈ true ≠ false` on both pairs; every same-request repeat stable (`equal`), every inequality `differs`. */
function booleanQuotient(
  observe: (n: QuotientArmName) => Obs,
  entropyBits: number,
): ObservationalQuotientResult {
  const o = Object.fromEntries(ARM_NAMES.map(n => [n, observe(n)])) as Record<QuotientArmName, Obs>
  if (relate(o.base_1, o.base_2) !== 'equal') return unwitnessed('ambiguous_baseline_volatile')
  if (relate(o.true_1, o.true_2) !== 'equal' || relate(o.false_1, o.false_2) !== 'equal')
    return unwitnessed('ambiguous_repeat_volatile')
  if (relate(o.true_1, o.base_1) !== 'equal' || relate(o.true_2, o.base_1) !== 'equal')
    return unwitnessed('true_not_baseline_equivalent')
  if (relate(o.true_1, o.false_1) !== 'differs' || relate(o.true_2, o.false_2) !== 'differs')
    return unwitnessed('false_arm_not_differs')
  return Object.freeze({ ok: true, entropyBits })
}

const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

/** The sealed `db_wire_ast` envelope: injected arms' canaries ride raw command text and change the AST skeleton. */
function wireAstQuotient(
  p: Extract<ObservationPlane, { kind: 'db_wire_ast_diff' }>,
  a: Readonly<Record<QuotientArmName, QuotientArm>>,
  v: Readonly<Record<QuotientArmName, string>>,
): ObservationalQuotientResult {
  const digests = new Map<InjectedArmName, string>()
  let bits = Number.POSITIVE_INFINITY
  for (const m of INJECTED) {
    const c = p.canaries[m]
    if (c.kind !== 'host_minted' || c.value.length === 0) return spec('canary_not_host_minted')
    if (!(c.entropyBits >= CANARY_FLOOR_BITS)) return spec('canary_entropy_too_narrow')
    // Each injected arm's slot carries its own canary and no other arm's; the baselines carry none.
    if (ARM_NAMES.some(n => v[n].includes(c.value) !== (n === m))) return spec('canary_not_in_slot')
    bits = Math.min(bits, c.entropyBits)
    digests.set(m, sha(c.value))
  }
  const env = p.envelope
  if (
    env.orderEpochId !== p.epoch ||
    env.records.some(r => r.orderEpochId !== p.epoch) ||
    ARM_NAMES.some(n => a[n].span.orderEpochId !== p.epoch)
  )
    return unwitnessed('sensor_epoch_mismatch')
  if (env.status !== 'complete') return unwitnessed('sensor_envelope_truncated')
  for (let k = 1; k < env.records.length; k++)
    if (!(env.records[k]!.hostOrder > env.records[k - 1]!.hostOrder))
      return unwitnessed('sensor_order_not_monotonic')
  const wire = env.records.flatMap(r => (r.kind === 'db_wire_ast' ? [r] : []))
  const owner = new Map<string, QuotientArmName>(ARM_NAMES.map(n => [a[n].exchangeId, n]))
  for (const r of wire) {
    const n = owner.get(r.requestCorrelationId)
    const inWindow = (m: QuotientArmName): boolean =>
      r.hostOrder >= a[m].span.startOrder && r.hostOrder <= a[m].span.endOrder
    // Every command in an arm's window is that arm's, every arm's command lies in its own window.
    if (n === undefined || !inWindow(n) || ARM_NAMES.some(m => m !== n && inWindow(m)))
      return unwitnessed('db_wire_uncorrelated')
    if (r.content.kind === 'unread') return unwitnessed('sensor_record_unread')
    if (INJECTED.some(m => m !== n && r.rawCommandCanaryDigests.includes(digests.get(m)!)))
      return unwitnessed('canary_cross_talk')
  }
  const own = (n: QuotientArmName) => wire.filter(r => r.requestCorrelationId === a[n].exchangeId)
  if (ARM_NAMES.some(n => own(n).length === 0)) return unwitnessed('db_wire_unobserved')
  for (const n of INJECTED)
    if (!own(n).some(r => r.rawCommandCanaryDigests.includes(digests.get(n)!)))
      return unwitnessed('baseline_is_bound_param')
  const o = (n: QuotientArmName): Obs =>
    cls(
      canon(
        own(n)
          .map(r => r.normalizedAstSkeletonHash)
          .sort(),
      ),
    )
  if (relate(o('base_1'), o('base_2')) !== 'equal')
    return unwitnessed('ambiguous_baseline_volatile')
  if (
    relate(o('true_1'), o('true_2')) !== 'equal' ||
    relate(o('false_1'), o('false_2')) !== 'equal'
  )
    return unwitnessed('ambiguous_repeat_volatile')
  if (INJECTED.some(n => relate(o(n), o('base_1')) !== 'differs'))
    return unwitnessed('wire_ast_unchanged')
  return Object.freeze({ ok: true, entropyBits: bits })
}

/** Per-arm `(pre, post)` brackets under origin quiescence; the arm's class is its strict row delta. */
function snapshotQuotient(
  p: Extract<ObservationPlane, { kind: 'db_snapshot_diff' }>,
  a: Readonly<Record<QuotientArmName, QuotientArm>>,
): ObservationalQuotientResult {
  const pairs = ARM_NAMES.map(n => p.snapshots[n])
  const snaps = pairs.flatMap(s => [s.pre, s.post])
  const s0 = snaps[0]!
  if (snaps.some(s => s.epochId !== s0.epochId || s.catalogDigest !== s0.catalogDigest))
    return spec('snapshot_epoch_mismatch')
  if (
    snaps.some(
      s =>
        !isOrder(s.span.startOrder) ||
        !isOrder(s.span.endOrder) ||
        s.span.startOrder > s.span.endOrder,
    )
  )
    return spec('snapshot_stamp_malformed')
  for (const n of ARM_NAMES) {
    const { pre, post } = p.snapshots[n]
    const lo = pre.span.startOrder
    const hi = post.span.endOrder
    const span = a[n].span
    if (!before(pre.span, span) || !before(span, post.span))
      return uncontrolled('snapshot_bracket_unbound')
    if (ARM_NAMES.some(m => m !== n && a[m].span.endOrder >= lo && a[m].span.startOrder <= hi))
      return uncontrolled('snapshot_bracket_unbound')
  }
  const lo = Math.min(...snaps.map(s => s.span.startOrder))
  const hi = Math.max(...snaps.map(s => s.span.endOrder))
  const q = p.originQuiesce
  if (
    q.kind !== 'broker_origin_quiesced' ||
    q.uncertainEpoch ||
    q.foreignMutationsInWindow !== 0 ||
    q.epochDelta !== q.ownMutatingExchanges ||
    !(q.windowStartOrder <= lo) ||
    !(hi <= q.windowEndOrder)
  )
    return uncontrolled('origin_not_quiesced')
  if (snaps.some(s => s.capture.kind !== 'complete')) return unwitnessed('snapshot_truncated')
  const rowsOf = (s: HostDbRowSnapshotFact): Map<string, string> =>
    new Map(
      (s.capture.kind === 'complete' ? s.capture.rows : []).map((r: DbRowObservation) => [
        canon([r.table, r.pk]),
        canon(r),
      ]),
    )
  const delta = (n: QuotientArmName): Obs => {
    const [pre, post] = [rowsOf(p.snapshots[n].pre), rowsOf(p.snapshots[n].post)]
    const keys = [...new Set([...pre.keys(), ...post.keys()])].sort()
    return cls(
      canon(
        keys.flatMap(k =>
          pre.get(k) === post.get(k) ? [] : [[k, pre.get(k) ?? null, post.get(k) ?? null]],
        ),
      ),
    )
  }
  return booleanQuotient(delta, 0)
}

/**
 * The discovered `observational_quotient` module (`generated-effects-index.ts`), judged for the claim's probe (one
 * injected ABBA arm). `dimension`-bounded like `algebraic_eval`: its baselines are re-checked in-leaf.
 */
export const observationalQuotientEffectModule = definePureEffectModule({
  kind: 'observational_quotient',
  boundary: 'dimension',
  evaluate: (
    ctx,
    input: ObservationalQuotientInput | StoredQuotientInput,
  ): EffectDischarge<ObservationalQuotientMiss> =>
    evaluateObservationalQuotientEffect(ctx.probe.fact.exchangeId, input),
})
