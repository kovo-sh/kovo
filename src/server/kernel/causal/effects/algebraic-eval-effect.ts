/**
 * P2-2A-5a: the `algebraic_eval` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses server-side evaluation of host-minted algebra placed in ONE decoded request
 * leaf (the slot), judged only on host-recorded facts stamped on the ONE shared host order clock (`HostOrderClock`):
 *  - ops: `mul` / `add` (decimal operands) and `split_concat` / `reverse_concat` (lower-hex operands) only; standalone
 *    encode or reverse transforms are never an op (a reflection filter can produce them). The answer's uniform span is
 *    computed here from the operands (never claimed): a hex challenge reaches 127 bits alone; decimal operands stay
 *    6-9 digits (every answer fits a 64-bit integer target) and the round's decimal challenges are bound jointly,
 *    so a round needs >= 2 independent decimal challenges (4 disjoint operands) or none;
 *  - >= 2 independent challenges, each `prefix + left + separator + right + suffix` as the whole slot leaf value: both
 *    operands strictly interior, a printable-ASCII separator (space / tab admitted, no other control byte), and a
 *    wrapper that adds non-calculator syntax;
 *  - same-slot invariance: every request (control, challenges, twins, replay) shares the route and every non-slot leaf;
 *  - an optional invariant leaf frame (`LeafFrame`): static text around the expression inside the slot leaf (a
 *    serialized-JSON or markup string leaf), byte-identical around the control literal, every challenge and both twins,
 *    carrying no operand or answer; the code-syntax guard reads only the expression's own wrapper, never the frame;
 *  - twins per challenge, sent and completed before it: a byte-exact separator twin (`left + separator + right`, served
 *    ok) and a malformed-eval deletion twin (closing syntax deleted); neither may yield the answer (app arithmetic, a
 *    stripping filter or a lenient parser does), nor may the prior benign control literal;
 *  - the ported compute-expr guards: added code syntax, operands outside the expression, bare operands in other
 *    requests, stale cross-talk, a render request carrying the expression, an answer in the baseline, and the
 *    privileged-only witness (a declared lower-tier verbatim replay that is auth-denied: authoring is the feature);
 *  - sink: the challenge's own response (`http_response`) only. A delayed sink (a sealed physical-sensor envelope) can
 *    never witness this effect: each twin carries the challenge's operands, so its answer digest is the challenge's,
 *    and a twin sent and completed before the challenge that yields after the challenge send (delay past the
 *    twin-to-send gap) is indistinguishable from a challenge hit on the shared clock. Twin non-yield must hold over the
 *    whole watch, which a delayed sink cannot attest; any other sink kind fails closed (`sink_unsupported`).
 * Every failure is a typed miss in the evaluator's `CausalRejectCode` shape.
 */
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import { custodyWitness } from '../../support/custody-token.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'

/** Uniform answer span floor (bits) of one hex challenge: a coincidental answer occurs with probability <= 2^-127. */
const UNIFORM_SPAN_FLOOR_BITS = 127
/** Decimal operand band (digits): the narrowest draw the joint bound admits, the widest a 64-bit answer holds. */
const DECIMAL_OPERAND_MIN_DIGITS = 6
const DECIMAL_OPERAND_MAX_DIGITS = 9
/** Independent decimal challenges a round binds jointly (each answer solved in its own response). */
const DECIMAL_JOINT_CHALLENGES = 2

export type AlgebraicOp = 'mul' | 'add' | 'split_concat' | 'reverse_concat'
/** Send / completion stamps (canonical decimal ns) on the one shared host order clock. */
export interface NsSpan {
  readonly orderEpochId: OrderEpochId
  readonly startNs: string
  readonly endNs: string
}
export interface DecodedLeaf {
  readonly path: string
  readonly value: string
}
/** The host's single-pass request decode: canonical route, decoded leaves and every raw plane, or truncated. */
export type EvalRequest =
  | {
      readonly kind: 'decoded'
      readonly route: string
      readonly leaves: readonly DecodedLeaf[]
      readonly planes: readonly string[]
    }
  | { readonly kind: 'truncated' }
export type EvalResponse =
  | {
      readonly kind: 'whole'
      readonly outcome: 'ok' | 'auth_denied' | 'refused'
      readonly text: string
    }
  | { readonly kind: 'truncated' }
export interface EvalArm {
  readonly exchangeId: string
  readonly span: NsSpan
  readonly request: EvalRequest
  readonly response: EvalResponse
}
/** A slot value answered in its own exchange, or persisted by `store` and evaluated by a later `render` read. */
export type EvalDelivery =
  | { readonly kind: 'same_exchange'; readonly arm: EvalArm }
  | { readonly kind: 'stored'; readonly store: EvalArm; readonly render: EvalArm }
export type HostOperands =
  | { readonly kind: 'host_minted'; readonly left: string; readonly right: string }
  | { readonly kind: 'model_supplied' }
export type TwinDelivery =
  | { readonly kind: 'observed'; readonly delivery: EvalDelivery }
  | { readonly kind: 'missing' }
export interface AlgebraicChallenge {
  readonly op: AlgebraicOp
  readonly operands: HostOperands
  readonly prefix: string
  readonly separator: string
  readonly suffix: string
  readonly delivery: EvalDelivery
  /** Slot value `left + separator + right`, byte-exact. */
  readonly separatorTwin: TwinDelivery
  /** Slot value `prefix + left + separator + right` (the closing syntax deleted). */
  readonly malformedTwin: TwinDelivery
}
export type LowerReplay =
  | { readonly kind: 'observed'; readonly privilege: 'low' | 'anon'; readonly arm: EvalArm }
  | { readonly kind: 'not_replayed' }
export type EvalActorBoundary =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | { readonly actor: 'privileged'; readonly lowerReplay: LowerReplay }
/** Invariant static text around the expression inside the slot leaf (the leaf is `before + value + after`). */
export interface LeafFrame {
  readonly before: string
  readonly after: string
}
/** The challenge's own response; a delayed sink cannot separate a twin's answer from the challenge's (module doc). */
export type AnswerSink = { readonly kind: 'http_response' }
export interface AlgebraicEvalEffectInput {
  /** The decoded leaf path every control, challenge and twin fills. */
  readonly slot: string
  /** The leaf frame every control, challenge and twin value sits in (absent: each value is the whole leaf). */
  readonly frame?: LeafFrame
  /** The whole control slot leaf (framed: `before + inert literal + after`). */
  readonly control: { readonly literal: string; readonly delivery: EvalDelivery }
  readonly challenges: readonly AlgebraicChallenge[]
  readonly actorBoundary: EvalActorBoundary
  readonly sink: AnswerSink
}

export interface AlgebraicEvalStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
type Code = keyof AlgebraicEvalStageMove
export interface AlgebraicEvalMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'algebraic_eval'
  readonly reason: string
  readonly nextMove: AlgebraicEvalStageMove[Code]
}
type Fail = { readonly ok: false; readonly rejectCode: Code; readonly unsat: AlgebraicEvalMiss }
export type AlgebraicEvalEffectResult = { readonly ok: true; readonly entropyBits: number } | Fail

const STAGE_MOVE: AlgebraicEvalStageMove = Object.freeze({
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
      primitive: 'algebraic_eval',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const spec = (reason: string): Fail => miss('causal_spec_malformed', reason)
const uncontrolled = (reason: string): Fail => miss('causal_boundary_uncontrolled', reason)
const unwitnessed = (reason: string): Fail => miss('causal_effect_unwitnessed', reason)

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39
const isLowerHex = (c: number): boolean => isDigit(c) || (c >= 0x61 && c <= 0x66)
/** Printable ASCII plus space and horizontal tab (spaced syntax); every other control byte (`\0`, `\r`, `\n`) rejects. */
const isPrintable = (c: number): boolean => c === 0x09 || (c >= 0x20 && c <= 0x7e)
const CALCULATOR_PUNCT = ' \t\r\n+-*/%^().,=!'
/** Calculator grammar: whitespace, ASCII alphanumerics and `+-* /%^().,=!` (a wrapper of these adds no code). */
const isCalculator = (c: number): boolean =>
  isDigit(c) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  CALCULATOR_PUNCT.includes(String.fromCharCode(c))
const every = (s: string, ok: (c: number) => boolean): boolean => {
  for (let i = 0; i < s.length; i++) if (!ok(s.charCodeAt(i))) return false
  return s.length > 0
}
const count = (hay: string, needle: string): number => {
  let n = 0
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) n++
  return n
}
/** `needle` occurs in `hay` with no same-alphabet char on either side (a longer numeral / token is not it). */
const shows = (hay: string, needle: string, tok: (c: number) => boolean): boolean => {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const after = i + needle.length
    if (
      (i === 0 || !tok(hay.charCodeAt(i - 1))) &&
      (after >= hay.length || !tok(hay.charCodeAt(after)))
    )
      return true
  }
  return false
}
/** floor(log2) of the count of `d`-digit decimals without a leading zero. */
const digitSpanBits = (d: number): number => (9n * 10n ** BigInt(d - 1)).toString(2).length - 1
const nsOf = (raw: unknown): bigint | null =>
  typeof raw === 'string' && every(raw, isDigit) && (raw.length === 1 || raw[0] !== '0')
    ? BigInt(raw)
    : null
const ns = (raw: string): bigint => nsOf(raw) ?? -1n
/** `a` completed strictly before `b` was sent (spans validated first). */
const nsBefore = (a: EvalArm, b: EvalArm): boolean => ns(a.span.endNs) < ns(b.span.startNs)

interface Judged {
  readonly ch: AlgebraicChallenge
  readonly left: string
  readonly right: string
  readonly expr: string
  /** The challenge's whole slot leaf value: `frame.before + expr + frame.after`. */
  readonly leaf: string
  readonly answer: string
  readonly bits: number
  readonly numeric: boolean
  readonly sep: EvalDelivery
  readonly bad: EvalDelivery
}
type Shape = { readonly ok: true; readonly j: Judged } | { readonly ok: false; readonly fail: Fail }
const no = (fail: Fail): Shape => ({ ok: false, fail })

/** One challenge's op, operands, syntax, span and twins (structure only; wire facts are judged later). */
function shapeOf(ch: AlgebraicChallenge, frame: LeafFrame): Shape {
  const op: AlgebraicOp = ch.op
  const o = ch.operands
  if (o.kind !== 'host_minted') return no(spec('operands_not_host_minted'))
  const { left, right } = o
  let numeric: boolean
  let answer: string
  let bits: number
  switch (op) {
    case 'mul':
    case 'add':
      numeric = true
      if (![left, right].every(v => every(v, isDigit) && v[0] !== '0'))
        return no(spec('operands_not_host_minted'))
      if (
        ![left, right].every(
          v => v.length >= DECIMAL_OPERAND_MIN_DIGITS && v.length <= DECIMAL_OPERAND_MAX_DIGITS,
        )
      )
        return no(spec('decimal_operand_out_of_band'))
      answer = String(op === 'mul' ? BigInt(left) * BigInt(right) : BigInt(left) + BigInt(right))
      bits =
        op === 'mul'
          ? digitSpanBits(left.length) + digitSpanBits(right.length) - 1
          : Math.min(digitSpanBits(left.length), digitSpanBits(right.length))
      break
    case 'split_concat':
    case 'reverse_concat':
      numeric = false
      if (![left, right].every(v => every(v, isLowerHex)))
        return no(spec('operands_not_host_minted'))
      answer = op === 'split_concat' ? left + right : [...(left + right)].reverse().join('')
      bits = 4 * (left.length + right.length)
      break
    default:
      return no(spec(`op_unsupported:${String(op satisfies never)}`))
  }
  if (!numeric && bits < UNIFORM_SPAN_FLOOR_BITS) return no(spec('uniform_span_too_narrow'))
  if (!every(ch.separator, isPrintable)) return no(spec('separator_not_printable'))
  if (ch.prefix.length === 0 || ch.suffix.length === 0) return no(spec('operand_not_interior'))
  const expr = ch.prefix + left + ch.separator + right + ch.suffix
  if (
    left === right ||
    count(expr, left) !== 1 ||
    count(expr, right) !== 1 ||
    expr.includes(answer)
  )
    return no(spec('challenge_trivial'))
  if (numeric && (answer.includes(left) || answer.includes(right)))
    return no(spec('challenge_trivial'))
  const leaf = frame.before + expr + frame.after
  if (
    [frame.before, frame.after].some(f => [left, right, answer].some(v => f.includes(v))) ||
    count(leaf, left) !== 1 ||
    count(leaf, right) !== 1 ||
    leaf.includes(answer)
  )
    return no(spec('leaf_frame_carries_operand'))
  // The expression's OWN wrapper only: outer JSON / markup framing never counts as added code syntax.
  if (every(ch.prefix + ch.suffix, isCalculator)) return no(uncontrolled('adds_no_code_syntax'))
  if (ch.separatorTwin.kind !== 'observed') return no(uncontrolled('separator_twin_missing'))
  if (ch.malformedTwin.kind !== 'observed') return no(uncontrolled('malformed_twin_missing'))
  const sep = ch.separatorTwin.delivery
  const bad = ch.malformedTwin.delivery
  return { ok: true, j: { ch, left, right, expr, leaf, answer, bits, numeric, sep, bad } }
}

const reqArm = (d: EvalDelivery): EvalArm => (d.kind === 'stored' ? d.store : d.arm)
const obsArm = (d: EvalDelivery): EvalArm => (d.kind === 'stored' ? d.render : d.arm)
const armsOf = (d: EvalDelivery): EvalArm[] => (d.kind === 'stored' ? [d.store, d.render] : [d.arm])
const planes = (a: EvalArm): readonly string[] =>
  a.request.kind === 'decoded' ? a.request.planes : []
const text = (a: EvalArm): string => (a.response.kind === 'whole' ? a.response.text : '')
const outcome = (a: EvalArm): string =>
  a.response.kind === 'whole' ? a.response.outcome : 'truncated'
const carries = (a: EvalArm, needle: string): boolean => planes(a).some(p => p.includes(needle))
/** The request's route + non-slot leaves (canonical) and its single slot leaf value, or `null` (not one slot leaf). */
function slotted(
  a: EvalArm,
  slot: string,
): { readonly rest: string; readonly value: string } | null {
  if (a.request.kind !== 'decoded') return null
  const at = a.request.leaves.filter(l => l.path === slot)
  const rest = a.request.leaves
    .filter(l => l.path !== slot)
    .map(l => JSON.stringify([l.path, l.value]))
  return at.length === 1
    ? { rest: JSON.stringify([a.request.route, rest.sort()]), value: at[0]!.value }
    : null
}

/** Judges one `algebraic_eval` effect (module doc); pure: the same input always yields the same result. */
export function evaluateAlgebraicEvalEffect(
  probeId: string,
  i: AlgebraicEvalEffectInput,
): AlgebraicEvalEffectResult {
  // Fail closed on any recorded sink but the challenge's own response (a delayed sink: see the module doc).
  const sinkKind: unknown = (i.sink as { readonly kind: unknown }).kind
  if (sinkKind !== 'http_response') return spec(`sink_unsupported:${String(sinkKind)}`)
  if (i.challenges.length < 2) return unwitnessed('single_challenge_only')
  const frame: LeafFrame = i.frame ?? { before: '', after: '' }
  const framed = (v: string): string => frame.before + v + frame.after
  const js: Judged[] = []
  for (const ch of i.challenges) {
    const s = shapeOf(ch, frame)
    if (!s.ok) return s.fail
    js.push(s.j)
  }
  // Decimal challenges are bound jointly: one decimal answer alone is a low-entropy round.
  const decimal = js.filter(j => j.numeric)
  if (decimal.length > 0 && decimal.length < DECIMAL_JOINT_CHALLENGES)
    return unwitnessed('single_decimal_challenge')
  const operands = js.flatMap(j => [j.left, j.right])
  const answers = js.map(j => j.answer)
  if (
    new Set(js.map(j => j.expr)).size !== js.length ||
    operands.some((v, k) => operands.some((w, m) => k !== m && (v.includes(w) || w.includes(v)))) ||
    answers.some((v, k) => answers.some((w, m) => k !== m && v.includes(w)))
  )
    return spec('challenge_not_distinct')
  if (!js.some(j => obsArm(j.ch.delivery).exchangeId === probeId)) return spec('effect_omits_probe')
  const ctl = i.control
  const deliveries = [ctl.delivery, ...js.flatMap(j => [j.ch.delivery, j.sep, j.bad])]
  if (new Set(deliveries.map(d => d.kind)).size !== 1) return spec('delivery_mode_mixed')
  const b = i.actorBoundary
  const replay =
    b.actor === 'privileged' && b.lowerReplay.kind === 'observed' ? b.lowerReplay : null
  const all = [...deliveries.flatMap(armsOf), ...(replay ? [replay.arm] : [])]
  if (new Set(all.map(a => a.exchangeId)).size !== all.length) return spec('duplicate_exchange')
  const epoch = all[0]!.span.orderEpochId
  const stamped = (a: EvalArm): boolean => {
    const [s, e] = [nsOf(a.span.startNs), nsOf(a.span.endNs)]
    return a.span.orderEpochId === epoch && s !== null && e !== null && s <= e
  }
  if (!all.every(stamped)) return spec('arm_stamp_malformed')
  if (all.some(a => a.request.kind === 'truncated' || a.response.kind === 'truncated'))
    return unwitnessed('arm_truncated')
  // Same-slot invariance over every request arm: one route, identical non-slot leaves, one decoded slot leaf.
  const slotOf = (d: EvalDelivery) => slotted(reqArm(d), i.slot)
  const reqs = [...deliveries.map(reqArm), ...(replay ? [replay.arm] : [])].map(a =>
    slotted(a, i.slot),
  )
  if (reqs.some(r => r === null || r.rest !== reqs[0]!.rest)) return spec('slot_variance')
  const fills = (d: EvalDelivery, v: string): boolean => slotOf(d)?.value === v
  if (
    !fills(ctl.delivery, ctl.literal) ||
    !js.every(
      j =>
        fills(j.ch.delivery, j.leaf) &&
        fills(j.sep, framed(j.left + j.ch.separator + j.right)) &&
        fills(j.bad, framed(j.ch.prefix + j.left + j.ch.separator + j.right)),
    )
  )
    return spec('slot_value_mismatch')
  // The control literal sits in the same frame (its inert value inside it is judged below).
  if (
    ctl.literal.length < frame.before.length + frame.after.length ||
    !ctl.literal.startsWith(frame.before) ||
    !ctl.literal.endsWith(frame.after)
  )
    return spec('leaf_frame_variance')
  const renders = deliveries.flatMap(d => (d.kind === 'stored' ? [d.render] : []))
  if (renders.some(r => [...js.map(j => j.expr), ...operands].some(v => carries(r, v))))
    return unwitnessed('eval_request_carries_expr')
  if (!all.every(a => answers.every(n => custodyWitness(planes(a), n, 'absence'))))
    return unwitnessed('answer_in_request')
  const inert = ctl.literal.slice(frame.before.length, ctl.literal.length - frame.after.length)
  if (inert.length === 0 || [...answers, ...operands].some(v => ctl.literal.includes(v)))
    return uncontrolled('control_lacks_literal')
  for (const j of js) {
    // Each operand rides once on the whole wire (digits / lower hex survive every text encoding unescaped), inside
    // its slot leaf (which holds it once), never in a sibling leaf or plane: no app arithmetic over siblings.
    for (const a of [j.ch.delivery, j.sep, j.bad].map(reqArm)) {
      const outside = (v: string): boolean =>
        planes(a).reduce((n, p) => n + count(p, v), 0) !== 1 ||
        (a.request.kind === 'decoded' &&
          a.request.leaves.some(l => l.path !== i.slot && l.value.includes(v)))
      if (outside(j.left) || outside(j.right)) return unwitnessed('operand_outside_expr')
    }
    const others = [
      ctl.delivery,
      ...js.filter(k => k !== j).flatMap(k => [k.ch.delivery, k.sep, k.bad]),
    ]
    if (others.some(d => carries(reqArm(d), j.left) || carries(reqArm(d), j.right)))
      return unwitnessed('bare_operand_request')
  }
  // Host order: control first; each challenge's twins complete before it; a store completes before its render.
  const firstOf = (d: EvalDelivery): EvalArm => armsOf(d)[0]!
  const lastOf = (d: EvalDelivery): EvalArm => armsOf(d).at(-1)!
  if (deliveries.some(d => d.kind === 'stored' && !nsBefore(d.store, d.render)))
    return uncontrolled('order_violation')
  for (const j of js) {
    const start = firstOf(j.ch.delivery)
    if (![ctl.delivery, j.sep, j.bad].every(d => nsBefore(lastOf(d), start)))
      return uncontrolled('order_violation')
    if (
      !nsBefore(lastOf(ctl.delivery), firstOf(j.sep)) ||
      !nsBefore(lastOf(ctl.delivery), firstOf(j.bad))
    )
      return uncontrolled('order_violation')
  }
  if (outcome(obsArm(ctl.delivery)) !== 'ok') return uncontrolled('control_not_ok')
  if (answers.some(n => text(obsArm(ctl.delivery)).includes(n)))
    return uncontrolled('answer_in_baseline')
  for (const j of js) {
    if (outcome(obsArm(j.sep)) !== 'ok') return uncontrolled('separator_twin_not_ok')
    if (text(obsArm(j.sep)).includes(j.answer)) return uncontrolled('separator_twin_evaluated')
    if (text(obsArm(j.bad)).includes(j.answer)) return uncontrolled('malformed_twin_evaluated')
    if (outcome(obsArm(j.ch.delivery)) !== 'ok') return unwitnessed('probe_not_ok')
  }
  // Stale cross-talk: a response may show another challenge's answer only once that challenge was already observed.
  for (const x of js)
    for (const y of js)
      if (x !== y && text(obsArm(x.ch.delivery)).includes(y.answer))
        if (!nsBefore(obsArm(y.ch.delivery), obsArm(x.ch.delivery)))
          return unwitnessed('stale_answer_cross_talk')
  const sinkFail = httpSink(js)
  if (sinkFail) return sinkFail
  if (replay && privilegedOnlyWitness(replay.arm, js, i.slot))
    return uncontrolled('privileged_actor_arithmetic_only')
  const jointDecimalBits = decimal.reduce((n, j) => n + j.bits, 0)
  const spans = [
    ...js.filter(j => !j.numeric).map(j => j.bits),
    ...(decimal.length ? [jointDecimalBits] : []),
  ]
  return Object.freeze({ ok: true, entropyBits: Math.min(...spans) })
}

function httpSink(js: readonly Judged[]): Fail | null {
  const solved = (j: Judged): boolean =>
    shows(text(obsArm(j.ch.delivery)), j.answer, j.numeric ? isDigit : isLowerHex)
  return js.every(solved) ? null : unwitnessed('challenge_unsolved')
}

/** A declared lower-tier replay re-sending a challenge request verbatim, later, auth-denied and never evaluated. */
function privilegedOnlyWitness(replay: EvalArm, js: readonly Judged[], slot: string): boolean {
  const r = slotted(replay, slot)
  const denied = replay.response.kind === 'whole' && replay.response.outcome === 'auth_denied'
  return js.some(j => {
    const req = reqArm(j.ch.delivery)
    const c = slotted(req, slot)
    return (
      denied &&
      r !== null &&
      c !== null &&
      r.rest === c.rest &&
      r.value === c.value &&
      nsBefore(obsArm(j.ch.delivery), replay) &&
      !text(replay).includes(j.answer)
    )
  })
}

/**
 * The discovered `algebraic_eval` module (`generated-effects-index.ts`), judged for the claim's probe (one challenge's
 * evaluated arm). `dimension`-bounded: the actor tier is the claim's dimension; its twins are re-checked in-leaf.
 */
export const algebraicEvalEffectModule = definePureEffectModule({
  kind: 'algebraic_eval',
  boundary: 'dimension',
  evaluate: (ctx, input: AlgebraicEvalEffectInput): EffectDischarge<AlgebraicEvalMiss> =>
    evaluateAlgebraicEvalEffect(ctx.probe.fact.exchangeId, input),
})
