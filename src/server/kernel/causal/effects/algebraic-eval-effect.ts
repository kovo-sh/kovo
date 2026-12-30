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
 *  - no leaf frame: a non-empty `LeafFrame` (text around the expression inside the slot leaf) fails closed
 *    (`separator_twin_framed`). Framed, the separator twin no longer shows the app's evaluator the bare operator
 *    expression: frame text that the challenge wrapper closes (a string literal, a comment) makes the framed twin
 *    inert to plain app arithmetic while the challenge itself is computed as arithmetic;
 *  - twins per challenge, sent and completed before it: a byte-exact separator twin (`left + separator + right`, served
 *    ok) and a malformed-eval deletion twin (closing syntax deleted); neither may yield the answer (app arithmetic, a
 *    stripping filter or a lenient parser does), nor may the prior benign control literal;
 *  - the ported compute-expr guards: added code syntax, operands outside the expression, bare operands in other
 *    requests, stale cross-talk, a render request carrying the expression, an answer in the baseline, and the
 *    privileged-only witness ({@link privilegedOnlyWitness}: a privileged actor's arithmetic counts only when the
 *    declared lower tier's verbatim replay was served ok, or solved the challenge on the challenge's own outcome
 *    plane, or redirected and its followed render evaluates that store ({@link lowerStoreEvaluates}); any other answer,
 *    or a failed replay, leaves authoring as the privileged feature);
 *  - C-30: a decimal answer is read plain or in one closed digit grouping ({@link NumericMatch}: `1,234,567`), and
 *    SYMMETRICALLY: every veto (a request or control echo, a twin, a baseline, cross-talk) reads the same spellings the
 *    credit does, so a pre-formatted answer the request already carried never confirms;
 *  - outcome plane (M4): the control, both separator twins and both challenges answer on ONE plane of a closed allowlist
 *    ({@link EvalOutcome}): a served body, the body of an exact `404`, or the single non-auth-sink `Location` of an exact
 *    `302` / `303` (same status on every arm). A non-2xx plane also shows the control literal and each separator twin
 *    verbatim: only a plane that reflects the slot inertly can witness that wrapper syntax changed it. Credit reads that
 *    plane alone; every veto reads the body and every recorded `Location`, raw and decoded, on the malformed twin too,
 *    whose own status is free;
 *  - sink: the challenge's own response (`http_response`) only. A delayed sink (a sealed physical-sensor envelope) can
 *    never witness this effect: each twin carries the challenge's operands, so its answer digest is the challenge's,
 *    and a twin sent and completed before the challenge that yields after the challenge send (delay past the
 *    twin-to-send gap) is indistinguishable from a challenge hit on the shared clock. Twin non-yield must hold over the
 *    whole watch, which a delayed sink cannot attest; any other sink kind fails closed (`sink_unsupported`).
 * Every failure is a typed miss in the evaluator's `CausalRejectCode` shape.
 */
import { decodeHtmlCharRefs } from '../../../core/http/html-char-refs.ts'
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import { echoViews } from '../../support/compute-expr-wire.ts'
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
/** The closed outcome allowlist (`evalResponseOutcomeOf`): `auth_denied` and `refused` never witness anything. */
export type EvalOutcome =
  | { readonly kind: 'ok' }
  /** `401` / `403`, a denial read out of an envelope, or a redirect to a login / SSO sink. */
  | { readonly kind: 'auth_denied' }
  | {
      readonly kind: 'redirect_location'
      readonly status: 302 | 303
      readonly rawLocation: string
      readonly decodedLocation: string
    }
  | { readonly kind: 'not_found_body'; readonly status: 404 }
  | { readonly kind: 'refused'; readonly status: number }
export type EvalResponse =
  | {
      readonly kind: 'whole'
      readonly outcome: EvalOutcome
      readonly text: string
      /** Every recorded `Location` value verbatim, whatever the outcome: read by the vetoes, never credited. */
      readonly locations: readonly string[]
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
  /** The replayed store answered a redirect (Post/Redirect/Get), and the same lower persona then read the render. */
  | {
      readonly kind: 'observed_stored'
      readonly privilege: 'low' | 'anon'
      readonly store: EvalArm
      readonly render: EvalArm
    }
  /** A lower persona is declared, but its replay never completed: reachability is unknown, so it fails closed. */
  | { readonly kind: 'replay_failed' }
  /** No lower persona is declared: a single-role run has no tier to compare against. */
  | { readonly kind: 'not_replayed' }
export type EvalActorBoundary =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | { readonly actor: 'privileged'; readonly lowerReplay: LowerReplay }
/** Static text around the expression inside the slot leaf (the leaf is `before + value + after`). */
export interface LeafFrame {
  readonly before: string
  readonly after: string
}
/** The challenge's own response; a delayed sink cannot separate a twin's answer from the challenge's (module doc). */
export type AnswerSink = { readonly kind: 'http_response' }
export interface AlgebraicEvalEffectInput {
  /** The decoded leaf path every control, challenge and twin fills. */
  readonly slot: string
  /** The leaf frame around every slot value (absent: each value is the whole leaf); non-empty fails closed. */
  readonly frame?: LeafFrame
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
/** The closed digit-group separators a locale or a template number format prints. */
type GroupingSeparator = ',' | '.' | "'" | '_' | ' ' | '\u00A0' | '\u202F'
const GROUPING_SEPARATORS: readonly GroupingSeparator[] = [
  ',',
  '.',
  "'",
  '_',
  ' ',
  '\u00A0',
  '\u202F',
]
/** One spelling of a decimal answer: its bare digits, or 1-3 digits then groups of exactly 3 under ONE separator. */
type NumericMatch =
  | { readonly kind: 'plain'; readonly digits: string }
  | {
      readonly kind: 'grouped'
      readonly digits: string
      readonly separator: GroupingSeparator
      readonly matched: string
    }
/** Every spelling of `digits` (a run of at most 3 digits has no grouped one). */
function numericSpellings(digits: string): readonly NumericMatch[] {
  const head = digits.length % 3 || 3
  const groups = [digits.slice(0, head)]
  for (let i = head; i < digits.length; i += 3) groups.push(digits.slice(i, i + 3))
  const plain: NumericMatch = { kind: 'plain', digits }
  if (groups.length === 1) return [plain]
  return [
    plain,
    ...GROUPING_SEPARATORS.map((separator): NumericMatch => ({
      kind: 'grouped',
      digits,
      separator,
      matched: groups.join(separator),
    })),
  ]
}
/** The wire texts one value may be spelled as (a hex answer has only its own). */
const spellingsOf = (value: string, numeric: boolean): readonly string[] =>
  numeric ? numericSpellings(value).map(m => (m.kind === 'plain' ? m.digits : m.matched)) : [value]
/** Veto reading: `text` holds any spelling of the answer, at any boundary. */
const mayShow = (text: string, j: Pick<Judged, 'answer' | 'numeric'>): boolean =>
  spellingsOf(j.answer, j.numeric).some(v => text.includes(v))
/** `matched` stands alone in `hay`: no digit, and no further group of its own separator, on either side. */
function showsGrouped(hay: string, matched: string, separator: GroupingSeparator): boolean {
  const digitAt = (i: number): boolean => isDigit(hay.charCodeAt(i))
  for (let i = hay.indexOf(matched); i >= 0; i = hay.indexOf(matched, i + 1)) {
    const end = i + matched.length
    const before = digitAt(i - 1) || (hay[i - 1] === separator && digitAt(i - 2))
    const after = digitAt(end) || (hay[end] === separator && digitAt(end + 1))
    if (!before && !after) return true
  }
  return false
}
/** Credit reading: the answer stands alone in `hay`, bare or grouped. */
function solvedIn(hay: string, j: Judged): boolean {
  if (!j.numeric) return shows(hay, j.answer, isLowerHex)
  return numericSpellings(j.answer).some(m => {
    switch (m.kind) {
      case 'plain':
        return shows(hay, m.digits, isDigit)
      case 'grouped':
        return showsGrouped(hay, m.matched, m.separator)
      default:
        throw new TypeError(`unhandled numeric match ${String(m satisfies never)}`)
    }
  })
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
  readonly answer: string
  readonly bits: number
  readonly numeric: boolean
  readonly sep: EvalDelivery
  readonly bad: EvalDelivery
}
type Shape = { readonly ok: true; readonly j: Judged } | { readonly ok: false; readonly fail: Fail }
const no = (fail: Fail): Shape => ({ ok: false, fail })

/** One challenge's op, operands, syntax, span and twins (structure only; wire facts are judged later). */
function shapeOf(ch: AlgebraicChallenge): Shape {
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
  if (every(ch.prefix + ch.suffix, isCalculator)) return no(uncontrolled('adds_no_code_syntax'))
  if (ch.separatorTwin.kind !== 'observed') return no(uncontrolled('separator_twin_missing'))
  if (ch.malformedTwin.kind !== 'observed') return no(uncontrolled('malformed_twin_missing'))
  const sep = ch.separatorTwin.delivery
  const bad = ch.malformedTwin.delivery
  return { ok: true, j: { ch, left, right, expr, answer, bits, numeric, sep, bad } }
}

const reqArm = (d: EvalDelivery): EvalArm => (d.kind === 'stored' ? d.store : d.arm)
const obsArm = (d: EvalDelivery): EvalArm => (d.kind === 'stored' ? d.render : d.arm)
const armsOf = (d: EvalDelivery): EvalArm[] => (d.kind === 'stored' ? [d.store, d.render] : [d.arm])
const planes = (a: EvalArm): readonly string[] =>
  a.request.kind === 'decoded' ? a.request.planes : []
/** The response planes an outcome lets a round credit: its body, or its one `Location` raw and percent-decoded. */
function creditPlanes(a: EvalArm): readonly string[] {
  if (a.response.kind !== 'whole') return []
  const o = a.response.outcome
  switch (o.kind) {
    case 'ok':
    case 'not_found_body':
      return [a.response.text]
    case 'redirect_location':
      return [o.rawLocation, o.decodedLocation]
    case 'auth_denied':
    case 'refused':
      return []
    default:
      throw new TypeError(`unhandled eval outcome ${String(o satisfies never)}`)
  }
}
/** The planes the raw-echo veto reads: the body, plus the `Location` a redirect outcome credits. */
export const evalEchoPlanes = (a: EvalArm): readonly string[] =>
  a.response.kind === 'whole' ? [...new Set([a.response.text, ...creditPlanes(a)])] : []
const UTF8_ENCODER = new TextEncoder()
const UTF8_DECODER = new TextDecoder('utf-8', { ignoreBOM: true })
/**
 * `view` with its code units up to `0xFF` read as UTF-8 bytes. A percent decode of {@link echoViews} yields one such unit
 * per escape, and so does a raw header byte; an invalid sequence costs only itself, never the rest of the value.
 */
const utf8Reading = (view: string): string => {
  const bytes = new Uint8Array(view.length * 3)
  let n = 0
  for (const c of view) {
    if (c > '\u00FF') n += UTF8_ENCODER.encodeInto(c, bytes.subarray(n)).written
    else bytes[n++] = c.charCodeAt(0)
  }
  return UTF8_DECODER.decode(bytes.subarray(0, n))
}
/**
 * Every veto reading of one recorded text (a body or a `Location`): a superset of the raw and UTF-8 decoded spellings
 * credit reads. Arms may answer in different encodings (a link, a JSON string, HTML text), so a body is decoded too.
 */
const vetoViews = (text: string): readonly string[] =>
  [...new Set([text, decodeHtmlCharRefs(text, 'text')])]
    .flatMap(echoViews)
    .flatMap(v => [v, utf8Reading(v)])
/** Veto reading of a whole response: a view of its body or of any recorded `Location` holds a spelling of the answer. */
const armMayShow = (a: EvalArm, j: Pick<Judged, 'answer' | 'numeric'>): boolean =>
  [...evalEchoPlanes(a), ...(a.response.kind === 'whole' ? a.response.locations : [])].some(
    p => mayShow(p, j) || vetoViews(p).some(v => mayShow(v, j)),
  )
/** Every reason an arm's outcome plane witnesses nothing, classified totally by the `compute-expr` reject registry. */
export type EvalOutcomeRejectCode =
  | 'auth_denied'
  | 'control_not_ok'
  | 'separator_twin_not_ok'
  | 'outcome_plane_mismatch'
  | 'control_not_echoed'
  | 'separator_twin_not_echoed'
const planeUncontrolled = (code: EvalOutcomeRejectCode): Fail => uncontrolled(code)
/** Why an arm's outcome witnesses nothing (`notOk`: the arm's own code), or `null` for an allowlisted one. */
function outcomeFault<C extends EvalOutcomeRejectCode | 'probe_not_ok'>(
  a: EvalArm,
  notOk: C,
): C | 'auth_denied' | null {
  if (a.response.kind !== 'whole' || a.response.outcome.kind === 'refused') return notOk
  return a.response.outcome.kind === 'auth_denied' ? 'auth_denied' : null
}
/** Same outcome kind and, off the `2xx` plane, the same exact status. */
function samePlane(a: EvalArm, b: EvalArm): boolean {
  if (a.response.kind !== 'whole' || b.response.kind !== 'whole') return false
  const [x, y] = [a.response.outcome, b.response.outcome]
  return (
    x.kind === y.kind && ('status' in x ? x.status : null) === ('status' in y ? y.status : null)
  )
}
/** A non-2xx plane shows the inert slot value verbatim (a `2xx` body needs no echo). */
const inertlyShown = (a: EvalArm, value: string): boolean =>
  (a.response.kind === 'whole' && a.response.outcome.kind === 'ok') ||
  creditPlanes(a).some(p => p.includes(value))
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
  // Framed twins cannot control for app arithmetic (module doc): only the bare expression as the whole leaf does.
  if (i.frame !== undefined && i.frame.before + i.frame.after !== '')
    return uncontrolled('separator_twin_framed')
  const js: Judged[] = []
  for (const ch of i.challenges) {
    const s = shapeOf(ch)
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
  const replay = b.actor === 'privileged' ? lowerDelivery(b.lowerReplay) : null
  const replays = replay ? [replay] : []
  const all = [...deliveries, ...replays].flatMap(armsOf)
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
  const reqs = [...deliveries, ...replays].map(slotOf)
  if (reqs.some(r => r === null || r.rest !== reqs[0]!.rest)) return spec('slot_variance')
  const fills = (d: EvalDelivery, v: string): boolean => slotOf(d)?.value === v
  if (
    !fills(ctl.delivery, ctl.literal) ||
    !js.every(
      j =>
        fills(j.ch.delivery, j.expr) &&
        fills(j.sep, j.left + j.ch.separator + j.right) &&
        fills(j.bad, j.ch.prefix + j.left + j.ch.separator + j.right),
    )
  )
    return spec('slot_value_mismatch')
  const renders = [...deliveries, ...replays].flatMap(d => (d.kind === 'stored' ? [d.render] : []))
  if (renders.some(r => [...js.map(j => j.expr), ...operands].some(v => carries(r, v))))
    return unwitnessed('eval_request_carries_expr')
  const answerTexts = js.flatMap(j => spellingsOf(j.answer, j.numeric))
  if (!all.every(a => answerTexts.every(n => custodyWitness(planes(a), n, 'absence'))))
    return unwitnessed('answer_in_request')
  const operandTexts = js.flatMap(j => [j.left, j.right].flatMap(v => spellingsOf(v, j.numeric)))
  if (
    ctl.literal.length === 0 ||
    [...answerTexts, ...operandTexts].some(v => ctl.literal.includes(v))
  )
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
  const base = obsArm(ctl.delivery)
  const baseFault = outcomeFault(base, 'control_not_ok')
  if (baseFault !== null) return planeUncontrolled(baseFault)
  if (js.some(j => armMayShow(base, j))) return uncontrolled('answer_in_baseline')
  if (!inertlyShown(base, ctl.literal)) return planeUncontrolled('control_not_echoed')
  for (const j of js) {
    const [sep, hit] = [obsArm(j.sep), obsArm(j.ch.delivery)]
    const sepFault = outcomeFault(sep, 'separator_twin_not_ok')
    if (sepFault !== null) return planeUncontrolled(sepFault)
    if (armMayShow(sep, j)) return uncontrolled('separator_twin_evaluated')
    if (armMayShow(obsArm(j.bad), j)) return uncontrolled('malformed_twin_evaluated')
    const hitFault = outcomeFault(hit, 'probe_not_ok')
    if (hitFault !== null) return unwitnessed(hitFault)
    if (!samePlane(base, sep) || !samePlane(base, hit))
      return planeUncontrolled('outcome_plane_mismatch')
    if (!inertlyShown(sep, j.left + j.ch.separator + j.right))
      return planeUncontrolled('separator_twin_not_echoed')
  }
  // Stale cross-talk: a response may show another challenge's answer only once that challenge was already observed.
  for (const x of js)
    for (const y of js)
      if (x !== y && armMayShow(obsArm(x.ch.delivery), y))
        if (!nsBefore(obsArm(y.ch.delivery), obsArm(x.ch.delivery)))
          return unwitnessed('stale_answer_cross_talk')
  const sinkFail = httpSink(js)
  if (sinkFail) return sinkFail
  if (privilegedOnlyWitness(b, js, i.slot)) return uncontrolled('privileged_actor_arithmetic_only')
  const jointDecimalBits = decimal.reduce((n, j) => n + j.bits, 0)
  const spans = [
    ...js.filter(j => !j.numeric).map(j => j.bits),
    ...(decimal.length ? [jointDecimalBits] : []),
  ]
  return Object.freeze({ ok: true, entropyBits: Math.min(...spans) })
}

/** The arm's credited response planes hold the challenge's answer. */
const solves = (a: EvalArm, j: Judged): boolean => creditPlanes(a).some(p => solvedIn(p, j))
function httpSink(js: readonly Judged[]): Fail | null {
  return js.every(j => solves(obsArm(j.ch.delivery), j)) ? null : unwitnessed('challenge_unsolved')
}

/** The arms of an observed lower-tier replay as one delivery; `null` when none reached the wire. */
function lowerDelivery(lower: LowerReplay): EvalDelivery | null {
  switch (lower.kind) {
    case 'observed':
      return { kind: 'same_exchange', arm: lower.arm }
    case 'observed_stored':
      return { kind: 'stored', store: lower.store, render: lower.render }
    case 'replay_failed':
    case 'not_replayed':
      return null
    default:
      throw new TypeError(`unhandled lower replay ${String(lower satisfies never)}`)
  }
}
/** Both arms sent the same request on every raw plane (request line, header lines, body): a selector header counts. */
const sameSealedRequest = (a: EvalArm, b: EvalArm): boolean =>
  JSON.stringify(planes(a)) === JSON.stringify(planes(b))
/**
 * The lower tier's own store is what its followed render shows evaluated. The privileged actor already stored every
 * challenge, so a page may show an answer the lower tier never caused (a bounce to `/home` with a live banner, a public
 * read of the admin's object). Only an earlier challenge `j` that a later one `k` superseded counts, alone on the page:
 * a "latest" page shows `k`, a listing shows both. A re-read of `j`'s own request line counts only when `k`'s render sent
 * `j`'s render request again, i.e. `k` had overwritten `j` there.
 */
function lowerStoreEvaluates(
  lower: Extract<LowerReplay, { readonly kind: 'observed_stored' }>,
  js: readonly Judged[],
  slot: string,
): boolean {
  const { store, render } = lower
  const sent = slotted(store, slot)
  return js.some(j => {
    const d = j.ch.delivery
    if (d.kind !== 'stored' || sent === null) return false
    const own = slotted(d.store, slot)
    const others = js.filter(k => k !== j)
    return (
      own !== null &&
      sent.rest === own.rest &&
      sent.value === own.value &&
      samePlane(d.store, store) &&
      nsBefore(store, render) &&
      samePlane(d.render, render) &&
      solves(render, j) &&
      !others.some(k => armMayShow(render, k)) &&
      others.some(
        ({ ch: { delivery: k } }) =>
          k.kind === 'stored' &&
          nsBefore(d.render, k.store) &&
          nsBefore(k.render, store) &&
          (planes(d.render)[0] !== planes(render)[0] || sameSealedRequest(d.render, k.render)),
      )
    )
  })
}

/**
 * A privileged actor's arithmetic that no lower tier is shown to reach. Reachability is positive: the lower tier's later
 * verbatim replay of a challenge request must be served ok, or solve that challenge on the challenge's own outcome plane
 * (a shared `302` / `404` route evaluates for it too). A replayed store that only redirects says nothing by itself: its
 * followed render must evaluate it ({@link lowerStoreEvaluates}). Any other answer rejects, whatever its status.
 */
function privilegedOnlyWitness(b: EvalActorBoundary, js: readonly Judged[], slot: string): boolean {
  if (b.actor !== 'privileged') return false
  const lower = b.lowerReplay
  switch (lower.kind) {
    case 'not_replayed':
      return false
    case 'replay_failed':
      return true
    case 'observed_stored':
      return !lowerStoreEvaluates(lower, js, slot)
    case 'observed': {
      const { response } = lower.arm
      if (response.kind === 'whole' && response.outcome.kind === 'ok') return false
      const r = slotted(lower.arm, slot)
      return js.some(j => {
        const c = slotted(reqArm(j.ch.delivery), slot)
        return (
          r !== null &&
          c !== null &&
          r.rest === c.rest &&
          r.value === c.value &&
          nsBefore(obsArm(j.ch.delivery), lower.arm) &&
          !(samePlane(obsArm(j.ch.delivery), lower.arm) && solves(lower.arm, j))
        )
      })
    }
    default:
      throw new TypeError(`unhandled lower replay ${String(lower satisfies never)}`)
  }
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
