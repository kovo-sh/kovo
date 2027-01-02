/**
 * P2-2D-4a1 prereq: the `algebraic_eval` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It settles one host-sealed expression-evaluation round on the `algebraic_eval` effect
 * (`../effects/algebraic-eval-effect.ts`): the round is a ledger of sealed arms (`EvalArm`: `NsSpan` on one
 * `OrderEpochId`, the host's single-pass `EvalRequest` decode, the whole-or-truncated `EvalResponse`) plus cited
 * deliveries (`same_exchange | stored`) for the benign control, every challenge and BOTH per-challenge twins (the
 * byte-exact separator twin and the malformed-eval deletion twin; a twin the host never recorded is `missing`).
 *
 * The adapter only resolves citations and seals the ledger clock; every evaluation rule is the effect's. It adds:
 *  - citation custody: every cited exchange id resolves to exactly one ledger arm (`arm_uncited`, `ledger_duplicate`);
 *  - clock custody: every ledger span sits on one epoch, is canonical decimal with `start < end`, and no reading
 *    repeats (one strictly monotonic host clock never returns a reading twice: `span_not_monotonic`);
 *  - the operand-echo veto ({@link showsBothOperands}): a challenge response that shows both host-minted operands beside
 *    the answer is a calculator's layout, never an evaluation witness (`raw_expression_echoed`). It reads the numbers,
 *    not the sent spelling, anywhere in the body or a recorded `Location`: an app may trim, space or unwrap the formula.
 * {@link evalResponseOutcomeOf} is the one fold from a recorded response to the effect's closed outcome allowlist.
 */
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import { decodeHtmlCharRefs } from '../../../core/http/html-char-refs.ts'
import { authDenialOf, methodRewritingRedirectStatus } from '../../../protocol/wire-outcome.ts'
import { echoViews } from '../../support/compute-expr-wire.ts'
import { foldOutcome, outcomeIsOk, type OutcomeExchange } from '../../support/typed-outcome.ts'
import { decodeComponentOrNull, wireHeaderValues } from '../../wire-leaves.ts'
import {
  evalEchoPlanes,
  evaluateAlgebraicEvalEffect,
  type AlgebraicChallenge,
  type AlgebraicEvalEffectInput,
  type AlgebraicEvalEffectResult,
  type AlgebraicOp,
  type EvalActorBoundary,
  type EvalArm,
  type EvalDelivery,
  type EvalOutcome,
  type HostOperands,
  type LeafFrame,
  type TwinDelivery,
} from '../effects/algebraic-eval-effect.ts'

/**
 * The one `Location` a redirect names, raw and percent-decoded. `null`: absent, repeated (as separate values or folded
 * into one `a, b` line, whose space no URI reference holds) or carrying a malformed escape.
 */
function singleLocationOf(
  locations: readonly string[],
): { readonly raw: string; readonly decoded: string } | null {
  const raw = locations.length === 1 ? locations[0]!.trim() : ''
  if (raw === '' || raw.includes(', ')) return null
  const decoded = decodeComponentOrNull(raw)
  return decoded === null ? null : { raw, decoded }
}

/**
 * Folds one recorded response into the effect's closed outcome allowlist, beside every `Location` it recorded. A login /
 * SSO redirect is an auth denial; any status or redirect shape off the allowlist is `refused`.
 */
export function evalResponseOutcomeOf(ex: OutcomeExchange): {
  readonly outcome: EvalOutcome
  readonly locations: readonly string[]
} {
  const locations = wireHeaderValues(ex.responseHeaders).values.get('location') ?? []
  const o = foldOutcome(ex)
  const sealed = (outcome: EvalOutcome) => ({ outcome, locations })
  if (outcomeIsOk(o)) return sealed({ kind: 'ok' })
  if (authDenialOf(o).kind === 'denied') return sealed({ kind: 'auth_denied' })
  // A wire `not_found` that is not `gone` is exactly a 404 (a 2xx envelope reading has source `envelope`).
  if (o.kind === 'not_found' && !o.gone && o.source === 'wire')
    return sealed({ kind: 'not_found_body', status: 404 })
  const status = methodRewritingRedirectStatus(o)
  if (status !== null) {
    const at = singleLocationOf(locations)
    if (at !== null)
      return sealed({
        kind: 'redirect_location',
        status,
        rawLocation: at.raw,
        decodedLocation: at.decoded,
      })
  }
  return sealed({ kind: 'refused', status: o.status ?? 0 })
}

/** A host exchange id of the round's sealed ledger (the adapter resolves it to the arm the host sealed). */
type ArmId = string

export type CitedEvalDelivery =
  | { readonly kind: 'same_exchange'; readonly arm: ArmId }
  | { readonly kind: 'stored'; readonly store: ArmId; readonly render: ArmId }
export type CitedTwin =
  | { readonly kind: 'observed'; readonly delivery: CitedEvalDelivery }
  | { readonly kind: 'missing' }
export interface CitedAlgebraicChallenge {
  readonly op: AlgebraicOp
  readonly operands: HostOperands
  readonly prefix: string
  readonly separator: string
  readonly suffix: string
  readonly delivery: CitedEvalDelivery
  readonly separatorTwin: CitedTwin
  readonly malformedTwin: CitedTwin
}
export type CitedActorBoundary =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | {
      readonly actor: 'privileged'
      readonly lowerReplay:
        | { readonly kind: 'observed'; readonly privilege: 'low' | 'anon'; readonly arm: ArmId }
        | {
            readonly kind: 'observed_stored'
            readonly privilege: 'low' | 'anon'
            /** The fresh challenge only this store carries, in challenge A's syntax. */
            readonly operands: HostOperands
            readonly store: ArmId
            readonly renders: readonly ArmId[]
          }
        | { readonly kind: 'replay_failed' }
        | { readonly kind: 'not_replayed' }
    }
/** One host-sealed expression-evaluation round. */
export interface AlgebraicEvalRound {
  /** Every sealed arm the round cites, each exchange id once. */
  readonly ledger: readonly EvalArm[]
  /** The claim's probe: one challenge's evaluated arm. */
  readonly probe: ArmId
  /** The decoded leaf path every control, challenge and twin fills. */
  readonly slot: string
  /** The invariant leaf frame around every slot value (absent: each value is the whole leaf); the effect judges it. */
  readonly frame?: LeafFrame
  readonly control: { readonly literal: string; readonly delivery: CitedEvalDelivery }
  readonly challenges: readonly CitedAlgebraicChallenge[]
  readonly actorBoundary: CitedActorBoundary
}

type Fail = Extract<AlgebraicEvalEffectResult, { readonly ok: false }>
type Code = Fail['rejectCode']
const fail = (rejectCode: Code, reason: string, nextMove: Fail['unsat']['nextMove']): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'algebraic_eval',
      reason,
      nextMove,
    }),
  })
const spec = (reason: string): Fail => fail('causal_spec_malformed', reason, 'cite_projected_arms')

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39
const canonicalNs = (raw: string): bigint | null => {
  if (raw.length === 0 || (raw.length > 1 && raw[0] === '0')) return null
  for (let i = 0; i < raw.length; i++) if (!isDigit(raw.charCodeAt(i))) return null
  return BigInt(raw)
}

/** One epoch, canonical `start < end`, and no reading twice across the whole ledger. */
function clockFault(ledger: readonly EvalArm[]): string | null {
  const epoch: OrderEpochId | undefined = ledger[0]?.span.orderEpochId
  const seen = new Set<bigint>()
  for (const a of ledger) {
    if (a.span.orderEpochId !== epoch) return 'span_epoch_mixed'
    const [s, e] = [canonicalNs(a.span.startNs), canonicalNs(a.span.endNs)]
    if (s === null || e === null || s >= e || seen.has(s) || seen.has(e))
      return 'span_not_monotonic'
    seen.add(s)
    seen.add(e)
  }
  return null
}

/** The answer the effect computes for a host-minted challenge (`null`: the effect rejects the shape itself). */
function answerOf(ch: AlgebraicChallenge): string | null {
  const o = ch.operands
  if (o.kind !== 'host_minted') return null
  const op: AlgebraicOp = ch.op
  switch (op) {
    case 'mul':
    case 'add': {
      if (canonicalNs(o.left) === null || canonicalNs(o.right) === null) return null
      const [l, r] = [BigInt(o.left), BigInt(o.right)]
      return String(op === 'mul' ? l * r : l + r)
    }
    case 'split_concat':
      return o.left + o.right
    case 'reverse_concat':
      return [...(o.left + o.right)].reverse().join('')
    default:
      return null
  }
}

/** The decimal digits of `text` in order: one reading of a number under any digit grouping or per-digit markup. */
function digitsOf(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i++) if (isDigit(text.charCodeAt(i))) out += text[i]
  return out
}

/**
 * The response shows both operands, in any order, spelling or encoding (raw, HTML references, percent, JSON). Hex
 * operands are read outside the answer's own occurrences, since a concatenation answer holds both.
 */
function showsBothOperands(
  seen: EvalArm,
  op: AlgebraicOp,
  operands: Extract<HostOperands, { readonly kind: 'host_minted' }>,
  answer: string,
): boolean {
  const locations = seen.response.kind === 'whole' ? seen.response.locations : []
  const decimal = op === 'mul' || op === 'add'
  const readings = [...evalEchoPlanes(seen), ...locations]
    .flatMap(p => [...new Set([p, decodeHtmlCharRefs(p, 'text')])])
    .flatMap(echoViews)
    .map(v => (decimal ? digitsOf(v) : v.toLowerCase().split(answer).join(' ')))
  return [operands.left, operands.right].every(n => readings.some(r => r.includes(n)))
}

const deliveryIds = (d: CitedEvalDelivery): ArmId[] =>
  d.kind === 'stored' ? [d.store, d.render] : [d.arm]
const twinIds = (t: CitedTwin): ArmId[] => (t.kind === 'observed' ? deliveryIds(t.delivery) : [])

/** The exchange ids of the lower-tier replay (none unless one reached the wire). */
function lowerIds(b: CitedActorBoundary): ArmId[] {
  if (b.actor !== 'privileged') return []
  const r = b.lowerReplay
  switch (r.kind) {
    case 'observed':
      return [r.arm]
    case 'observed_stored':
      return [r.store, ...r.renders]
    case 'replay_failed':
    case 'not_replayed':
      return []
    default:
      throw new TypeError(`unhandled lower replay ${String(r satisfies never)}`)
  }
}

/** Every exchange id the round cites (the probe, control, challenges, both twins and the lower-tier replay). */
function citedIds(round: AlgebraicEvalRound): ArmId[] {
  return [
    round.probe,
    ...deliveryIds(round.control.delivery),
    ...round.challenges.flatMap(c => [
      ...deliveryIds(c.delivery),
      ...twinIds(c.separatorTwin),
      ...twinIds(c.malformedTwin),
    ]),
    ...lowerIds(round.actorBoundary),
  ]
}

function actorOf(b: CitedActorBoundary, arm: (id: ArmId) => EvalArm): EvalActorBoundary {
  if (b.actor !== 'privileged') return { actor: b.actor }
  const r = b.lowerReplay
  switch (r.kind) {
    case 'observed':
      return {
        actor: 'privileged',
        lowerReplay: { kind: 'observed', privilege: r.privilege, arm: arm(r.arm) },
      }
    case 'observed_stored':
      return {
        actor: 'privileged',
        lowerReplay: {
          kind: 'observed_stored',
          privilege: r.privilege,
          operands: r.operands,
          store: arm(r.store),
          renders: r.renders.map(arm),
        },
      }
    case 'replay_failed':
    case 'not_replayed':
      return { actor: 'privileged', lowerReplay: { kind: r.kind } }
    default:
      throw new TypeError(`unhandled lower replay ${String(r satisfies never)}`)
  }
}

/** Settles one sealed `algebraic_eval` round (module doc); pure: the same round always yields the same result. */
export function settleAlgebraicEvalRound(round: AlgebraicEvalRound): AlgebraicEvalEffectResult {
  const byId = new Map<string, EvalArm>()
  for (const a of round.ledger) {
    if (byId.has(a.exchangeId)) return spec(`ledger_duplicate:${a.exchangeId}`)
    byId.set(a.exchangeId, a)
  }
  const uncited = citedIds(round).find(id => !byId.has(id))
  if (uncited !== undefined) return spec(`arm_uncited:${uncited}`)
  const clock = clockFault(round.ledger)
  if (clock !== null) return spec(clock)
  const arm = (id: ArmId): EvalArm => byId.get(id)!
  const delivery = (d: CitedEvalDelivery): EvalDelivery =>
    d.kind === 'stored'
      ? { kind: 'stored', store: arm(d.store), render: arm(d.render) }
      : { kind: 'same_exchange', arm: arm(d.arm) }
  const twin = (t: CitedTwin): TwinDelivery =>
    t.kind === 'observed' ? { kind: 'observed', delivery: delivery(t.delivery) } : t
  const challenges = round.challenges.map((c): AlgebraicChallenge => ({
    op: c.op,
    operands: c.operands,
    prefix: c.prefix,
    separator: c.separator,
    suffix: c.suffix,
    delivery: delivery(c.delivery),
    separatorTwin: twin(c.separatorTwin),
    malformedTwin: twin(c.malformedTwin),
  }))
  const input: AlgebraicEvalEffectInput = {
    slot: round.slot,
    ...(round.frame === undefined ? {} : { frame: round.frame }),
    control: { literal: round.control.literal, delivery: delivery(round.control.delivery) },
    challenges,
    actorBoundary: actorOf(round.actorBoundary, arm),
    sink: { kind: 'http_response' },
  }
  const verdict = evaluateAlgebraicEvalEffect(round.probe, input)
  if (!verdict.ok) return verdict
  // The effect confirmed: every challenge is host-minted and solved in its own observed response.
  for (const c of challenges) {
    const o = c.operands
    const answer = answerOf(c)
    if (o.kind !== 'host_minted' || answer === null) return spec('operands_not_host_minted')
    const seen = c.delivery.kind === 'stored' ? c.delivery.render : c.delivery.arm
    if (showsBothOperands(seen, c.op, o, answer))
      return fail('causal_effect_unwitnessed', 'raw_expression_echoed', 'redraw_host_entropy')
  }
  return verdict
}
