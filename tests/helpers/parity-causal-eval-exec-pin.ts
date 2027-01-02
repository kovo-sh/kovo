/**
 * Self-describing `algebraic_eval` / `blind_exec` parity pins for `tests/kernel-parity-pin.test.ts` and
 * `tests/path-parity.test.ts` (auto-discovered, never a registry): a corpus case that sets `paths.causalEvalExec: true`
 * settles every inline `causalEvalExecPins` variant on the causal kernel facade:
 *  - `algebraic_eval`: the recorded sealed round (`settleAlgebraicEvalRound`), its run id and the per-exchange
 *    `hostExpressionChallenge` stamps keyed by the exchange that sent the challenge. The stamps are the operands' only
 *    custody: a `host_minted` challenge whose sending exchange has no `expression` stamp of this run, bound to that
 *    exchange, with the same operands and operator reaches the kernel as `model_supplied` (which it refuses);
 *    A pin recorded before the outcome ADT spells its outcome as a bare `ok` / `auth_denied` / `refused` string and has
 *    no `locations`: {@link upcastArm} reads it as that kind with no recorded `Location`;
 *  - `blind_exec`: the recorded `BlindExecCausalRequest` verbatim (host ledger, spans, observations and watch end),
 *    through `kernel.evaluateCausalProof`. A request recorded before the host attested the actor tier states none, which
 *    the kernel refuses: {@link upcastRequest} reads it as the `low` member persona every such pin was recorded with.
 * `expected.rejectedBy` is `<rejectCode>:<typed reason>`. An FP case's signature is
 * `causal_eval_exec/<effect>:<sorted FP reject codes joined by '+'>`.
 */
import assert from 'node:assert/strict'
import type {
  AlgebraicEvalRound,
  CitedAlgebraicChallenge,
} from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type {
  EvalArm,
  EvalOutcome,
} from '../../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import {
  createKernel,
  settleAlgebraicEvalRound,
  type BlindExecCausalRequest,
} from '../../src/server/kernel/index.ts'
import {
  HostMintedOracle,
  type HostMintedExpressionChallenge,
} from '../../src/server/proof-receipt.ts'
import { assertNever } from '../../src/server/run-status.ts'
import { buildBlindExecCausalRequest } from '../../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import { buildAlgebraicRound } from './algebraic-eval-round-kit.ts'
import { causalRound, listing, OP_A, OP_B, tmpl, whole } from './blind-exec-causal-round.ts'
import {
  foldPinVariants,
  type PinCaseVerdict,
  type ReplayedPinVariant,
  type SelfDescribingPinCase,
} from './parity-universal-impact-pin.ts'

interface PinBase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
export type CausalEvalExecPin =
  | (PinBase & {
      readonly effect: 'algebraic_eval'
      readonly runId: string
      /** Host stamps by the exchange id that sent the challenge. */
      readonly hostExpressionChallenges: Readonly<Record<string, HostMintedExpressionChallenge>>
      readonly round: AlgebraicEvalRound
    })
  | (PinBase & { readonly effect: 'blind_exec'; readonly request: BlindExecCausalRequest })
type AlgebraicPin = Extract<CausalEvalExecPin, { readonly effect: 'algebraic_eval' }>
interface CausalEvalExecPinCase extends SelfDescribingPinCase {
  readonly causalEvalExecPins?: readonly CausalEvalExecPin[]
}

export const hasCausalEvalExecPins = (c: CausalEvalExecPinCase): boolean =>
  c.paths.causalEvalExec === true

const kernel = createKernel()
const OP_OF = { '*': 'mul', '+': 'add' } as const

/** The outcome spelling of a pin recorded before the outcome ADT. */
type LegacyOutcome = 'ok' | 'auth_denied' | 'refused'
const LEGACY_OUTCOME: Readonly<Record<LegacyOutcome, EvalOutcome>> = {
  ok: { kind: 'ok' },
  auth_denied: { kind: 'auth_denied' },
  refused: { kind: 'refused', status: 0 },
}
/** A recorded arm in the current response shape (module doc). */
function upcastArm(a: EvalArm): EvalArm {
  if (a.response.kind !== 'whole') return a
  const recorded = a.response.outcome as EvalOutcome | LegacyOutcome
  if (typeof recorded !== 'string') return a
  const outcome = LEGACY_OUTCOME[recorded]
  return { ...a, response: { kind: 'whole', outcome, text: a.response.text, locations: [] } }
}

/** A recorded blind-exec request in the current shape (module doc); a stated boundary is never replaced. */
function upcastRequest(r: BlindExecCausalRequest): BlindExecCausalRequest {
  return 'actorBoundary' in r.exec
    ? r
    : { ...r, exec: { ...(r as BlindExecCausalRequest).exec, actorBoundary: { actor: 'low' } } }
}

/** The challenge with operands credited only through its sending exchange's stamp (module doc). */
function custodied(pin: AlgebraicPin, ch: CitedAlgebraicChallenge): CitedAlgebraicChallenge {
  if (ch.operands.kind !== 'host_minted') return ch
  const sent = ch.delivery.kind === 'stored' ? ch.delivery.store : ch.delivery.arm
  const minted = Object.hasOwn(pin.hostExpressionChallenges, sent)
    ? pin.hostExpressionChallenges[sent]
    : undefined
  const stamp = minted?.nonceStamp
  const attested =
    minted !== undefined &&
    stamp !== undefined &&
    stamp.oracleId === 'expression' &&
    stamp.runId === pin.runId &&
    stamp.exchangeId === sent &&
    String(minted.operandA) === ch.operands.left &&
    String(minted.operandB) === ch.operands.right &&
    OP_OF[minted.operator] === ch.op
  return attested ? ch : { ...ch, operands: { kind: 'model_supplied' } }
}

function settle(pin: CausalEvalExecPin): ReplayedPinVariant['got'] {
  switch (pin.effect) {
    case 'algebraic_eval': {
      const challenges = pin.round.challenges.map(ch => custodied(pin, ch))
      const r = settleAlgebraicEvalRound({
        ...pin.round,
        ledger: pin.round.ledger.map(upcastArm),
        challenges,
      })
      return r.ok
        ? { confirmed: r.verdict.confirmed, rejectedBy: null }
        : { confirmed: false, rejectedBy: `${r.rejectCode}:${r.unsat.reason}` }
    }
    case 'blind_exec': {
      assert.equal(pin.request.family, 'blind_exec', `${pin.id}: not a blind_exec request`)
      const r = kernel.evaluateCausalProof(upcastRequest(pin.request))
      if (r.ok) return { confirmed: r.confirmed, rejectedBy: null }
      const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      return { confirmed: false, rejectedBy: `${r.rejectCode}:${why}` }
    }
    default:
      return assertNever(pin, 'causal eval/exec pin effect')
  }
}

/** The case verdict over its replayed pins (module doc); throws on any per-variant drift. */
export function causalEvalExecPinVerdict(c: CausalEvalExecPinCase): PinCaseVerdict {
  const pins = c.causalEvalExecPins ?? []
  assert.ok(pins.length > 0, `${c.id}: paths.causalEvalExec needs inline causalEvalExecPins`)
  const effects = [...new Set(pins.map(p => p.effect))]
  assert.equal(effects.length, 1, `${c.id}: causal eval/exec pins must name one effect`)
  const variants = pins.map((p): ReplayedPinVariant => ({
    id: p.id,
    side: p.side,
    expected: p.expected,
    got: settle(p),
  }))
  return foldPinVariants(c, 'causal eval/exec', `causal_eval_exec/${effects[0]}:`, variants)
}

// ===== Route samples: one TP and one FP case per effect, JSON round-tripped as a corpus file would be =====

const confirms = { confirmed: true, rejectedBy: null }
const rejects = (rejectedBy: string) => ({ confirmed: false, rejectedBy })

function algebraicSamplePins(): CausalEvalExecPin[] {
  const runId = 'run-causal-eval-route'
  const oracle = new HostMintedOracle()
  const minted = [0, 1].map(() => oracle.mintExpressionChallenge('ssti', '*', { runId }))
  const operands = minted.flatMap(m => [String(m.operandA), String(m.operandB)])
  const { round } = buildAlgebraicRound({ draw: () => operands.shift()! })
  const stampsOf = (bindTo: (sent: string) => string) =>
    Object.fromEntries(
      round.challenges.map((ch, i) => {
        const sent = ch.delivery.kind === 'stored' ? ch.delivery.store : ch.delivery.arm
        return [
          sent,
          oracle.bindExpressionChallenge(minted[i]!, { exchangeId: bindTo(sent) }, sent),
        ]
      }),
    )
  const pin = { effect: 'algebraic_eval', runId, round: round as AlgebraicEvalRound } as const
  const stamps = stampsOf(sent => sent)
  const inert = structuredClone(round)
  for (const [i, ch] of inert.challenges.entries()) {
    const sent = ch.delivery.kind === 'stored' ? ch.delivery.render : ch.delivery.arm
    const text = `<p>{{${minted[i]!.expressionSyntax}}}</p>`
    inert.ledger.find(a => a.exchangeId === sent)!.response = {
      kind: 'whole',
      outcome: { kind: 'ok' },
      text,
      locations: [],
    }
  }
  const unminted = rejects('causal_spec_malformed:operands_not_host_minted')
  return [
    { ...pin, id: 'evaluated', side: 'tp', expected: confirms, hostExpressionChallenges: stamps },
    {
      ...pin,
      id: 'reflected-unevaluated',
      side: 'fp',
      expected: rejects('causal_effect_unwitnessed:challenge_unsolved'),
      hostExpressionChallenges: stamps,
      round: inert as AlgebraicEvalRound,
    },
    { ...pin, id: 'unstamped', side: 'fp', expected: unminted, hostExpressionChallenges: {} },
    {
      ...pin,
      id: 'foreign-run',
      side: 'fp',
      expected: unminted,
      runId: 'run-other',
      hostExpressionChallenges: stamps,
    },
    {
      ...pin,
      id: 'foreign-exchange',
      side: 'fp',
      expected: unminted,
      hostExpressionChallenges: stampsOf(() => 'e-other'),
    },
  ]
}

function blindExecSamplePins(): CausalEvalExecPin[] {
  const requestOf = (o: Parameters<typeof causalRound>[0]): BlindExecCausalRequest => {
    const arming = buildBlindExecCausalRequest({
      ...causalRound(o),
      actorBoundary: { actor: 'low' },
    })
    if (arming.kind === 'unarmed') throw new Error(`route sample unarmed: ${arming.reason}`)
    return arming.request
  }
  // The clean twin stores the template verbatim: the drop entry holds the expression, never its product.
  const stored = [whole('k', tmpl(OP_A, OP_B))]
  const listings = [
    listing(10, 50, []),
    listing(11, 150, []),
    listing(12, 250, stored),
    listing(13, 400, stored),
  ]
  const effect = 'blind_exec'
  return [
    { effect, id: 'product-dropped', side: 'tp', expected: confirms, request: requestOf({}) },
    {
      effect,
      id: 'template-stored-verbatim',
      side: 'fp',
      expected: rejects('causal_effect_unwitnessed:blind_exec_not_observed'),
      request: requestOf({ listings }),
    },
  ]
}

export function causalEvalExecSampleCases() {
  return [algebraicSamplePins(), blindExecSamplePins()].flatMap(pins =>
    (['tp', 'fp'] as const).map(side => ({
      id: `causal-eval-exec-route-sample-${pins[0]!.effect}-${side}`,
      side,
      paths: { causalEvalExec: true },
      expected: { confirmed: side === 'tp' },
      causalEvalExecPins: JSON.parse(JSON.stringify(pins)) as CausalEvalExecPin[],
    })),
  )
}
