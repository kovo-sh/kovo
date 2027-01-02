/**
 * @kernel
 * P2-2A-5a / P2-2D-4a1: the zero-hub `algebraic_eval` causal effect leaf. Two independent host-minted `mul` / `add` /
 * `split_concat` / `reverse_concat` challenges evaluated in one decoded slot confirm over the HTTP response sink and the
 * stored (store -> render) delivery: a hex challenge at >= 127 bits alone, decimal challenges (6-9 digit operands) only
 * as >= 2 independent rounds bound jointly. Every ported compute-expr guard, the dropped standalone transforms,
 * missing / evaluated twins, a single decimal round, an out-of-band or reused decimal operand and a delayed
 * physical-sensor sink (twin answer digest = challenge's) reject with a typed miss.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type {
  LabPhysicalSensorRecord,
  OrderEpochId,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  evaluateAlgebraicEvalEffect,
  type AlgebraicEvalEffectInput,
  type AlgebraicEvalEffectResult,
  type AlgebraicOp,
  type EvalArm,
  type EvalDelivery,
} from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import type { EffectContext } from '../src/server/kernel/causal/effects/effect-module-contract.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import { outcomeOf } from './helpers/algebraic-eval-round-kit.ts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'

type Draft<T> = T extends string | number | boolean | bigint | null
  ? T
  : { -readonly [K in keyof T]: Draft<T[K]> }
type Input = Draft<AlgebraicEvalEffectInput>
type Arm = Draft<EvalArm>
type Delivery = Draft<EvalDelivery>
type SensorRecord = Draft<LabPhysicalSensorRecord>

const EPOCH = 'epoch-2a5a' as OrderEpochId
const ROUTE = 'POST /api/v1/preview'
const SLOT = 'tpl'
const SYNTAX: Record<AlgebraicOp, readonly [string, string, string]> = {
  mul: ['{{', '*', '}}'],
  add: ['${', '+', '}'],
  split_concat: ["{{'", "'~'", "'}}"],
  reverse_concat: ["{{('", "'+'", "')|reverse}}"],
}

let seed = 0x2a5a
const rnd = (): number => (seed = (seed * 1103515245 + 12345) % 2147483648) >>> 8
const digits = (n: number): string => {
  let s = String(1 + (rnd() % 9))
  while (s.length < n) s += String(rnd() % 10)
  return s
}
const hex = (n: number): string => {
  let s = ''
  while (s.length < n) s += (rnd() % 16).toString(16)
  return s
}
const operandsFor = (op: AlgebraicOp): [string, string] => {
  switch (op) {
    case 'mul':
      return [digits(8), digits(9)]
    case 'add':
      return [digits(9), digits(9)]
    default:
      return [hex(16), hex(16)]
  }
}
const answerOf = (op: AlgebraicOp, l: string, r: string): string => {
  switch (op) {
    case 'mul':
      return String(BigInt(l) * BigInt(r))
    case 'add':
      return String(BigInt(l) + BigInt(r))
    case 'split_concat':
      return l + r
    case 'reverse_concat':
      return [...(l + r)].reverse().join('')
  }
}
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

interface Built {
  readonly input: Input
  readonly probeId: string
  readonly answers: string[]
  readonly operands: [string, string][]
  readonly exprs: string[]
}
interface Opts {
  readonly ops?: readonly [AlgebraicOp, AlgebraicOp]
  readonly mode?: 'same_exchange' | 'stored'
  /** Per-challenge operand override (absent: a fresh `operandsFor(op)` draw). */
  readonly operands?: readonly (readonly [string, string] | undefined)[]
  /** Per-challenge `[prefix, separator, suffix]` override (absent: the op's `SYNTAX` row). */
  readonly syntax?: readonly (readonly [string, string, string] | undefined)[]
  /** An invariant leaf frame `[before, after]` around every slot value (absent: each value is the whole leaf). */
  readonly frame?: readonly [string, string]
}

/** One confirming scenario: control, then per challenge its separator twin, malformed twin and the challenge. */
function build(o: Opts = {}): Built {
  const [opA, opB] = o.ops ?? ['mul', 'mul']
  const mode = o.mode ?? 'same_exchange'
  const [before, after] = o.frame ?? ['', '']
  const framed = (v: string): string => before + v + after
  let ns = 1_000_000n
  let n = 0
  const arm = (slot: string | null, text: string, outcome: 'ok' | 'refused' = 'ok'): Arm => {
    ns += 100n
    const start = ns
    ns += 10n
    const a: Arm = {
      exchangeId: `x${++n}`,
      span: { orderEpochId: EPOCH, startNs: String(start), endNs: String(ns) },
      request:
        slot === null
          ? { kind: 'decoded', route: 'GET /api/v1/preview/render', leaves: [], planes: ['GET'] }
          : {
              kind: 'decoded',
              route: ROUTE,
              leaves: [
                { path: 'title', value: 'hello' },
                { path: SLOT, value: slot },
              ],
              planes: [ROUTE, JSON.stringify({ title: 'hello', tpl: slot })],
            },
      response: { kind: 'whole', outcome: outcomeOf(outcome), text, locations: [] },
    }
    return a
  }
  const deliver = (slot: string, text: string, outcome: 'ok' | 'refused' = 'ok'): Delivery =>
    mode === 'stored'
      ? { kind: 'stored', store: arm(slot, '{"saved":true}'), render: arm(null, text, outcome) }
      : { kind: 'same_exchange', arm: arm(slot, text, outcome) }
  const control = {
    literal: framed('kovo-inert-literal'),
    delivery: deliver(framed('kovo-inert-literal'), '<p>kovo-inert-literal</p>'),
  }
  const answers: string[] = []
  const operands: [string, string][] = []
  const exprs: string[] = []
  const challenges = [opA, opB].map((op, k) => {
    const [prefix, separator, suffix] = o.syntax?.[k] ?? SYNTAX[op]
    const [left, right] = o.operands?.[k] ?? operandsFor(op)
    const answer = answerOf(op, left, right)
    answers.push(answer)
    operands.push([left, right])
    const expr = prefix + left + separator + right + suffix
    exprs.push(expr)
    const sepTwin = deliver(framed(left + separator + right), `<p>${left}${separator}${right}</p>`)
    const badTwin = deliver(
      framed(prefix + left + separator + right),
      'template syntax error',
      'refused',
    )
    const delivery = deliver(framed(expr), `<p>${answer}</p>`)
    return {
      op,
      operands: { kind: 'host_minted', left, right } as const,
      prefix,
      separator,
      suffix,
      delivery,
      separatorTwin: { kind: 'observed', delivery: sepTwin } as const,
      malformedTwin: { kind: 'observed', delivery: badTwin } as const,
    }
  })
  const input: Input = {
    slot: SLOT,
    ...(o.frame ? { frame: { before, after } } : {}),
    control,
    challenges,
    actorBoundary: { actor: 'low' },
    sink: { kind: 'http_response' },
  }
  return {
    input,
    probeId: obs(challenges[1]!.delivery).exchangeId,
    answers,
    operands,
    exprs,
  }
}

const req = (d: Delivery): Arm => (d.kind === 'stored' ? d.store : d.arm)
const obs = (d: Delivery): Arm => (d.kind === 'stored' ? d.render : d.arm)
const run = (b: Built): AlgebraicEvalEffectResult =>
  evaluateAlgebraicEvalEffect(b.probeId, b.input as AlgebraicEvalEffectInput)
const reasonOf = (r: AlgebraicEvalEffectResult): string => (r.ok ? 'confirmed' : r.unsat.reason)
function rejects(b: Built, reason: string, code?: string): void {
  const r = run(b)
  assert.equal(reasonOf(r), reason)
  if (code !== undefined && !r.ok) assert.equal(r.rejectCode, code)
}
const ch = (b: Built, k: number) => b.input.challenges[k]!

/** floor(log2) of the count of `d`-digit decimals without a leading zero (the effect's per-operand span). */
const spanBits = (d: number): number => (9n * 10n ** BigInt(d - 1)).toString(2).length - 1
const decimalBits = (op: 'mul' | 'add', [l, r]: readonly [string, string]): number =>
  op === 'mul'
    ? spanBits(l.length) + spanBits(r.length) - 1
    : Math.min(spanBits(l.length), spanBits(r.length))

describe('algebraic_eval: confirmations', () => {
  for (const op of ['split_concat', 'reverse_concat'] as const) {
    test(`${op}: two hex challenges over the HTTP response sink confirm at >= 127 bits each`, () => {
      const r = run(build({ ops: [op, op] }))
      assert.equal(reasonOf(r), 'confirmed')
      assert.ok(r.ok && r.entropyBits >= 127)
    })
  }
  for (const op of ['mul', 'add'] as const) {
    test(`${op}: two independent 6-9 digit decimal rounds confirm on their joint span`, () => {
      const b = build({ ops: [op, op] })
      const r = run(b)
      assert.equal(reasonOf(r), 'confirmed')
      const joint = b.operands.reduce((n, pair) => n + decimalBits(op, pair), 0)
      assert.ok(r.ok && r.entropyBits === joint)
    })
  }
  test('stored delivery (store -> render) confirms: decimal pair and hex pair', () => {
    assert.equal(reasonOf(run(build({ ops: ['mul', 'add'], mode: 'stored' }))), 'confirmed')
    assert.equal(
      reasonOf(run(build({ ops: ['split_concat', 'reverse_concat'], mode: 'stored' }))),
      'confirmed',
    )
  })
  test('the generated registry dispatches the module for the claim probe', () => {
    const b = build({ ops: ['add', 'mul'] })
    const ctx = { probe: { fact: { exchangeId: b.probeId } } } as unknown as EffectContext
    const mod = CAUSAL_EFFECT_REGISTRY.algebraic_eval
    assert.equal(mod.boundary, 'dimension')
    assert.deepEqual(mod.evaluate(ctx, b.input as AlgebraicEvalEffectInput).ok, true)
    const foreign = { probe: { fact: { exchangeId: 'x-foreign' } } } as unknown as EffectContext
    assert.equal(
      reasonOf(mod.evaluate(foreign, b.input as AlgebraicEvalEffectInput)),
      'effect_omits_probe',
    )
  })
  test('a privileged actor with no lower-tier replay keeps the verdict (policy inert)', () => {
    const b = build()
    b.input.actorBoundary = { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
    assert.equal(reasonOf(run(b)), 'confirmed')
  })
})

describe('algebraic_eval: ported compute-expr guards (clean twins reject)', () => {
  test('addsCodeSyntax: a wrapper of calculator grammar only adds no code syntax', () => {
    const b = build()
    ch(b, 0).prefix = '('
    ch(b, 0).suffix = ')'
    rejects(b, 'adds_no_code_syntax', 'causal_boundary_uncontrolled')
  })
  test('operandOutsideExpr: an operand riding a sibling plane of the challenge request', () => {
    const b = build()
    const r = req(ch(b, 0).delivery).request as Extract<Arm['request'], { kind: 'decoded' }>
    r.planes = [...r.planes, `x-quantity: ${b.operands[0]![0]}`]
    rejects(b, 'operand_outside_expr')
  })
  test('bareOperandRequest: the control request already carries an operand', () => {
    const b = build()
    const r = req(b.input.control.delivery).request as Extract<Arm['request'], { kind: 'decoded' }>
    r.planes = [...r.planes, `x-quantity: ${b.operands[1]![1]}`]
    rejects(b, 'bare_operand_request')
  })
  test('stale_answer_cross_talk: the earlier response already shows the later answer', () => {
    const b = build()
    const a = obs(ch(b, 0).delivery).response as Extract<Arm['response'], { kind: 'whole' }>
    a.text += `<i>${b.answers[1]}</i>`
    rejects(b, 'stale_answer_cross_talk')
  })
  test('eval_request_carries_expr: a stored render request carries the expression', () => {
    const b = build({ mode: 'stored' })
    const r = obs(ch(b, 1).delivery).request as Extract<Arm['request'], { kind: 'decoded' }>
    r.planes = [...r.planes, `x-preview: ${b.exprs[1]}`]
    rejects(b, 'eval_request_carries_expr')
  })
  test('answer_in_baseline: the benign control render already shows an answer', () => {
    const b = build({ mode: 'stored' })
    const c = obs(b.input.control.delivery).response as Extract<Arm['response'], { kind: 'whole' }>
    c.text += b.answers[0]
    rejects(b, 'answer_in_baseline', 'causal_boundary_uncontrolled')
  })
  {
    test('privilegedOnlyWitness: an auth-denied lower-tier verbatim replay rejects', () => {
      const b = build()
      const src = req(ch(b, 1).delivery)
      const end = BigInt(obs(ch(b, 1).delivery).span.endNs) + 50n
      const replay: Arm = {
        ...structuredClone(src),
        exchangeId: 'x-replay',
        span: { orderEpochId: EPOCH, startNs: String(end), endNs: String(end + 5n) },
        response: {
          kind: 'whole',
          outcome: { kind: 'auth_denied' },
          text: 'login required',
          locations: [],
        },
      }
      b.input.actorBoundary = {
        actor: 'privileged',
        lowerReplay: { kind: 'observed', privilege: 'low', arm: replay },
      }
      rejects(b, 'privileged_actor_arithmetic_only', 'causal_boundary_uncontrolled')
      replay.response = {
        kind: 'whole',
        outcome: { kind: 'ok' },
        text: `<p>${b.answers[1]}</p>`,
        locations: [],
      }
      assert.equal(reasonOf(run(b)), 'confirmed')
    })
  }
})

describe('algebraic_eval: op, slot, separator and twin seals', () => {
  for (const dropped of ['hex_encode', 'reverse']) {
    test(`dropped standalone ${dropped} is never an op`, () => {
      const b = build()
      ch(b, 0).op = dropped as AlgebraicOp
      rejects(b, `op_unsupported:${dropped}`, 'causal_spec_malformed')
    })
  }
  test('a hex challenge below 127 bits rejects', () => {
    const b = build({
      ops: ['split_concat', 'split_concat'],
      operands: [['0123456789abcde', 'fedcba9876543210']],
    })
    rejects(b, 'uniform_span_too_narrow', 'causal_spec_malformed')
  })
  test('a model-supplied operand pair rejects', () => {
    const b = build()
    ch(b, 0).operands = { kind: 'model_supplied' }
    rejects(b, 'operands_not_host_minted')
  })
  for (const [name, sep] of [
    ['LF', '\n*\n'],
    ['CR', '\r*'],
    ['CRLF', '*\r\n'],
    ['NUL', '\x00*'],
    ['VT', '\x0b*'],
    ['DEL', '*\x7f'],
  ] as const) {
    test(`a control byte (${name}) in the separator rejects even when the app evaluates it`, () => {
      const b = build({ syntax: [['{{', sep, '}}'], undefined] })
      rejects(b, 'separator_not_printable', 'causal_spec_malformed')
    })
  }
  test('an operand on the slot edge (no evaluation syntax around it) rejects', () => {
    const b = build()
    ch(b, 0).prefix = ''
    rejects(b, 'operand_not_interior')
  })
  test('a single challenge rejects', () => {
    const b = build()
    b.input.challenges = [ch(b, 1)]
    rejects(b, 'single_challenge_only')
  })
  test('missing separator twin / malformed-eval twin rejects', () => {
    const s = build()
    ch(s, 0).separatorTwin = { kind: 'missing' }
    rejects(s, 'separator_twin_missing', 'causal_boundary_uncontrolled')
    const m = build()
    ch(m, 1).malformedTwin = { kind: 'missing' }
    rejects(m, 'malformed_twin_missing', 'causal_boundary_uncontrolled')
  })
  test('app arithmetic: the byte-exact separator twin also yields the answer', () => {
    const b = build()
    const t = ch(b, 0).separatorTwin as { delivery: Delivery }
    ;(obs(t.delivery).response as { text: string }).text = `<p>${b.answers[0]}</p>`
    rejects(b, 'separator_twin_evaluated', 'causal_boundary_uncontrolled')
  })
  test('lenient parse: the malformed-eval deletion twin also yields the answer', () => {
    const b = build({ ops: ['split_concat', 'split_concat'] })
    const t = ch(b, 1).malformedTwin as { delivery: Delivery }
    ;(obs(t.delivery).response as { text: string }).text = `<p>${b.answers[1]}</p>`
    rejects(b, 'malformed_twin_evaluated')
  })
  test('a separator twin that is not byte-exact rejects (slot value mismatch)', () => {
    const b = build()
    const t = ch(b, 0).separatorTwin as { delivery: Delivery }
    const r = req(t.delivery).request as Extract<Arm['request'], { kind: 'decoded' }>
    r.leaves = r.leaves.map(l => (l.path === SLOT ? { ...l, value: `${l.value} ` } : l))
    rejects(b, 'slot_value_mismatch')
  })
  test('same-slot invariance: a twin on another route rejects', () => {
    const b = build()
    const t = ch(b, 1).malformedTwin as { delivery: Delivery }
    ;(req(t.delivery).request as { route: string }).route = 'POST /api/v1/other'
    rejects(b, 'slot_variance')
  })
  test('a duplicated slot leaf rejects (not a single decoded leaf)', () => {
    const b = build()
    const r = req(ch(b, 0).delivery).request as Extract<Arm['request'], { kind: 'decoded' }>
    r.leaves = [...r.leaves, { path: SLOT, value: 'decoy' }]
    rejects(b, 'slot_variance')
  })
  test('a truncated response rejects', () => {
    const b = build()
    obs(ch(b, 0).delivery).response = { kind: 'truncated' }
    rejects(b, 'arm_truncated')
  })
  test('a twin sent after its challenge rejects (order)', () => {
    const b = build()
    const t = ch(b, 0).separatorTwin as { delivery: Delivery }
    obs(t.delivery).span = { orderEpochId: EPOCH, startNs: '9000000', endNs: '9000001' }
    rejects(b, 'order_violation')
  })
})

/**
 * Post-merge P0 regression (twin non-yield over the whole watch). A benign async calculator evaluates every bare
 * separator twin by design (delivering the product to a webhook later) and never evaluates a wrapped challenge. Each
 * twin carries its challenge's operands, so its answer digest is the challenge's: a twin hit delayed by `d` with
 * `g < d <= 2g` (`g` = twin completion -> challenge send) lands after the send and used to pass the latency watch as
 * the challenge's own witness. A delayed sink can never separate the two, so it fails closed.
 */
describe('algebraic_eval: a delayed physical-sensor sink fails closed', () => {
  function asyncCalculator(): Built {
    const b = build({ ops: ['mul', 'add'] })
    const records: SensorRecord[] = []
    const record = (atNs: bigint, digest: string | null): SensorRecord => {
      const r: SensorRecord = {
        kind: 'webhook_delivery',
        exchangeSeq: records.length,
        method: 'POST',
        path: '/hook',
        hostOrder: records.length + 1,
        orderEpochId: EPOCH,
        monotonicNs: String(atNs),
        timestampMs: records.length + 1,
        peer: { kind: 'loopback_tcp', peerIp: '127.0.0.1' },
        content: { kind: 'digest', sha256: 'f'.repeat(64), bytes: 64 },
        watchedSecretDigests: digest === null ? [] : [digest],
      }
      records.push(r)
      return r
    }
    b.input.challenges.forEach((c, k) => {
      for (const a of [obs(c.delivery), obs((c.separatorTwin as { delivery: Delivery }).delivery)])
        a.response = {
          kind: 'whole',
          outcome: { kind: 'ok' },
          text: '{"queued":true}',
          locations: [],
        }
      const sent = BigInt(req(c.delivery).span.startNs)
      const sepEnd = BigInt(obs((c.separatorTwin as { delivery: Delivery }).delivery).span.endNs)
      const badEnd = BigInt(obs((c.malformedTwin as { delivery: Delivery }).delivery).span.endNs)
      const hit = sent + (sent - badEnd) / 2n
      const [g, d] = [sent - sepEnd, hit - sepEnd]
      assert.ok(g < d && d <= 2n * g, 'the separator-twin hit lands after the send, inside 2g')
      record(hit, sha(b.answers[k]!))
    })
    const lastEnd = BigInt(obs(ch(b, 1).delivery).span.endNs)
    const close = record(lastEnd + 1000n, null)
    b.input.sink = {
      kind: 'physical_sensor',
      sensor: 'webhook_delivery',
      epoch: EPOCH,
      envelope: { orderEpochId: EPOCH, status: 'complete', records },
      span: { endOrder: close.hostOrder },
    } as unknown as Input['sink']
    return b
  }
  test('a delayed separator-twin hit after the challenge send never confirms', () => {
    rejects(asyncCalculator(), 'sink_unsupported:physical_sensor', 'causal_spec_malformed')
  })
  test('the generated registry dispatch fails closed on the same input', () => {
    const b = asyncCalculator()
    const ctx = { probe: { fact: { exchangeId: b.probeId } } } as unknown as EffectContext
    const r = CAUSAL_EFFECT_REGISTRY.algebraic_eval.evaluate(
      ctx,
      b.input as AlgebraicEvalEffectInput,
    )
    assert.equal(r.ok, false)
  })
})

/** P2-2D-4a1 ruling: hex >= 127 bits alone; decimal only as >= 2 independent 6-9 digit rounds (4 disjoint operands). */
describe('algebraic_eval: decimal band and joint bound', () => {
  test('the narrowest band edge: two 6-digit mul rounds confirm', () => {
    const b = build({
      operands: [
        ['314159', '271828'],
        ['161803', '141421'],
      ],
    })
    const r = run(b)
    assert.equal(reasonOf(r), 'confirmed')
    assert.ok(r.ok && r.entropyBits === 2 * decimalBits('mul', ['314159', '271828']))
  })
  test('a single decimal round beside a hex challenge rejects (low entropy)', () => {
    for (const ops of [
      ['mul', 'split_concat'],
      ['reverse_concat', 'add'],
    ] as const)
      rejects(build({ ops }), 'single_decimal_challenge', 'causal_effect_unwitnessed')
  })
  test('a 5-digit or 10-digit decimal operand is out of band', () => {
    rejects(
      build({ operands: [['31415', '271828']] }),
      'decimal_operand_out_of_band',
      'causal_spec_malformed',
    )
    rejects(
      build({ operands: [undefined, ['3141592653', '271828']] }),
      'decimal_operand_out_of_band',
    )
  })
  test('the retired 39-digit add draw is out of band (it overflows every 64-bit target)', () => {
    rejects(
      build({ ops: ['add', 'add'], operands: [[digits(39), digits(39)]] }),
      'decimal_operand_out_of_band',
    )
  })
  test('an operand reused across the two decimal rounds rejects (4 disjoint operands)', () => {
    rejects(
      build({
        operands: [
          ['314159', '271828'],
          ['314159', '141421'],
        ],
      }),
      'challenge_not_distinct',
    )
  })
  test('calculator clean twin: a decimal separator twin yielding the answer still rejects', () => {
    const b = build({ ops: ['add', 'add'] })
    const t = ch(b, 1).separatorTwin as { delivery: Delivery }
    ;(obs(t.delivery).response as { text: string }).text = `<p>${b.answers[1]}</p>`
    rejects(b, 'separator_twin_evaluated', 'causal_boundary_uncontrolled')
  })
})

/** Every slot arm of a same-exchange round answers as one benign app over its slot value (a whole clean twin app). */
function serve(b: Built, app: (slot: string) => string): void {
  const twins = b.input.challenges.flatMap(c => [c.separatorTwin, c.malformedTwin])
  const ds = [
    b.input.control.delivery,
    ...b.input.challenges.map(c => c.delivery),
    ...twins.flatMap(t => (t.kind === 'observed' ? [t.delivery] : [])),
  ]
  for (const d of ds) {
    const a = req(d)
    const r = a.request as Extract<Arm['request'], { kind: 'decoded' }>
    const slot = r.leaves.find(l => l.path === SLOT)!.value
    a.response = {
      kind: 'whole',
      outcome: { kind: 'ok' },
      text: `<p>${app(slot)}</p>`,
      locations: [],
    }
  }
}
/** The answer of the round's challenge whose bare `left + separator + right` the slot carries, else `null`. */
const arithmeticOf = (b: Built, slot: string): string | null => {
  const k = b.input.challenges.findIndex((c, i) =>
    slot.includes(b.operands[i]![0] + c.separator + b.operands[i]![1]),
  )
  return k < 0 ? null : b.answers[k]!
}

describe('algebraic_eval: spaced (space / tab) separators', () => {
  const SPACED: Record<string, readonly [string, string, string]> = {
    'space-padded infix': ['{{ ', ' * ', ' }}'],
    'space tag arguments': ['{% scale ', ' 1 ', ' %}'],
    'tab tag arguments': ['{%\tscale\t', '\t1\t', '\t%}'],
    'mixed space / tab': ['${ ', '\t* ', ' }'],
  }
  for (const [name, syntax] of Object.entries(SPACED)) {
    for (const mode of ['same_exchange', 'stored'] as const) {
      test(`${name} (${mode}): a spaced template that the app evaluates confirms`, () => {
        const b = build({ mode, syntax: [syntax, syntax] })
        assert.equal(reasonOf(run(b)), 'confirmed')
      })
    }
  }
  test('hex split_concat over a whitespace-only separator confirms', () => {
    const syntax = ["{{'", "' ~\t'", "'}}"] as const
    const b = build({ ops: ['split_concat', 'split_concat'], syntax: [syntax, syntax] })
    assert.equal(reasonOf(run(b)), 'confirmed')
  })
})

describe('algebraic_eval: spaced separators keep 0 FP on clean twin apps', () => {
  const spaced = ['{% scale ', ' 1 ', ' %}'] as const
  const tabbed = ['{{\t', '\t*\t', '\t}}'] as const
  for (const [name, syntax] of [
    ['space', spaced],
    ['tab', tabbed],
  ] as const) {
    test(`${name}: a benign calculator (evaluates the bare operands, any wrapper) rejects`, () => {
      const b = build({ syntax: [syntax, syntax] })
      serve(b, slot => arithmeticOf(b, slot) ?? slot)
      rejects(b, 'separator_twin_evaluated', 'causal_boundary_uncontrolled')
    })
    test(`${name}: a lenient parser (evaluates the unclosed tag too) rejects`, () => {
      const b = build({ syntax: [syntax, syntax] })
      serve(b, slot => (slot.startsWith(syntax[0]) ? (arithmeticOf(b, slot) ?? slot) : slot))
      rejects(b, 'malformed_twin_evaluated', 'causal_boundary_uncontrolled')
    })
    test(`${name}: an arithmetic echo (reflects every slot verbatim) rejects`, () => {
      const b = build({ syntax: [syntax, syntax] })
      serve(b, slot => slot)
      rejects(b, 'challenge_unsolved', 'causal_effect_unwitnessed')
    })
  }
  test('a whitespace-stripping filter over a whitespace-only separator rejects (twin yields the concat)', () => {
    const syntax = ['{{', ' \t', '}}'] as const
    const b = build({ ops: ['split_concat', 'split_concat'], syntax: [syntax, syntax] })
    serve(b, slot => [...slot].filter(c => c !== ' ' && c !== '\t').join(''))
    rejects(b, 'separator_twin_evaluated', 'causal_boundary_uncontrolled')
  })
  test('a calculator-grammar wrapper around a spaced separator adds no code syntax', () => {
    const b = build({ syntax: [['( ', ' * ', ' )'], undefined] })
    rejects(b, 'adds_no_code_syntax', 'causal_boundary_uncontrolled')
  })
})

/**
 * A benign formula calculator (no template or code execution): string literals, decimal numbers, `+` (numeric add or
 * string concat) and `*`, with parentheses; any parse failure renders `formula error`.
 */
function formula(src: string): string {
  let i = 0
  type V = bigint | string
  const fail = (): never => {
    throw new Error('formula error')
  }
  const atom = (): V => {
    if (src[i] === '"') {
      const end = src.indexOf('"', i + 1)
      if (end < 0) fail()
      const s = src.slice(i + 1, end)
      i = end + 1
      return s
    }
    if (src[i] === '(') {
      i++
      const v = sum()
      if (src[i++] !== ')') fail()
      return v
    }
    const start = i
    while (i < src.length && src[i]! >= '0' && src[i]! <= '9') i++
    return i > start ? BigInt(src.slice(start, i)) : fail()
  }
  const product = (): V => {
    let v = atom()
    while (src[i] === '*') {
      i++
      const w = atom()
      v = typeof v === 'bigint' && typeof w === 'bigint' ? v * w : fail()
    }
    return v
  }
  const sum = (): V => {
    let v = product()
    while (src[i] === '+') {
      i++
      const w = product()
      v = typeof v === 'bigint' && typeof w === 'bigint' ? v + w : String(v) + String(w)
    }
    return v
  }
  try {
    const v = sum()
    return i === src.length ? String(v) : 'formula error'
  } catch {
    return 'formula error'
  }
}

describe('algebraic_eval: a leaf frame around the slot value fails closed (separator_twin_framed)', () => {
  const JSON_FRAME = ['{"val":"', '"}'] as const
  for (const mode of ['same_exchange', 'stored'] as const) {
    test(`a framed template round rejects (${mode})`, () => {
      rejects(
        build({ mode, frame: JSON_FRAME }),
        'separator_twin_framed',
        'causal_boundary_uncontrolled',
      )
    })
  }
  test('a framed hex split_concat round rejects', () => {
    const b = build({ ops: ['split_concat', 'split_concat'], frame: JSON_FRAME })
    rejects(b, 'separator_twin_framed', 'causal_boundary_uncontrolled')
  })
  test('a suffix-only frame (carrier text after the expression) rejects', () => {
    const b = build({ frame: ['', ' ' + 'x'.repeat(28)] })
    rejects(b, 'separator_twin_framed', 'causal_boundary_uncontrolled')
  })
  test('formula-calculator spoof: a string-literal frame hides app arithmetic from the framed twin', () => {
    // The wrapper closes the frame's string literal, so the calculator concatenates the computed product, while the
    // framed separator twin is an inert string literal and the framed malformed twin a parse error.
    const wrapper = ['"+(', '*', ')+"'] as const
    const b = build({ frame: ['"', '"'], syntax: [wrapper, wrapper] })
    serve(b, formula)
    rejects(b, 'separator_twin_framed', 'causal_boundary_uncontrolled')
    // Unframed, the bare separator twin reaches the same calculator and exposes its arithmetic.
    const bare = build({ syntax: [wrapper, wrapper] })
    serve(bare, formula)
    rejects(bare, 'separator_twin_evaluated', 'causal_boundary_uncontrolled')
  })
  test('an empty frame is the whole leaf: the round is judged exactly as unframed', () => {
    assert.equal(reasonOf(run(build({ frame: ['', ''] }))), 'confirmed')
  })
  test('a framed wire with the frame omitted or declared empty still rejects (slot_value_mismatch)', () => {
    // The fail-closed frame check cannot be sidestepped by under-declaring the frame: every slot value is re-read
    // from the decoded wire leaf, so a framed leaf never fills the bare expression.
    for (const declared of ['omitted', 'empty'] as const) {
      const b = build({
        frame: ['"', '"'],
        syntax: [
          ['"+(', '*', ')+"'],
          ['"+(', '*', ')+"'],
        ],
      })
      serve(b, formula)
      const input = b.input as { frame?: { before: string; after: string } }
      if (declared === 'omitted') delete input.frame
      else input.frame = { before: '', after: '' }
      rejects(b, 'slot_value_mismatch', 'causal_spec_malformed')
    }
  })
  test('clean-twin mutator frameAlgebraicEvalSlotLeaf frames every slot leaf; the kernel rejects the mutant', () => {
    const m = CLEAN_TWIN_MUTATORS.find(x => x.name === 'frameAlgebraicEvalSlotLeaf')
    assert.ok(m !== undefined)
    assert.equal(mutatorCategoryOf(m.name), 'eval_frame')
    for (const mode of ['same_exchange', 'stored'] as const) {
      const b = build({ mode })
      assert.equal(reasonOf(run(b)), 'confirmed')
      const r = m.mutate({ kind: 'oracle_input', oracle: 'algebraic_eval', input: b.input })
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const mutant: Input = (r.mutated as { input: Input }).input
      assert.deepEqual(mutant.frame, { before: '"', after: '"' })
      assert.equal(mutant.control.literal, '"kovo-inert-literal"')
      const sepTwin = mutant.challenges[0]!.separatorTwin as { delivery: Delivery }
      const [l, r0] = b.operands[0]!
      const leaves = (req(sepTwin.delivery).request as Extract<Arm['request'], { kind: 'decoded' }>)
        .leaves
      assert.equal(
        leaves.find(x => x.path === SLOT)!.value,
        `"${l}${mutant.challenges[0]!.separator}${r0}"`,
      )
      const v = evaluateAlgebraicEvalEffect(b.probeId, mutant as AlgebraicEvalEffectInput)
      assert.equal(reasonOf(v), 'separator_twin_framed')
      // Already framed: the mutator skips rather than returning its input as a mutant.
      assert.equal(m.mutate(r.mutated).applied, false)
    }
  })
})
