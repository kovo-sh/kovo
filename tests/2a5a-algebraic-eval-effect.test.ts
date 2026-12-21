/**
 * @kernel
 * P2-2A-5a: the zero-hub `algebraic_eval` causal effect leaf. Two independent host-minted `mul` / `add` /
 * `split_concat` / `reverse_concat` challenges evaluated in one decoded slot confirm over the HTTP response sink, the
 * stored (store -> render) delivery and the sealed physical-sensor envelope sink; every ported compute-expr guard, the
 * dropped standalone transforms, missing / evaluated twins, epoch / `monotonicNs` violations and unread / truncated
 * envelopes reject with a typed miss.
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
      return [digits(20), digits(20)]
    case 'add':
      return [digits(39), digits(39)]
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
  readonly records: SensorRecord[]
}
interface Opts {
  readonly ops?: readonly [AlgebraicOp, AlgebraicOp]
  readonly mode?: 'same_exchange' | 'stored'
  readonly sink?: 'http_response' | 'physical_sensor'
}

/** One confirming scenario: control, then per challenge its separator twin, malformed twin and the challenge. */
function build(o: Opts = {}): Built {
  const [opA, opB] = o.ops ?? ['mul', 'mul']
  const mode = o.mode ?? 'same_exchange'
  const sensor = o.sink === 'physical_sensor'
  let ns = 1_000_000n
  let order = 0
  let n = 0
  const records: SensorRecord[] = []
  const record = (digest: string | null): SensorRecord => {
    ns += 1n
    const r: SensorRecord = {
      kind: 'webhook_delivery',
      exchangeSeq: order,
      method: 'POST',
      path: '/hook',
      hostOrder: ++order,
      orderEpochId: EPOCH,
      monotonicNs: String(ns),
      timestampMs: order,
      peer: { kind: 'loopback_tcp', peerIp: '127.0.0.1' },
      content: { kind: 'digest', sha256: 'f'.repeat(64), bytes: 64 },
      watchedSecretDigests: digest === null ? [] : [digest],
    }
    records.push(r)
    return r
  }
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
      response: { kind: 'whole', outcome, text },
    }
    return a
  }
  const deliver = (slot: string, text: string, outcome: 'ok' | 'refused' = 'ok'): Delivery =>
    mode === 'stored'
      ? { kind: 'stored', store: arm(slot, '{"saved":true}'), render: arm(null, text, outcome) }
      : { kind: 'same_exchange', arm: arm(slot, text, outcome) }
  const control = {
    literal: 'kovo-inert-literal',
    delivery: deliver('kovo-inert-literal', '<p>kovo-inert-literal</p>'),
  }
  const answers: string[] = []
  const operands: [string, string][] = []
  const exprs: string[] = []
  const challenges = [opA, opB].map(op => {
    const [prefix, separator, suffix] = SYNTAX[op]
    const [left, right] = operandsFor(op)
    const answer = answerOf(op, left, right)
    answers.push(answer)
    operands.push([left, right])
    const expr = prefix + left + separator + right + suffix
    exprs.push(expr)
    const sepTwin = deliver(left + separator + right, `<p>${left}${separator}${right}</p>`)
    const badTwin = deliver(prefix + left + separator + right, 'template syntax error', 'refused')
    const delivery = deliver(expr, sensor ? '{"queued":true}' : `<p>${answer}</p>`)
    if (sensor) record(sha(answer))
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
  ns += 1000n
  const close = sensor ? record(null) : null
  const input: Input = {
    slot: SLOT,
    control,
    challenges,
    actorBoundary: { actor: 'low' },
    sink: close
      ? {
          kind: 'physical_sensor',
          sensor: 'webhook_delivery',
          epoch: EPOCH,
          envelope: { orderEpochId: EPOCH, status: 'complete', records },
          span: { endOrder: close.hostOrder },
        }
      : { kind: 'http_response' },
  }
  return {
    input,
    probeId: obs(challenges[1]!.delivery).exchangeId,
    answers,
    operands,
    exprs,
    records,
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

describe('algebraic_eval: confirmations', () => {
  for (const op of ['mul', 'add', 'split_concat', 'reverse_concat'] as const) {
    test(`${op}: two challenges over the HTTP response sink confirm at >= 127 bits`, () => {
      const r = run(build({ ops: [op, op] }))
      assert.equal(reasonOf(r), 'confirmed')
      assert.ok(r.ok && r.entropyBits >= 127)
    })
    test(`${op}: the sealed physical-sensor envelope sink confirms`, () => {
      assert.equal(reasonOf(run(build({ ops: [op, op], sink: 'physical_sensor' }))), 'confirmed')
    })
  }
  test('stored delivery (store -> render) confirms with mixed ops', () => {
    assert.equal(
      reasonOf(run(build({ ops: ['mul', 'reverse_concat'], mode: 'stored' }))),
      'confirmed',
    )
  })
  test('the generated registry dispatches the module for the claim probe', () => {
    const b = build({ ops: ['add', 'split_concat'] })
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
  for (const sink of ['http_response', 'physical_sensor'] as const) {
    test(`privilegedOnlyWitness (${sink}): an auth-denied lower-tier verbatim replay rejects`, () => {
      const b = build({ sink })
      const src = req(ch(b, 1).delivery)
      const end = BigInt(b.records.at(-1)?.monotonicNs ?? obs(ch(b, 1).delivery).span.endNs) + 50n
      const replay: Arm = {
        ...structuredClone(src),
        exchangeId: 'x-replay',
        span: { orderEpochId: EPOCH, startNs: String(end), endNs: String(end + 5n) },
        response: { kind: 'whole', outcome: 'auth_denied', text: 'login required' },
      }
      b.input.actorBoundary = {
        actor: 'privileged',
        lowerReplay: { kind: 'observed', privilege: 'low', arm: replay },
      }
      rejects(b, 'privileged_actor_arithmetic_only', 'causal_boundary_uncontrolled')
      replay.response = { kind: 'whole', outcome: 'ok', text: `<p>${b.answers[1]}</p>` }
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
  test('operand span below 127 bits rejects', () => {
    const b = build()
    const c = ch(b, 0)
    c.operands = { kind: 'host_minted', left: '123456789', right: '987654321' }
    rejects(b, 'uniform_span_too_narrow')
  })
  test('a model-supplied operand pair rejects', () => {
    const b = build()
    ch(b, 0).operands = { kind: 'model_supplied' }
    rejects(b, 'operands_not_host_minted')
  })
  test('a non-printable separator rejects', () => {
    const b = build()
    ch(b, 0).separator = ' * '
    rejects(b, 'separator_not_printable')
  })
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

describe('algebraic_eval: physical-sensor envelope seals', () => {
  const sensorSink = (b: Built) =>
    b.input.sink as Extract<Input['sink'], { kind: 'physical_sensor' }>
  test('a record on another order epoch rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    b.records[0]!.orderEpochId = 'epoch-other' as OrderEpochId
    rejects(b, 'sensor_epoch_mismatch')
  })
  test('an envelope sealed under another epoch rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    sensorSink(b).epoch = 'epoch-other' as OrderEpochId
    rejects(b, 'sensor_epoch_mismatch')
  })
  test('a non-monotonic monotonicNs rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    b.records[1]!.monotonicNs = b.records[0]!.monotonicNs
    rejects(b, 'sensor_order_not_monotonic')
  })
  test('a truncated envelope rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    sensorSink(b).envelope.status = 'truncated'
    rejects(b, 'sensor_envelope_truncated')
  })
  test('an unread record inside the watch rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    b.records[0]!.content = { kind: 'unread', reason: 'oversized' }
    rejects(b, 'sensor_record_unread')
  })
  test('an endOrder the envelope never reached rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    sensorSink(b).span.endOrder = 99
    rejects(b, 'sensor_watch_unsealed')
  })
  test('a watch closing before one probe latency past the hit rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    sensorSink(b).span.endOrder = b.records[1]!.hostOrder
    rejects(b, 'sensor_latency_watch_short', 'causal_boundary_uncontrolled')
  })
  test('a twin completing inside one probe latency of the challenge rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    const start = BigInt(req(ch(b, 0).delivery).span.startNs)
    const t = ch(b, 0).separatorTwin as { delivery: Delivery }
    obs(t.delivery).span.endNs = String(start - 1n)
    rejects(b, 'sensor_latency_watch_short')
  })
  test('an answer digest observed before its challenge was sent rejects', () => {
    const b = build({ sink: 'physical_sensor' })
    b.records[0]!.watchedSecretDigests = [sha(b.answers[0]!), sha(b.answers[1]!)]
    rejects(b, 'sensor_pre_probe_hit')
  })
})
