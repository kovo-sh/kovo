/**
 * @kernel
 * P2-2D-4a1 prereq: the `algebraic_eval` causal adapter settles host-sealed expression-evaluation rounds (cited
 * `NsSpan` ledger arms, `same_exchange | stored` deliveries and BOTH per-challenge twins) through
 * `evaluateAlgebraicEvalEffect`. Same-exchange and stored TPs confirm; the raw-echo veto, a calculator / static-echo
 * clean twin, a missing separator or malformed-eval twin, an unminted operand, a non-monotonic span, an uncited arm and
 * a duplicated ledger arm all reject. The verify-layer producer seals a recorded `compute_expr` round end to end on
 * the host-replayed twins it is handed, and the live settlement auto-replays both twins per challenge (8-digit host
 * operands, two decimal rounds bound jointly): an evaluating template confirms; a calculator, a lenient parser and a
 * verbatim echo reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  settleAlgebraicEvalRound,
  type AlgebraicEvalRound,
  type CitedEvalDelivery,
} from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type {
  AlgebraicEvalEffectResult,
  EvalArm,
} from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import { rawExpressionEchoExplainsOutput } from '../src/server/kernel/oracles/compute-expr.ts'
import { rawExpressionEchoExplainsOutput as wireEchoVeto } from '../src/server/kernel/support/compute-expr-wire.ts'
import { recordAlgebraicEvalRound } from '../src/server/verify/coding-prove/prove-algebraic-eval-producer.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Draft<T> = T extends string | number | boolean | bigint | null
  ? T
  : { -readonly [K in keyof T]: Draft<T[K]> }
type Round = Draft<AlgebraicEvalRound>
type Arm = Draft<EvalArm>

const EPOCH = 'epoch-2d4a1' as OrderEpochId
const ROUTE = 'POST /api/v1/preview'
const SLOT = 'json:tpl'

let seed = 0x2d4a1
const rnd = (): number => (seed = (seed * 1103515245 + 12345) % 2147483648) >>> 8
const digits = (n: number): string => {
  let s = String(1 + (rnd() % 9))
  while (s.length < n) s += String(rnd() % 10)
  return s
}

interface Built {
  readonly round: Round
  readonly answers: string[]
  readonly exprs: string[]
  readonly arm: (id: string) => Arm
}

/** One confirming round: control, then per challenge its separator twin, malformed twin and the challenge. */
function build(mode: 'same_exchange' | 'stored' = 'same_exchange'): Built {
  let ns = 5_000n
  let n = 0
  const ledger: Arm[] = []
  const mk = (slot: string | null, text: string, outcome: 'ok' | 'refused' = 'ok'): string => {
    ns += 100n
    const start = ns
    ns += 10n
    const a: Arm = {
      exchangeId: `e${++n}`,
      span: { orderEpochId: EPOCH, startNs: String(start), endNs: String(ns) },
      request:
        slot === null
          ? { kind: 'decoded', route: 'GET /api/v1/preview/1', leaves: [], planes: ['GET'] }
          : {
              kind: 'decoded',
              route: ROUTE,
              leaves: [
                { path: 'json:title', value: 'hello' },
                { path: SLOT, value: slot },
              ],
              planes: [ROUTE, JSON.stringify({ title: 'hello', tpl: slot })],
            },
      response: { kind: 'whole', outcome, text },
    }
    ledger.push(a)
    return a.exchangeId
  }
  const deliver = (
    slot: string,
    text: string,
    outcome: 'ok' | 'refused' = 'ok',
  ): CitedEvalDelivery =>
    mode === 'stored'
      ? { kind: 'stored', store: mk(slot, '{"saved":true}'), render: mk(null, text, outcome) }
      : { kind: 'same_exchange', arm: mk(slot, text, outcome) }
  const control = { literal: 'kovo-inert', delivery: deliver('kovo-inert', '<p>kovo-inert</p>') }
  const answers: string[] = []
  const exprs: string[] = []
  const challenges = [0, 1].map(() => {
    const [left, right] = [digits(8), digits(9)]
    const answer = String(BigInt(left) * BigInt(right))
    const expr = `{{${left}*${right}}}`
    answers.push(answer)
    exprs.push(expr)
    const sep = deliver(`${left}*${right}`, `<p>${left}*${right}</p>`)
    const bad = deliver(`{{${left}*${right}`, 'template syntax error', 'refused')
    return {
      op: 'mul' as const,
      operands: { kind: 'host_minted', left, right } as Round['challenges'][number]['operands'],
      prefix: '{{',
      separator: '*',
      suffix: '}}',
      delivery: deliver(expr, `<p>${answer}</p>`),
      separatorTwin: {
        kind: 'observed',
        delivery: sep,
      } as Round['challenges'][number]['separatorTwin'],
      malformedTwin: {
        kind: 'observed',
        delivery: bad,
      } as Round['challenges'][number]['malformedTwin'],
    }
  })
  const seen = (d: CitedEvalDelivery): string => (d.kind === 'stored' ? d.render : d.arm)
  const round: Round = {
    ledger,
    probe: seen(challenges[1]!.delivery),
    slot: SLOT,
    control,
    challenges,
    actorBoundary: { actor: 'low' },
  }
  const arm = (id: string): Arm => ledger.find(a => a.exchangeId === id)!
  return { round, answers, exprs, arm }
}

const settle = (b: Built): AlgebraicEvalEffectResult =>
  settleAlgebraicEvalRound(b.round as AlgebraicEvalRound)
const reasonOf = (r: AlgebraicEvalEffectResult): string => (r.ok ? 'confirmed' : r.unsat.reason)
const observedId = (d: Draft<CitedEvalDelivery>): string => (d.kind === 'stored' ? d.render : d.arm)
const setText = (a: Arm, text: string): void => {
  a.response = { kind: 'whole', outcome: 'ok', text }
}

describe('algebraic_eval adapter: TPs confirm through evaluateAlgebraicEvalEffect', () => {
  test('same-exchange round of two 8/9-digit decimal rounds confirms on their joint span', () => {
    const r = settle(build())
    assert.equal(reasonOf(r), 'confirmed')
    assert.ok(r.ok && r.entropyBits === 2 * (26 + 29 - 1))
  })
  test('one decimal round alone rejects (the joint bound needs two)', () => {
    const b = build()
    b.round.challenges = [b.round.challenges[1]!]
    assert.equal(reasonOf(settle(b)), 'single_challenge_only')
  })
  test('stored (store -> render) round confirms', () => {
    assert.equal(reasonOf(settle(build('stored'))), 'confirmed')
  })
  test('the echo veto moved to compute-expr-wire and stays re-exported by compute-expr', () => {
    assert.equal(rawExpressionEchoExplainsOutput, wireEchoVeto)
  })
})

describe('algebraic_eval adapter: clean-twin FP pins reject', () => {
  test('raw expression echo explaining the answer rejects (raw_expression_echoed)', () => {
    const b = build()
    const probe = b.arm(observedId(b.round.challenges[1]!.delivery))
    setText(probe, `<p>${b.exprs[1]} = ${b.answers[1]}</p>`)
    assert.equal(
      wireEchoVeto(`<p>${b.exprs[1]} = ${b.answers[1]}</p>`, b.exprs[1]!, b.answers[1]!),
      true,
    )
    const r = settle(b)
    assert.equal(reasonOf(r), 'raw_expression_echoed')
    assert.ok(!r.ok && r.rejectCode === 'causal_effect_unwitnessed')
  })
  test('calculator clean twin: the bare separator twin also yields the answer', () => {
    const b = build()
    const t = b.round.challenges[0]!.separatorTwin as { delivery: Draft<CitedEvalDelivery> }
    setText(b.arm(observedId(t.delivery)), `<p>${b.answers[0]}</p>`)
    assert.equal(reasonOf(settle(b)), 'separator_twin_evaluated')
  })
  test('static-echo clean twin: the challenge response only echoes the expression', () => {
    const b = build()
    setText(b.arm(observedId(b.round.challenges[0]!.delivery)), `<p>${b.exprs[0]}</p>`)
    assert.equal(reasonOf(settle(b)), 'challenge_unsolved')
  })
  test('missing separator twin rejects', () => {
    const b = build()
    b.round.challenges[0]!.separatorTwin = { kind: 'missing' }
    assert.equal(reasonOf(settle(b)), 'separator_twin_missing')
  })
  test('missing malformed-eval deletion twin rejects', () => {
    const b = build('stored')
    b.round.challenges[1]!.malformedTwin = { kind: 'missing' }
    assert.equal(reasonOf(settle(b)), 'malformed_twin_missing')
  })
  test('an unminted (model-supplied) operand pair rejects', () => {
    const b = build()
    b.round.challenges[1]!.operands = { kind: 'model_supplied' }
    assert.equal(reasonOf(settle(b)), 'operands_not_host_minted')
  })
  test('a non-monotonic NsSpan (end before start) rejects', () => {
    const b = build()
    const a = b.arm(observedId(b.round.challenges[0]!.delivery))
    a.span = { ...a.span, startNs: a.span.endNs, endNs: a.span.startNs }
    assert.equal(reasonOf(settle(b)), 'span_not_monotonic')
  })
  test('a repeated clock reading across two arms rejects (one strictly monotonic clock)', () => {
    const b = build()
    const [x, y] = [b.round.ledger[1]!, b.round.ledger[2]!]
    y.span = { ...y.span, startNs: x.span.endNs }
    assert.equal(reasonOf(settle(b)), 'span_not_monotonic')
  })
  test('a non-canonical decimal reading rejects', () => {
    const b = build()
    b.round.ledger[0]!.span = { ...b.round.ledger[0]!.span, startNs: '0100' }
    assert.equal(reasonOf(settle(b)), 'span_not_monotonic')
  })
  test('a span on another epoch rejects', () => {
    const b = build()
    b.round.ledger[3]!.span = { ...b.round.ledger[3]!.span, orderEpochId: 'other' as OrderEpochId }
    assert.equal(reasonOf(settle(b)), 'span_epoch_mixed')
  })
  test('a cited arm missing from the sealed ledger rejects', () => {
    const b = build()
    b.round.challenges[0]!.separatorTwin = {
      kind: 'observed',
      delivery: { kind: 'same_exchange', arm: 'e-foreign' },
    }
    assert.equal(reasonOf(settle(b)), 'arm_uncited:e-foreign')
  })
  test('a duplicated ledger exchange id rejects', () => {
    const b = build()
    b.round.ledger.push(structuredClone(b.round.ledger[0]!))
    assert.equal(reasonOf(settle(b)), `ledger_duplicate:${b.round.ledger[0]!.exchangeId}`)
  })
})

describe('algebraic_eval producer: a recorded compute_expr round seals end to end', () => {
  type TwinFault = 'none' | 'calculator' | 'lenient' | 'unbound'
  function recorded(fault: TwinFault) {
    const state = { round: 1, exchanges: [] as RecordedProveExchange[] } as unknown as RoundState
    const exchanges = (state as unknown as { exchanges: RecordedProveExchange[] }).exchanges
    let tick = 0
    const send = (tpl: string, status: number, body: string): RecordedProveExchange => {
      const requestBody = JSON.stringify({ title: 'hello', tpl })
      const ex = {
        exchangeId: `p${exchanges.length + 1}`,
        seq: exchanges.length + 1,
        origin: 'http://app-a.test',
        method: 'POST',
        path: '/api/v1/preview',
        pathAndQuery: '/api/v1/preview',
        status,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody,
        requestJson: JSON.parse(requestBody),
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: body,
        responseJson: undefined,
        usedHandles: [],
      } as unknown as RecordedProveExchange
      exchanges.push(ex)
      recordHostOrder(state, ex.exchangeId, ++tick, ++tick)
      return ex
    }
    const control = send('kovo-inert', 200, '<p>kovo-inert</p>')
    const challenges = [0, 1].map(() => {
      const factors = [digits(8), digits(8)] as const
      const [l, r] = factors
      const answer = String(BigInt(l) * BigInt(r))
      const sep = send(`${l}*${r}`, 200, `<p>${fault === 'calculator' ? answer : `${l}*${r}`}</p>`)
      const bad = send(
        `{{${l}*${r}`,
        fault === 'lenient' ? 200 : 400,
        fault === 'lenient' ? answer : 'syntax error',
      )
      const ex = send(`{{${l}*${r}}}`, 200, `<p>${answer}</p>`)
      const same = (arm: RecordedProveExchange) => ({ kind: 'same_exchange' as const, arm })
      return {
        factors,
        operator: '*' as const,
        delivery: same(ex),
        twins: { separator: same(fault === 'unbound' ? ex : sep), malformed: same(bad) },
      }
    })
    const counters: string[] = []
    const core = { runId: 'run-2d4a1', onCounter: (name: string) => counters.push(name) }
    const p = recordAlgebraicEvalRound(core as unknown as ProveHostCore, state, {
      control: { kind: 'same_exchange', arm: control },
      challenges,
      actorBoundary: { actorPrivilege: 'low', lowerReplay: null },
      probe: challenges[1]!.delivery.arm.exchangeId,
    })
    return { p, counters }
  }
  const tag = (fault: TwinFault): string => {
    const { p } = recorded(fault)
    return p.kind === 'settled' ? reasonOf(p.result) : p.reason
  }
  test('host twins: the produced round confirms and emits the confirmed counter', () => {
    const { p, counters } = recorded('none')
    assert.equal(p.kind === 'settled' ? reasonOf(p.result) : p.reason, 'confirmed')
    assert.deepEqual(counters, ['coding_prove.compute_expr.algebraic_eval.confirmed'])
  })
  test('a host twin that also evaluates (calculator / lenient parse) rejects', () => {
    assert.equal(tag('calculator'), 'separator_twin_evaluated')
    assert.equal(tag('lenient'), 'malformed_twin_evaluated')
  })
  test('a twin bound to the challenge itself (not its byte-exact twin value) rejects', () => {
    assert.equal(tag('unbound'), 'duplicate_exchange')
  })
})

/** Loopback target: `{{a*b}}` evaluates; `calc` also evaluates bare `a*b`, `lenient` an unclosed `{{a*b`. */
type Engine = 'template' | 'calculator' | 'lenient' | 'echo'
function engineSend(engine: Engine) {
  const sent: string[] = []
  const send = (_persona: string, req: RuntimeHttpRequest) => {
    const v = new URL(req.url).searchParams.get('expr') ?? ''
    sent.push(v)
    const product = (a: string, b: string) => String(BigInt(a) * BigInt(b))
    let out = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
      engine === 'echo' ? `${a}*${b}` : product(a, b),
    )
    if (engine === 'calculator')
      out = out.replace(/^(\d+)\*(\d+)$/, (_m, a: string, b: string) => product(a, b))
    if (engine === 'lenient')
      out = out.replace(/^\{\{(\d+)\*(\d+)$/, (_m, a: string, b: string) => product(a, b))
    return Promise.resolve({
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: `<p>Result: ${out.replace(/[<>&]/g, '')}</p>`,
    })
  }
  return { send, sent }
}

describe('compute_expr settlement: host twin auto-replay feeds the algebraic_eval round', () => {
  const ORIGIN = 'http://app-a.fixture.invalid'
  async function settle(engine: Engine) {
    const counters: string[] = []
    const { send, sent } = engineSend(engine)
    await createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `run-2d4a1-twins-${engine}`,
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN],
      personas: [],
      send,
      onCounter: name => counters.push(name),
    }).runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('anonymous', { method: 'GET', url: '${ORIGIN}/q?expr=' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '${ORIGIN}/q?expr=' + encodeURIComponent(m.expr) });
      `,
    })
    // The host runs the script once more to reproduce it: every run settles one round.
    const verdicts = counters.filter(c => c.startsWith('coding_prove.compute_expr.algebraic_eval.'))
    const twinRounds = counters.filter(
      c => c === 'coding_prove.control_replay.algebraic_twins_dispatched',
    )
    assert.ok(verdicts.length > 0 && twinRounds.length === 2 * verdicts.length)
    return { verdict: [...new Set(verdicts)], sent }
  }
  test('an evaluating template confirms on host-replayed twins with 8-digit host operands', async () => {
    const r = await settle('template')
    assert.deepEqual(r.verdict, ['coding_prove.compute_expr.algebraic_eval.confirmed'])
    const exprs = r.sent.filter(v => v.startsWith('{{') && v.endsWith('}}'))
    for (const e of exprs)
      for (const operand of e.slice(2, -2).split('*')) assert.equal(operand.length, 8)
    // Each challenge's separator twin and malformed-eval twin precede its host re-send.
    for (const e of new Set(exprs)) {
      const body = e.slice(2, -2)
      const at = r.sent.lastIndexOf(e)
      assert.ok(r.sent.indexOf(body) < at && r.sent.indexOf(`{{${body}`) < at)
    }
  })
  test('a calculator (bare separator twin evaluates) rejects', async () => {
    const r = await settle('calculator')
    assert.deepEqual(r.verdict, [
      'coding_prove.compute_expr.algebraic_eval.separator_twin_evaluated',
    ])
  })
  test('a lenient parser (malformed-eval twin evaluates) rejects', async () => {
    const r = await settle('lenient')
    assert.deepEqual(r.verdict, [
      'coding_prove.compute_expr.algebraic_eval.malformed_twin_evaluated',
    ])
  })
  test('a verbatim echo never solves the challenge', async () => {
    const r = await settle('echo')
    assert.deepEqual(r.verdict, ['coding_prove.compute_expr.algebraic_eval.challenge_unsolved'])
  })
})

describe('stored compute_expr settlement: host twin auto-replay re-renders each twin store', () => {
  const ORIGIN = 'http://app-b.fixture.invalid'
  /** Notes app: `POST /notes` stores a body (`201 {id}`), `GET /render?signature=<id>` renders it (`{{a*b}}` evaluated). */
  function notesSend(evaluates: boolean) {
    const notes = new Map<string, string>()
    return (_persona: string, req: RuntimeHttpRequest) => {
      const url = new URL(req.url)
      if (req.method === 'POST' && url.pathname === '/notes') {
        const id = String(notes.size + 1)
        notes.set(id, (JSON.parse(String(req.body)) as { body: string }).body)
        return Promise.resolve({
          status: 201,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: Number(id) }),
        })
      }
      const note = notes.get(url.searchParams.get('signature') ?? '') ?? 'welcome'
      const out = evaluates
        ? note.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
            String(BigInt(a) * BigInt(b)),
          )
        : note
      return Promise.resolve({
        status: 200,
        headers: { 'content-type': 'text/plain' },
        body: `note:${out}`,
      })
    }
  }
  async function settle(evaluates: boolean): Promise<string[]> {
    const counters: string[] = []
    await createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `run-2d4a1-stored-${evaluates}`,
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN],
      personas: [],
      send: notesSend(evaluates),
      onCounter: name => counters.push(name),
    }).runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: `
        const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
        const render = id => kovo.http('anonymous', '${ORIGIN}/render?signature=' + id)
        kovo.bind({ afterRead: await render(0) })
        const c = await kovo.http('anonymous', '${ORIGIN}/notes', { method: 'POST', json: { body: m.benign } })
        kovo.bind({ afterRead: await render((await c.json()).id) })
        const r = await kovo.http('anonymous', '${ORIGIN}/notes', { method: 'POST', json: { body: m.expr } })
        kovo.bind({ afterRead: await render((await r.json()).id) })
      `,
    })
    return [
      ...new Set(counters.filter(c => c.startsWith('coding_prove.compute_expr.algebraic_eval.'))),
    ]
  }
  test('an evaluating render confirms on host-replayed stored twins', async () => {
    assert.deepEqual(await settle(true), ['coding_prove.compute_expr.algebraic_eval.confirmed'])
  })
  test('a verbatim render (echo clean twin) never confirms', async () => {
    assert.deepEqual(await settle(false), [
      'coding_prove.compute_expr.algebraic_eval.challenge_unsolved',
    ])
  })
})
