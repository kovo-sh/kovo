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
  type CitedEvalDelivery,
} from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { rawExpressionEchoExplainsOutput as wireEchoVeto } from '../src/server/kernel/support/compute-expr-wire.ts'
import { produceAlgebraicEvalRound } from '../src/server/verify/coding-prove/prove-algebraic-eval-producer.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  buildAlgebraicRound as build,
  digits,
  observedId,
  reasonOf,
  setText,
  settleBuilt as settle,
  type Draft,
} from './helpers/algebraic-eval-round-kit.ts'
import {
  actorTierBoundary,
  type ActorTier,
  type LowerTierReplay,
} from '../src/server/core/actor-tier.ts'
import { toOutcomeOracleExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
    assert.equal(reasonOf(settle(build({ mode: 'stored' }))), 'confirmed')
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
    const b = build({ mode: 'stored' })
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
  /** The probe's actor tier; `replayed` answers the low persona's verbatim replay of challenge B with `status`. */
  type Actor =
    | Exclude<ActorTier<never>, { kind: 'privileged' }>
    | { kind: 'privileged'; lowerReplay: LowerTierReplay<{ status: number; evaluates: boolean }> }
  /** `frame`: the slot leaf is a serialized-JSON string around every value (invariant static text). */
  function recorded(
    fault: TwinFault,
    frame: readonly [string, string] = ['', ''],
    actor: Actor = { kind: 'low' },
  ) {
    const state = {
      hostClock: newRoundOrderClock(),
      round: 1,
      exchanges: [] as RecordedProveExchange[],
    } as unknown as RoundState
    const exchanges = (state as unknown as { exchanges: RecordedProveExchange[] }).exchanges
    let tick = 0
    const send = (value: string, status: number, body: string): RecordedProveExchange => {
      const requestBody = JSON.stringify({ title: 'hello', tpl: frame[0] + value + frame[1] })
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
        expr: `{{${l}*${r}}}`,
        factors,
        operator: '*' as const,
        delivery: same(ex),
        twins: { separator: same(fault === 'unbound' ? ex : sep), malformed: same(bad) },
      }
    })
    const probe = challenges[1]!.delivery.arm
    const answerB = String(BigInt(challenges[1]!.factors[0]) * BigInt(challenges[1]!.factors[1]))
    const replayOf = ({ status, evaluates }: { status: number; evaluates: boolean }) => ({
      privilege: 'low' as const,
      delivery: {
        kind: 'direct' as const,
        exchange: toOutcomeOracleExchange(
          send(
            (probe.requestJson as { tpl: string }).tpl,
            status,
            `<p>${evaluates ? answerB : 'n/a'}</p>`,
          ),
        ),
      },
    })
    const tierOf = (): ActorTier<ReturnType<typeof replayOf>> => {
      if (actor.kind !== 'privileged') return actor
      const lower = actor.lowerReplay
      return {
        kind: 'privileged',
        lowerReplay:
          lower.kind === 'replayed' ? { kind: 'replayed', replay: replayOf(lower.replay) } : lower,
      }
    }
    const boundary = actorTierBoundary(tierOf())
    const core = { runId: 'run-2d4a1' }
    const p = produceAlgebraicEvalRound(core as unknown as ProveHostCore, state, {
      control: { kind: 'same_exchange', arm: control },
      challenges,
      actorBoundary: boundary,
      probe: probe.exchangeId,
    })
    return p
  }
  const tag = (fault: TwinFault, frame?: readonly [string, string]): string => {
    const p = recorded(fault, frame)
    return p.kind === 'sealed' ? reasonOf(settleAlgebraicEvalRound(p.round)) : p.reason
  }
  test('host twins: the produced round confirms', () => {
    assert.equal(tag('none'), 'confirmed')
  })
  test('a serialized-JSON leaf frame around every value: the producer seals it and the round fails closed', () => {
    const frame = ['{"val":"', '"}'] as const
    const p = recorded('none', frame)
    assert.ok(p.kind === 'sealed')
    assert.deepEqual(p.round.frame, { before: frame[0], after: frame[1] })
    assert.equal(p.round.challenges[0]!.prefix, '{{')
    // Framed twins never show the app's evaluator the bare operator expression (no arithmetic control).
    for (const fault of ['none', 'calculator', 'lenient'] as const)
      assert.equal(tag(fault, frame), 'separator_twin_framed')
  })
  test('a host twin that also evaluates (calculator / lenient parse) rejects', () => {
    assert.equal(tag('calculator'), 'separator_twin_evaluated')
    assert.equal(tag('lenient'), 'malformed_twin_evaluated')
  })
  test('a privileged actor confirms only when the lower tier is evaluated for or no lower persona exists', () => {
    const settled = (
      lowerReplay: LowerTierReplay<{ status: number; evaluates: boolean }>,
    ): string => {
      const p = recorded('none', ['', ''], { kind: 'privileged', lowerReplay })
      return p.kind === 'sealed' ? reasonOf(settleAlgebraicEvalRound(p.round)) : p.reason
    }
    const answered = (status: number, evaluates = false) =>
      settled({ kind: 'replayed', replay: { status, evaluates } })
    assert.equal(answered(200, true), 'confirmed')
    assert.equal(settled({ kind: 'no_lower_persona' }), 'confirmed')
    const code = 'privileged_actor_arithmetic_only'
    for (const status of [200, 400, 401, 404, 424, 500]) assert.equal(answered(status), code)
    for (const cause of ['transport', 'error'] as const)
      assert.equal(settled({ kind: 'replay_failed', cause }), code)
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
        await kovo.users.anon.fetch('${ORIGIN}/q?expr=' + encodeURIComponent(m.benign));
        await kovo.users.anon.fetch('${ORIGIN}/q?expr=' + encodeURIComponent(m.expr));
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
        const render = id => kovo.users.anon.fetch('${ORIGIN}/render?signature=' + id)
        let id = 0
        const store = async body => {
          const res = await kovo.users.anon.fetch('${ORIGIN}/notes', { method: 'POST', json: { body } })
          id = (await res.json()).id
          return res
        }
        await kovo.setup(() => render(0))
        await kovo.control(() => store(m.benign))
        await kovo.probe(() => store(m.expr), { observe: () => render(id) })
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
