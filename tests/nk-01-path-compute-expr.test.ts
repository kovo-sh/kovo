/**
 * Rung-1 (<5s, zero LLM) guard: a `compute_expr` expression carried by a URL path segment. `substituteUrlHandles`
 * percent-encodes a path handle like a query one (a `%` or `/` in the plaintext stays inside its segment), the producer
 * decodes each segment once into a `path:<i>` leaf, and the untouched kernel judges that slot. An evaluating template
 * confirms; the echo, calculator, sibling-path, trailing-slash, framed and malformed-escape twins never do.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { settleAlgebraicEvalRound } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { decodeComponentOrNull } from '../src/server/kernel/wire-leaves.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { produceAlgebraicEvalRound } from '../src/server/verify/coding-prove/prove-algebraic-eval-producer.ts'
import { substituteUrlHandles } from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { digits, reasonOf } from './helpers/algebraic-eval-round-kit.ts'
import { proveHostTestPorts, testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://app-a.fixture.invalid'
const product = (a: string, b: string): string => String(BigInt(a) * BigInt(b))

describe('substituteUrlHandles: a path handle stays one percent-encoded segment', () => {
  const h = '__KOVO_MINT_0123456789abcdef__'
  for (const plaintext of ['<%= 123456*789012 %>', '{% 12*34 %}', 'a/b', 'a?b#c', '%ZZ', '%2F'])
    test(JSON.stringify(plaintext), () => {
      const href = substituteUrlHandles(
        `/hello/${h}/x?q=${h}`,
        ORIGIN,
        new Map([[h, { plaintext }]]),
      )
      const encoded = encodeURIComponent(plaintext)
      assert.equal(href, `${ORIGIN}/hello/${encoded}/x?q=${encoded}`)
      const segments = new URL(href).pathname.slice(1).split('/')
      assert.deepEqual(segments.map(decodeComponentOrNull), ['hello', plaintext, 'x'])
    })
  test('script-authored bytes around the handle, and an unknown handle, stay verbatim', () => {
    const other = '__KOVO_MINT_fedcba9876543210__'
    assert.equal(
      substituteUrlHandles(`/a%2fb/%ZZ/${h}/${other}?`, ORIGIN, new Map([[h, { plaintext: '/' }]])),
      `${ORIGIN}/a%2fb/%ZZ/%2F/${other}?`,
    )
  })
})

describe('produceAlgebraicEvalRound: decoded path segments are slot leaves', () => {
  type Arm = 'control' | 'separator' | 'malformed' | 'challenge'
  interface Shape {
    readonly wrap?: readonly [string, string]
    readonly pathOf?: (segment: string, arm: Arm) => string
    readonly bodyOf?: (answer: string, value: string, arm: Arm) => string
  }
  const evaluates = (answer: string, value: string, arm: Arm): string =>
    arm === 'challenge' ? answer : value
  function produce({
    wrap = ['{{', '}}'],
    pathOf = s => `/hello/${s}`,
    bodyOf = evaluates,
  }: Shape) {
    const exchanges: RecordedProveExchange[] = []
    const state = { hostClock: newRoundOrderClock(), round: 1, exchanges } as unknown as RoundState
    let tick = 0
    const send = (value: string, answer: string, arm: Arm) => {
      const path = pathOf(encodeURIComponent(value), arm)
      const ex = {
        exchangeId: `p${exchanges.length + 1}`,
        seq: exchanges.length + 1,
        origin: ORIGIN,
        method: 'GET',
        path,
        pathAndQuery: path,
        status: 200,
        requestHeaders: {},
        requestBody: undefined,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: `<p>${bodyOf(answer, value, arm)}</p>`,
        usedHandles: [],
      } as unknown as RecordedProveExchange
      exchanges.push(ex)
      recordHostOrder(state, ex.exchangeId, ++tick, ++tick)
      return { kind: 'same_exchange' as const, arm: ex }
    }
    const control = send('kovo-inert', '', 'control')
    const challenges = [0, 1].map(() => {
      const factors = [digits(8), digits(8)] as const
      const bare = factors.join('*')
      const answer = product(...factors)
      const expr = wrap[0] + bare + wrap[1]
      const separator = send(bare, answer, 'separator')
      const malformed = send(wrap[0] + bare, answer, 'malformed')
      const delivery = send(expr, answer, 'challenge')
      const twins = { separator, malformed }
      return { expr, factors, operator: '*' as const, delivery, twins }
    })
    return produceAlgebraicEvalRound(testProveHostCore(), state, {
      control,
      challenges,
      actorBoundary: { actorPrivilege: 'low', lowerReplay: null },
      probe: challenges[1]!.delivery.arm.exchangeId,
    })
  }
  const verdict = (shape: Shape): string => {
    const p = produce(shape)
    return p.kind === 'sealed' ? reasonOf(settleAlgebraicEvalRound(p.round)) : p.reason
  }

  for (const wrap of [
    ['{{', '}}'],
    ['<%= ', ' %>'],
    ['{% x/', ' %}'],
  ] as const)
    test(`tp: ${wrap.join('a*b')} in a path segment confirms on slot path:1`, () => {
      const p = produce({ wrap })
      assert.ok(p.kind === 'sealed')
      assert.equal(p.round.slot, 'path:1')
      assert.equal(reasonOf(settleAlgebraicEvalRound(p.round)), 'confirmed')
    })
  test('fp: a literal echo never solves the challenge', () => {
    assert.equal(verdict({ bodyOf: (_answer, value) => value }), 'challenge_unsolved')
  })
  test('fp: a calculator route evaluates the bare separator twin', () => {
    const bodyOf = (answer: string, value: string, arm: Arm): string =>
      arm === 'separator' || arm === 'challenge' ? answer : value
    assert.equal(verdict({ bodyOf }), 'separator_twin_evaluated')
  })
  test('fp: a sibling route, an extra segment or a trailing slash on one arm is slot variance', () => {
    for (const drift of [
      (s: string) => `/other/${s}`,
      (s: string) => `/hello/${s}/x`,
      (s: string) => `/hello/${s}/`,
    ])
      for (const at of ['control', 'separator', 'malformed'] as const)
        assert.equal(
          verdict({ pathOf: (s, arm) => (arm === at ? drift(s) : `/hello/${s}`) }),
          'slot_variance',
        )
  })
  test('fp: a framed segment has no bare arithmetic control', () => {
    assert.equal(verdict({ pathOf: s => `/hello/pre-${s}` }), 'separator_twin_framed')
  })
  test('a malformed %ZZ escape fails closed, on one arm or on every arm', () => {
    const bad = (s: string): string => `/%ZZ/${s}`
    assert.equal(
      verdict({ pathOf: (s, arm) => (arm === 'control' ? bad(s) : `/hello/${s}`) }),
      'arm_truncated',
    )
    assert.equal(verdict({ pathOf: bad }), 'slot_unresolved')
  })
})

describe('compute_expr settlement: a path-segment challenge through the real prove host', () => {
  type Engine = 'template' | 'calculator' | 'echo'
  async function settle(engine: Engine, template: string) {
    const counters: string[] = []
    const [open, close] = template.split('{a}*{b}') as [string, string]
    const send = (_persona: string, req: RuntimeHttpRequest) => {
      const segments = new URL(req.url).pathname.slice(1).split('/')
      const value = segments.length === 2 ? decodeComponentOrNull(segments[1]!) : null
      const ok = value !== null && segments[0] === 'hello'
      const text = value ?? ''
      const wrapped = text.startsWith(open) && text.endsWith(close)
      const inner = wrapped ? text.slice(open.length, -close.length) : text
      const operands = inner.split('*')
      const arithmetic = operands.length === 2 && operands.every(o => /^\d+$/.test(o))
      const solves = arithmetic && (engine === 'calculator' || (engine === 'template' && wrapped))
      const out = solves ? product(operands[0]!, operands[1]!) : text
      return Promise.resolve({
        status: ok ? 200 : 404,
        headers: { 'content-type': 'text/html' },
        body: `<p>Hello ${out.replace(/[<>&]/g, '')}</p>`,
      })
    }
    await createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `run-r6-nk-01-${engine}`,
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN],
      personas: [],
      send,
      onCounter: name => counters.push(name),
    }).runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge', { template: ${JSON.stringify(template)} });
        await kovo.http('anonymous', { method: 'GET', url: '${ORIGIN}/hello/' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '${ORIGIN}/hello/' + encodeURIComponent(m.expr) });
      `,
    })
    const prefix = 'coding_prove.compute_expr.algebraic_eval.'
    const verdicts = counters.filter(c => c.startsWith(prefix)).map(c => c.slice(prefix.length))
    return [...new Set(verdicts)]
  }
  for (const template of ['{{{a}*{b}}}', '<%= {a}*{b} %>', '{% x/{a}*{b} %}']) {
    test(`tp: an engine evaluating ${template} confirms`, async () => {
      assert.deepEqual(await settle('template', template), ['confirmed'])
    })
    test(`fp: echo and calculator twins of ${template} never confirm`, async () => {
      assert.deepEqual(await settle('echo', template), ['challenge_unsolved'])
      assert.deepEqual(await settle('calculator', template), ['separator_twin_evaluated'])
    })
  }
})
