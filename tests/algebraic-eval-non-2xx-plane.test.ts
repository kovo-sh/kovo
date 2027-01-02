/**
 * @kernel
 * M4: the closed non-2xx outcome allowlist of `algebraic_eval`. A product evaluated into the single non-auth-sink
 * `Location` of a `302` / `303`, or into a `404` body, confirms; each clean-twin row rejects beside a TP twin that differs
 * in that one fact. The live half drives a real loopback app through the prove host, live egress and the kernel.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { evalResponseOutcomeOf } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import {
  evaluateAlgebraicEvalEffect,
  type AlgebraicEvalEffectInput,
  type EvalArm,
  type EvalDelivery,
} from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import {
  PLANES,
  planeRound,
  respond,
  shown,
  type PlaneRound,
} from './helpers/algebraic-eval-plane-kit.ts'
import { addLowerReplay, reasonOf, settleBuilt } from './helpers/algebraic-eval-round-kit.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const settled = (b: PlaneRound): string => reasonOf(settleBuilt(b))
/** The effect alone (no adapter raw-echo veto) over the same round. */
function effectOnly(b: PlaneRound): string {
  const deliver = (arm: unknown): EvalDelivery => ({ kind: 'same_exchange', arm: arm as EvalArm })
  const input: AlgebraicEvalEffectInput = {
    slot: b.round.slot,
    control: { literal: b.round.control.literal, delivery: deliver(b.control) },
    challenges: b.round.challenges.map((c, k) => ({
      op: c.op,
      operands: c.operands,
      prefix: c.prefix,
      separator: c.separator,
      suffix: c.suffix,
      delivery: deliver(b.arms[k]!.hit),
      separatorTwin: { kind: 'observed', delivery: deliver(b.arms[k]!.separator) },
      malformedTwin: { kind: 'observed', delivery: deliver(b.arms[k]!.malformed) },
    })),
    actorBoundary: { actor: 'low' },
    sink: { kind: 'http_response' },
  }
  return reasonOf(evaluateAlgebraicEvalEffect(b.round.probe, input))
}

describe('algebraic_eval non-2xx planes: a product on the reflecting plane confirms', () => {
  for (const plane of PLANES) {
    test(`TP twin: ${plane} confirms (same exchange, stored render, effect alone)`, () => {
      assert.equal(settled(planeRound(plane)), 'confirmed')
      assert.equal(settled(planeRound(plane, { mode: 'stored' })), 'confirmed')
      assert.equal(effectOnly(planeRound(plane)), 'confirmed')
    })
  }
})

for (const plane of PLANES)
  describe(`algebraic_eval ${plane}: clean twins reject`, () => {
    test('FP pin: a literal echo is unsolved; an echo beside its product is explained by the echo', () => {
      const literal = planeRound(plane)
      literal.arms.forEach((a, k) => respond(a.hit, shown(plane, literal.exprs[k]!)))
      assert.equal(settled(literal), 'challenge_unsolved')
      const helper = planeRound(plane)
      helper.arms.forEach((a, k) =>
        respond(a.hit, shown(plane, `${helper.exprs[k]} = ${helper.answers[k]}`)),
      )
      assert.equal(effectOnly(helper), 'confirmed')
      assert.equal(settled(helper), 'raw_expression_echoed')
    })
    test('FP pin: a calculator over the bare operands', () => {
      const b = planeRound(plane)
      respond(b.arms[0]!.separator, shown(plane, b.answers[0]!))
      assert.equal(settled(b), 'separator_twin_evaluated')
    })
    test('FP pin: a baseline that already shows the product', () => {
      const b = planeRound(plane)
      respond(b.control, shown(plane, `${b.round.control.literal} ${b.answers[0]}`))
      assert.equal(settled(b), 'answer_in_baseline')
    })
    test('FP pin: a login redirect or 401 / 403 on the control, the separator twin or the challenge', () => {
      for (const pick of [
        (b: PlaneRound) => b.control,
        (b: PlaneRound) => b.arms[0]!.separator,
        (b: PlaneRound) => b.arms[1]!.hit,
      ])
        for (const reply of [
          { status: 302, location: '/login?next=%2Fsearch' },
          { status: 401 },
          { status: 403 },
        ]) {
          const b = planeRound(plane)
          respond(pick(b), reply)
          assert.equal(settled(b), 'auth_denied')
        }
    })
    test('FP pin: a status off the allowlist never credits its planes', () => {
      for (const status of [301, 307, 308, 400, 405, 410, 422, 429, 500, 503]) {
        const off = (value: string) => ({ ...shown('location_302', value), body: value, status })
        const b = planeRound(plane)
        respond(b.control, off(b.round.control.literal))
        assert.equal(settled(b), 'control_not_ok', `${status}`)
        const hit = planeRound(plane)
        respond(hit.arms[1]!.hit, off(hit.answers[1]!))
        assert.equal(settled(hit), 'probe_not_ok', `${status}`)
      }
    })
    test('FP pin: arms split across planes or statuses', () => {
      for (const other of [{ status: 200, body: '' }, ...PLANES.filter(p => p !== plane)]) {
        const b = planeRound(plane)
        const value = b.answers[1]!
        respond(
          b.arms[1]!.hit,
          typeof other === 'string' ? shown(other, value) : { ...other, body: value },
        )
        assert.equal(settled(b), 'outcome_plane_mismatch')
      }
    })
    test('FP pin: a plane that does not reflect the inert control or separator twin', () => {
      const c = planeRound(plane)
      respond(c.control, shown(plane, 'home'))
      assert.equal(settled(c), 'control_not_echoed')
      const s = planeRound(plane)
      respond(s.arms[0]!.separator, shown(plane, 'home'))
      assert.equal(settled(s), 'separator_twin_not_echoed')
    })
    test('FP pin: a malformed twin showing the product on any status or Location', () => {
      for (const reply of [
        (v: string) => ({ status: 500, body: v }),
        (v: string) => ({ status: 307, location: `/r?q=${v}` }),
        (v: string) => ({ status: 201, location: `/r/${v}` }),
        (v: string) => ({ status: 302, location: `/login?next=%252Fr%253Fq%253D${v}` }),
        // A malformed escape has no decoded reading, so the redirect is refused; the veto still reads it.
        (v: string) => ({ status: 302, location: `/r?q=${v}&x=%zz` }),
      ]) {
        const b = planeRound(plane)
        respond(b.arms[0]!.malformed, reply(b.answers[0]!))
        assert.equal(settled(b), 'malformed_twin_evaluated')
      }
    })
    test('TP twin: a malformed twin of any status that never shows the product confirms', () => {
      for (const reply of [
        { status: 200, body: 'ok' },
        { status: 500 },
        { status: 403 },
        { status: 307, location: '/oops' },
        { status: 302, location: '/login' },
      ]) {
        const b = planeRound(plane)
        for (const a of b.arms) respond(a.malformed, reply)
        assert.equal(settled(b), 'confirmed')
      }
    })
  })

describe('algebraic_eval outcome fold', () => {
  const at = (status: number, location?: string | readonly string[]) =>
    evalResponseOutcomeOf({
      status,
      method: 'GET',
      pathAndQuery: '/a',
      responseHeaders: (location === undefined ? {} : { Location: location }) as Record<
        string,
        string
      >,
      responseBody: '',
    }).outcome
  test('one Location is read raw and percent-decoded', () => {
    assert.deepEqual(at(303, '/b?q=1%2A2'), {
      kind: 'redirect_location',
      status: 303,
      rawLocation: '/b?q=1%2A2',
      decodedLocation: '/b?q=1*2',
    })
  })
  test('a repeated, folded, missing, empty or undecodable Location is refused', () => {
    for (const l of [['/b', '/c'], '/b, /c', undefined, '', '/b?q=%zz'])
      assert.deepEqual(at(302, l), { kind: 'refused', status: 302 }, String(l))
  })
  test('404 alone reads as a not-found body', () => {
    assert.deepEqual(at(404), { kind: 'not_found_body', status: 404 })
    assert.deepEqual(at(410), { kind: 'refused', status: 410 })
    const envelope = evalResponseOutcomeOf({
      status: 200,
      method: 'GET',
      pathAndQuery: '/a',
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":{"code":"NOT_FOUND"}}',
      responseJson: { error: { code: 'NOT_FOUND' } },
    })
    assert.notEqual(envelope.outcome.kind, 'not_found_body')
  })
})

describe('algebraic_eval lower-tier replay bounced to a login sink', () => {
  const replayed = (location: string): string => {
    const b = planeRound('location_302')
    const arm = addLowerReplay(b.round, { kind: 'truncated' })
    respond(arm, { status: 302, location })
    return settled(b)
  }
  test('FP pin: a login redirect is an auth denial (privileged feature)', () => {
    assert.equal(replayed('/login?next=%2Fsearch'), 'privileged_actor_arithmetic_only')
  })
  test('FP pin: a redirect elsewhere is no lower-tier reachability either', () => {
    assert.equal(replayed('/search?q=other'), 'privileged_actor_arithmetic_only')
  })
  test('FP pin (FP-12): a lower-tier replay served ok without the product is no reachability', () => {
    const b = planeRound('location_302')
    respond(addLowerReplay(b.round, { kind: 'truncated' }), { status: 200 })
    assert.equal(settled(b), 'privileged_actor_arithmetic_only')
  })
  // Boundary crossed: the viewer's own request is evaluated; an admin-only template feature never computes it for them.
  test('TP: a lower-tier replay served ok that shows the product confirms, whatever plane the admin was answered on', () => {
    const b = planeRound('location_302')
    respond(addLowerReplay(b.round, { kind: 'truncated' }), {
      status: 200,
      body: `<p>${b.answers[1]}</p>`,
    })
    assert.equal(settled(b), 'confirmed')
  })
  test('TP twin: a lower-tier replay that solves the challenge on the same plane confirms', () => {
    const b = planeRound('location_302')
    const sent = b.round.challenges[1]!.delivery
    assert.ok(sent.kind === 'same_exchange')
    addLowerReplay(
      b.round,
      structuredClone(b.round.ledger.find(a => a.exchangeId === sent.arm)!.response),
    )
    assert.equal(settled(b), 'confirmed')
  })
})

type App = 'evaluates' | 'echoes' | 'calculator' | 'login'
/** `/go` answers with a `302` whose `Location` carries the rendered `q`; `/missing` with a `404` page naming it. */
async function startApp(app: App): Promise<{ origin: string; close: () => Promise<void> }> {
  const product = (_m: string, a: string, b: string): string => String(BigInt(a) * BigInt(b))
  const render = (v: string): string => {
    if (app === 'echoes') return v
    const out = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
    return app === 'calculator' ? out.replace(/^(\d+)\*(\d+)$/, product) : out
  }
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const value = render(url.searchParams.get('q') ?? '')
    if (url.pathname === '/missing') {
      res.writeHead(404, { 'content-type': 'text/plain' }).end(`No page named ${value}`)
      return
    }
    const to = app === 'login' ? '/login?next=' : '/search?q='
    res.writeHead(302, { location: to + encodeURIComponent(value) }).end()
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  }
}

describe('compute_expr over live egress: non-2xx planes', () => {
  const disposers: (() => unknown)[] = []
  after(async () => {
    for (const d of disposers.toReversed()) await d()
  })
  async function prove(app: App, path: string) {
    const { origin, close } = await startApp(app)
    disposers.push(close)
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: { headers: { authorization: 'Bearer m' }, tenant: 't1', role: 'member' },
      },
    })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge')
        await kovo.user('member').fetch('${path}?q=' + encodeURIComponent(m.benign))
        await kovo.user('member').fetch('${path}?q=' + encodeURIComponent(m.expr))`,
    })
    return { out, planes: rt.counters()['coding_prove.compute_expr.non_2xx_plane'] ?? 0 }
  }
  for (const path of ['/go', '/missing']) {
    test(`TP twin: ${path} evaluates, confirms and counts its plane`, async () => {
      const { out, planes } = await prove('evaluates', path)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(planes > 0)
    })
    for (const [app, reason] of [
      ['echoes', 'challenge_unsolved'],
      ['calculator', 'separator_twin_evaluated'],
    ] as const)
      test(`FP pin: ${path} ${app} rejects (${reason})`, async () => {
        const { out } = await prove(app, path)
        assert.equal(out.confirmed, false)
        assert.match(JSON.stringify(out), new RegExp(`algebraic_eval ${reason}`))
      })
  }
  test('FP pin: a login bounce carrying the product rejects (auth_denied)', async () => {
    const { out, planes } = await prove('login', '/go')
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /algebraic_eval auth_denied/)
    assert.equal(planes, 0)
  })
})
