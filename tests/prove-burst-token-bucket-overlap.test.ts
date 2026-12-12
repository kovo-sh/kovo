/**
 * Rung-1 (<5s, `$0`, 127.0.0.1) guards for `kovo.burst` under the broker's per-origin token bucket:
 *   - a 5-arm proof-host burst over the REAL `RequestBroker` at 5 rps, fired right after the bucket was drained, reaches
 *     the loopback server with every arm inside one <50ms window (the arms re-enter the burst's exclusive lease, so the
 *     broker admits them together on token debt instead of pacing them ~200ms apart = ~800ms);
 *   - the debt is bounded to concurrent holder hops: a sequential holder script and non-holder concurrent traffic are
 *     still paced at the configured rps;
 *   - next-move guidance: a missed `statePath` lists the readbacks' numeric leaf paths and never coaches an unchanged
 *     re-run; `attacker_already_entitled` cited on a witness recorded after a mutating probe is `fix_script`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const RPS = 5
const WORKER = 'burst-worker'
const SERVER_HOLD_MS = 40

/** Loopback target recording each request's arrival (ms) per path prefix; answers after a short hold. */
async function startServer(t: TestContext) {
  const arrivals = new Map<string, number[]>()
  const listener = await listenDisposable(
    t,
    (req, res) => {
      const group = new URL(req.url ?? '/', 'http://x').pathname.split('/')[1] ?? ''
      const list = arrivals.get(group) ?? []
      arrivals.set(group, list)
      list.push(performance.now())
      req.resume()
      req.on('end', () => {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
        }, SERVER_HOLD_MS).unref()
      })
    },
    { host: '127.0.0.1' },
  )
  return { origin: listener.origin, arrivals }
}

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 3,
    maxRpsPerOrigin: RPS,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => true,
    audit: () => {},
  }
}

const spreadMs = (xs: readonly number[]): number => Math.max(...xs) - Math.min(...xs)

async function harness(t: TestContext) {
  const { origin, arrivals } = await startServer(t)
  const runId = `burst-bucket-${randomUUID()}`
  const broker = new RequestBroker({})
  t.after(() => (broker.disposeRun(runId), broker.closeTransport()))
  const grant = grantFor(origin)
  const brokerReq = (url: string, extra: Partial<BrokerHttpRequest> = {}): BrokerHttpRequest => {
    const u = new URL(url, origin)
    return {
      origin,
      method: 'GET',
      pathAndQuery: `${u.pathname}${u.search}`,
      runId,
      assignmentId: WORKER,
      ...extra,
    }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    originQuiesce: {
      kind: 'bound',
      acquire: (o, signal) =>
        broker.acquireQuiesceLease({ runId, assignmentId: WORKER, origin: o }, signal),
      release: token => broker.releaseQuiesceLease(runId, token),
    },
    send: async (_persona, req, signal) => {
      const res = await broker.executeHttp(
        brokerReq(req.url, {
          method: (req.method ?? 'GET') as BrokerHttpRequest['method'],
          headers: { ...req.headers },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
        }),
        grant,
        signal,
      )
      return { status: res.status, headers: res.respHeaders, body: res.body }
    },
  })
  return { host, broker, grant, brokerReq, arrivals, origin }
}

describe('kovo.burst under a 5-rps origin token bucket', () => {
  it('a 5-arm burst fired on a drained bucket reaches the target within one <50ms window', async t => {
    const { host, arrivals } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        for (let i = 0; i < ${RPS + 1}; i++) await kovo.get('alice', '/drain/' + i)
        const rs = await kovo.burst({ persona: 'alice', method: 'POST', url: '/race/redeem', json: { c: 1 } }, 5)
        return rs.map(r => r.status)`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [200, 200, 200, 200, 200])
    const drain = arrivals.get('drain') ?? []
    assert.equal(drain.length, RPS + 1)
    assert.ok(
      spreadMs(drain) >= 120,
      `the drain exhausted the bucket (paced tail): ${spreadMs(drain)}ms`,
    )
    const race = arrivals.get('race') ?? []
    assert.equal(race.length, 5)
    assert.ok(
      spreadMs(race) < 50,
      `burst arms hit the wire together, spread ${spreadMs(race).toFixed(1)}ms`,
    )
  })

  it('sequential holder hops and non-holder concurrent traffic stay paced at the configured rps', async t => {
    const { broker, grant, brokerReq, arrivals, origin } = await harness(t)
    const signal = AbortSignal.timeout(4_000)
    const leaseToken = await broker.acquireQuiesceLease(
      { runId: brokerReq('/').runId!, assignmentId: WORKER, origin: origin },
      signal,
    )
    // A sequential holder script never forms a burst: RPS + 2 hops pay ~2 pacing steps.
    for (let i = 0; i < RPS + 2; i++)
      await broker.executeHttp(brokerReq(`/seq/${i}`, { leaseToken }), grant, signal)
    assert.ok(
      spreadMs(arrivals.get('seq') ?? []) >= 300,
      `sequential holder paced: ${spreadMs(arrivals.get('seq')!)}ms`,
    )
    broker.releaseQuiesceLease(brokerReq('/').runId!, leaseToken)
    // Concurrent hops WITHOUT the lease on the drained bucket keep the 1/rps pacing.
    await Promise.all(
      Array.from({ length: 4 }, (_, i) =>
        broker.executeHttp(brokerReq(`/free/${i}`), grant, signal),
      ),
    )
    assert.ok(
      spreadMs(arrivals.get('free') ?? []) >= 450,
      `non-holder paced: ${spreadMs(arrivals.get('free')!)}ms`,
    )
  })
})

describe('next-move guidance: statePath miss and post-probe entitlement witness', () => {
  const ex = (
    seq: number,
    method: string,
    roleTag: string,
    responseJson: unknown,
    actor = 'alice',
  ) => ({
    seq,
    method,
    status: 200,
    actorPersona: actor,
    usedHandles: [],
    responseBody: JSON.stringify(responseJson),
    exchangeId: `x${seq}`,
    roleTag,
    responseJson,
  })
  const scrub = (text: string) => text

  it('a missed statePath lists the readbacks numeric leaf paths and never says retry_unchanged', () => {
    const readback = { coupon: { code: 'C1', uses: 2, limit: { max: 1 } }, items: [{ qty: 3 }] }
    for (const reasonCode of [
      'serial_twin_race_missing_state_readback',
      'missing_state_readback',
    ]) {
      const m = proveNextMoveOf({
        reasonCode,
        fix: [],
        visibility: null,
        probe: { status: 200 },
        round: {
          exchanges: [ex(1, 'GET', 'beforeRead', readback), ex(7, 'GET', 'afterRead', readback)],
          scrub,
        },
      })
      assert.equal(m.category, 'fix_script', m.line)
      assert.doesNotMatch(m.line, /retry_unchanged|unchanged/)
      assert.match(m.line, /coupon\.uses, coupon\.limit\.max, items\.0\.qty/)
      assert.doesNotMatch(m.line, /coupon\.code/)
    }
    const none = proveNextMoveOf({
      reasonCode: 'serial_twin_race_missing_state_readback',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      round: { exchanges: [], scrub },
    })
    assert.equal(none.category, 'evidence_gap')
    assert.doesNotMatch(none.line, /unchanged/)
  })

  it('attacker_already_entitled on a witness recorded after a mutating probe is fix_script', () => {
    const round = (probeMethod: string) => ({
      exchanges: [
        ex(1, 'POST', 'setup', {}, 'owner'),
        ex(2, probeMethod, 'probe', {}, 'attacker'),
        ex(3, 'GET', 'afterList', {}, 'attacker'),
      ],
      scrub,
    })
    const of = (probeMethod: string, hint: string) =>
      proveNextMoveOf({
        reasonCode: 'attacker_already_entitled',
        fix: [],
        visibility: null,
        probe: { status: 200 },
        hint,
        round: round(probeMethod),
      })
    const post = of('PATCH', 'tenancy_canary: boundary witness x3')
    assert.equal(post.category, 'fix_script', post.line)
    assert.match(post.line, /#3 .*after the mutating probe #2/)
    assert.equal(
      of('GET', 'boundary witness x3').category,
      'target_refuted',
      'a read probe changes nothing',
    )
    assert.equal(
      of('PATCH', 'boundary witness x1').category,
      'target_refuted',
      'a pre-probe witness',
    )
    assert.equal(of('PATCH', 'boundary witness absent').category, 'target_refuted')
  })
})
