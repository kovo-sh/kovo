/**
 * Rung-1 (<5s, `$0`, 127.0.0.1) guards for `kovo.sync` under the broker's per-origin token bucket:
 *   - a 5-arm proof-host burst over the REAL `RequestBroker` at 5 rps, fired right after the bucket was drained, reaches
 *     the loopback server with every arm inside one <50ms window (the arms re-enter the burst's exclusive lease, so the
 *     broker admits them together on token debt instead of pacing them ~200ms apart = ~800ms);
 *   - the debt is bounded to concurrent holder hops: a sequential holder script and non-holder concurrent traffic are
 *     still paced at the configured rps.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { runSessionAssignment } from '../src/server/core/ids/broker-assignment.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const RPS = 5
const WORKER = runSessionAssignment('burst-worker')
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
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
}

const spreadMs = (xs: readonly number[]): number => Math.max(...xs) - Math.min(...xs)

async function harness(t: TestContext) {
  const { origin, arrivals } = await startServer(t)
  const runId = `burst-bucket-${randomUUID()}`
  const broker = new SealedRunBroker({})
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
      hopCustody: 'isolated_prove',
      egress: { plane: 'script_http', roundId: null } as const,
      ...extra,
    }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    originQuiesce: {
      kind: 'bound',
      acquire: (o, signal) =>
        broker.acquireQuiesceHold(
          { runId, assignmentId: WORKER, origin: o },
          signal,
          'exclusive_prove',
        ),
      release: token => broker.releaseQuiesceLease(runId, token),
      snapshot: token => broker.snapshotQuiesceLease(runId, token),
      holdDeadline: token => broker.quiesceHoldDeadline(runId, token),
      renewHold: token => broker.renewQuiesceHold(runId, token),
      assignmentOf: () => WORKER,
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

describe('kovo.sync under a 5-rps origin token bucket', () => {
  it('a 5-arm burst fired on a drained bucket reaches the target within one <50ms window', async t => {
    const { host, arrivals } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        for (let i = 0; i < ${RPS + 1}; i++) await kovo.user('alice').fetch('/drain/' + i)
        const rs = await kovo.sync(Array.from({ length: 5 }, () => () => kovo.user('alice').fetch('/race/redeem', {
          method: 'POST',
          json: { c: 1 },
        })))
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
