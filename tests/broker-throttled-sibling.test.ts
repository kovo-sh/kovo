/**
 * A rate-limit deferral is not an outage, and a lab fork is not the live target (<5s, loopback only):
 *   (a) `BrokerThrottled` is a sibling of `BrokerCircuitOpen`, and every reader of a broker failure keeps them apart;
 *   (b) a fork's 429s or crash pace and trip that fork alone: its siblings and the live target stay reachable;
 *   (c) clean twins: a dead origin still opens its circuit, a throttled live origin still defers its own traffic, and a
 *       fork that is itself dead or throttled still fails closed on its own lane.
 *
 * (b) and (c) run the real broker against real loopback copies of one app (the live target and two forks).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { hopFailureOf } from '../src/server/boundary/browser/wire-tap-hop-failure.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  brokerFailureDetailOf,
  classifyBrokerFailure,
} from '../src/server/boundary/transport/broker-denial.ts'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  brokerThrottleOf,
} from '../src/server/boundary/transport/broker-types.ts'
import { isTransientOriginOpen } from '../src/server/boundary/transport/origin-outage-recovery.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { probeOriginLiveness } from '../src/server/discovery/providers/phase0/root-probe.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example'

describe('(a) a rate-limit deferral is a sibling of an open circuit', () => {
  const throttle = new BrokerThrottled(ORIGIN, 1_500, 'queue')
  const circuit = new BrokerCircuitOpen(ORIGIN, 'cooling', 'unsent')

  it('neither class is an instance of the other', () => {
    const [t, c]: unknown[] = [throttle, circuit]
    assert.equal(t instanceof BrokerCircuitOpen, false)
    assert.equal(c instanceof BrokerThrottled, false)
    assert.ok(t instanceof BrokerThrottled && t instanceof Error)
    assert.deepEqual(
      [throttle.name, throttle.code, throttle.retryAfterMs, throttle.origin, throttle.wire],
      ['BrokerThrottled', 'BROKER_THROTTLED', 1_500, ORIGIN, 'unsent'],
    )
    assert.equal(brokerThrottleOf(new Error('send failed', { cause: throttle })), throttle)
    assert.equal(brokerThrottleOf(circuit), null)
  })

  it('the failure classifier and the page tap report each as itself', () => {
    assert.deepEqual(classifyBrokerFailure(throttle), { kind: 'throttled', throttle })
    assert.deepEqual(classifyBrokerFailure(circuit), { kind: 'circuit_open', circuit })
    assert.match(
      brokerFailureDetailOf(throttle),
      /^BrokerThrottled retryAfterMs=1500 wire=unsent: /,
    )
    assert.equal(hopFailureOf(throttle).code, 'broker_throttled')
    assert.equal(hopFailureOf(throttle).outcome.disposition, 'budget_exhausted')
    assert.equal(hopFailureOf(circuit).code, 'circuit_open')
    assert.equal(hopFailureOf(circuit).outcome.disposition, 'quarantined')
    assert.deepEqual([throttle, circuit].map(isTransientOriginOpen), [false, true])
  })
})

/** One copy of the app: `/limited` always answers 429, `/down` 502, anything else 200. */
async function startCopy(t: TestContext) {
  const hits: string[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    hits.push(req.url ?? '')
    req.resume()
    if (req.url?.startsWith('/limited')) res.writeHead(429, { 'retry-after': '60' })
    else res.writeHead(req.url === '/down' ? 502 : 200)
    res.end('{}')
  })
  server.on('upgrade', (req, socket) => {
    hits.push(req.url ?? '')
    acceptWsUpgrade(req, socket, null)
    t.after(() => socket.destroy())
  })
  return { origin, hits }
}

async function harness(t: TestContext) {
  const [live, a, b] = await Promise.all([startCopy(t), startCopy(t), startCopy(t)])
  const { origin } = live
  const dialOf = (forkId: string, copy: { readonly origin: string }): RuntimeForkDial => ({
    ...{ forkId, loopbackOrigin: copy.origin, canonicalOrigin: origin },
    ...{ s0Epoch: null, templateId: null },
  })
  const audits: [string, string][] = []
  const grant: Grant = {
    ...{ origin, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
    canRead: o => o === origin,
    audit: (outcome, at) => void audits.push([outcome, at]),
  }
  const broker = new SealedRunBroker({ circuit5xxThreshold: 3 })
  t.after(() => broker.closeTransport())
  const runId = `s2-${randomUUID()}`
  const get = async (pathAndQuery: string, forkDial?: RuntimeForkDial): Promise<number> => {
    const { status } = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin, method: 'GET', pathAndQuery, runId, timeoutMs: 2_000 },
        ...(forkDial ? { forkDial } : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    return status
  }
  const upgrade = async (forkDial: RuntimeForkDial | null): Promise<number | null> => {
    const res = await broker.probeWebsocket(
      {
        ...{ origin, pathAndQuery: '/socket', originHeader: origin, sendMessages: [] },
        ...{ maxFrames: 1, maxBytes: 1_024, timeoutMs: 300, secrets: [] },
        custody: {
          ...{ kind: 'run', runId, roundId: null, lane: null, assignmentId: null },
          ...{ allowSessionDestructive: false, forkDial },
        },
      },
      grant,
      AbortSignal.timeout(3_000),
    )
    return res.upgradeStatus
  }
  /** Two throttled routes with no admitted answer between them: an origin-wide `Retry-After: 60`. */
  const exhaust = async (dial?: RuntimeForkDial) => {
    for (const path of ['/limited/one', '/limited/two']) assert.equal(await get(path, dial), 429)
  }
  /** The third consecutive 502 opens the circuit. */
  const crash = async (dial?: RuntimeForkDial) => {
    for (let i = 0; i < 2; i += 1) assert.equal(await get('/down', dial), 502)
    await assert.rejects(get('/down', dial), BrokerCircuitOpen)
  }
  const forkA = dialOf('fork-a', a)
  const forkB = dialOf('fork-b', b)
  return {
    ...{ live, a, b, origin, forkA, forkB, dialOf, audits, broker, grant, runId, get },
    ...{ upgrade, exhaust, crash },
  }
}

const throttledAt = (origin: string) => (err: unknown) => {
  assert.ok(err instanceof BrokerThrottled, `expected BrokerThrottled, got ${String(err)}`)
  assert.equal(err.origin, origin, 'a deferral names the canonical origin, never the forwarder')
  assert.ok(err.retryAfterMs > 2_000)
  return true
}

describe('(b) a fork paces and trips only itself', () => {
  it("one fork's 429 cooldown never defers its sibling or the live target", async t => {
    const h = await harness(t)
    await h.exhaust(h.forkA)
    await assert.rejects(h.get('/ok', h.forkA), throttledAt(h.origin))
    assert.deepEqual(await Promise.all([h.get('/ok', h.forkB), h.get('/ok')]), [200, 200])
    assert.deepEqual([h.a.hits.includes('/ok'), h.b.hits, h.live.hits], [false, ['/ok'], ['/ok']])
  })

  it("one fork's crash never opens the circuit of its sibling or the live target", async t => {
    const h = await harness(t)
    await h.crash(h.forkA)
    await assert.rejects(h.get('/ok', h.forkA), BrokerCircuitOpen)
    assert.equal(h.broker.isCircuitOpen(h.origin), false)
    assert.deepEqual(await Promise.all([h.get('/ok', h.forkB), h.get('/ok')]), [200, 200])
    const opened = h.audits.filter(([outcome]) => outcome === 'circuit_open')
    assert.deepEqual(opened, [['circuit_open', h.origin]], 'the audit names the canonical origin')
  })

  it("a fork WebSocket upgrade is admitted beside the live target's cooldown, a live one is not", async t => {
    const h = await harness(t)
    await h.exhaust()
    assert.equal(await h.upgrade(h.forkA), 101)
    assert.equal(h.a.hits.at(-1), '/socket')
    await assert.rejects(h.upgrade(null), throttledAt(h.origin))
  })

  it('a new fork on a reused port, or a finished run, leaves no stale state behind', async t => {
    const h = await harness(t)
    await h.crash(h.forkA)
    assert.equal(h.broker.isCircuitOpen(h.a.origin), true)
    assert.equal(await h.get('/ok', h.dialOf('fork-c', h.a)), 200)
    await h.crash(h.forkB)
    h.broker.disposeRun(h.runId)
    for (const copy of [h.a, h.b])
      assert.equal(
        h.broker.hasOriginAnswered(copy.origin) || h.broker.isCircuitOpen(copy.origin),
        false,
      )
  })
})

describe('(c) clean twins: real protection holds', () => {
  it('a throttled live origin defers its own traffic, never as an outage', async t => {
    const h = await harness(t)
    await h.exhaust()
    await assert.rejects(h.get('/ok'), throttledAt(h.origin))
    assert.equal(h.broker.isCircuitOpen(h.origin), false)
    assert.equal(h.live.hits.includes('/ok'), false, 'the deferral sent nothing')
    assert.equal(await h.get('/ok', h.forkA), 200)
  })

  it('a dead live origin opens its circuit and stops traffic before the wire', async t => {
    const h = await harness(t)
    await h.crash()
    assert.equal(h.broker.isCircuitOpen(h.origin), true)
    await assert.rejects(
      h.get('/ok'),
      (err: unknown) => err instanceof BrokerCircuitOpen && err.wire === 'unsent',
    )
    assert.equal(h.live.hits.includes('/ok'), false)
  })

  it('a throttled liveness probe stops as throttled, never as a dead or circuit-open origin', async t => {
    const h = await harness(t)
    await h.exhaust()
    const { broker, grant, runId, origin } = h
    const signal = AbortSignal.timeout(4_000)
    const params = { broker, grant, signal, runId, assignmentId: 'probe', onExchange: () => 'ex' }
    const ledger = { requestsUsed: 0, ceiling: 10, truncations: [] }
    const probe = await probeOriginLiveness(params, origin, ledger, 1_000)
    assert.ok(probe.kind === 'stopped')
    assert.equal(probe.reason, 'throttled')
    assert.deepEqual(probe.requests, [], 'a deferral before the first dispatch lists no request')
  })
})
