/**
 * Broker origin breaker vs in-flight echoes and application answers (real broker against a 127.0.0.1 origin):
 *   - a concurrent burst of 502s that trips the breaker opens it ONCE; the in-flight echoes that land while it is open
 *     never bump `consecutiveOpens` (no liveness loss), and only a failure after the backoff expiry re-opens it;
 *   - any application answer (4xx, plain 500) between two opens proves the origin alive and restarts the sequence,
 *     while an origin that only answers 503 across the backoff still loses liveness.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { BrokerLoadEvent, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  type OriginLivenessLoss,
  OriginLivenessMonitor,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const BACKOFF_MS = 40
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/** A loopback origin answering `status`; while `holdFor > 0` it parks responses until that many requests arrived. */
async function loopbackOrigin() {
  let status = 502
  let holdFor = 0
  const parked: ServerResponse[] = []
  const answer = (res: ServerResponse) => {
    res.writeHead(status, { 'content-type': 'text/plain' })
    res.end(String(status))
  }
  const server = createServer((_req, res) => {
    if (holdFor <= 0) return answer(res)
    parked.push(res)
    if (parked.length < holdFor) return
    holdFor = 0
    for (const r of parked.splice(0)) answer(r)
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    set: (s: number) => void (status = s),
    holdUntil: (n: number) => void (holdFor = n),
    close: () =>
      new Promise<void>(r => {
        server.close(() => r())
        server.closeAllConnections()
      }),
  }
}

async function harness(t: { after: (fn: () => unknown) => void }, runId: string) {
  const o = await loopbackOrigin()
  t.after(() => o.close())
  const broker = new SealedRunBroker({
    admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }),
    circuit5xxThreshold: 5,
    circuitBackoffBaseMs: BACKOFF_MS,
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin: o.origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === o.origin,
    audit: () => {},
  }
  const send = async (): Promise<number | 'open'> => {
    const req = {
      origin: o.origin,
      method: 'GET' as const,
      pathAndQuery: '/health',
      runId,
      hopCustody: 'host_choreography' as const,
      egress: { plane: 'script_http', roundId: null } as const,
    }
    try {
      return (await broker.executeHttp(req, grant, AbortSignal.timeout(4_000))).status
    } catch (err) {
      if (err instanceof BrokerCircuitOpen) return 'open'
      throw err
    }
  }
  const sendSeq = async (n: number) => {
    const out: Array<number | 'open'> = []
    for (let i = 0; i < n; i++) out.push(await send())
    return out
  }
  const events: BrokerLoadEvent[] = []
  const losses: OriginLivenessLoss[] = []
  const monitor = new OriginLivenessMonitor({
    target: o.origin,
    onLost: l => void losses.push(l),
    // A dead origin never answers the restart grace: the second open settles straight into a loss.
    awaitRecovery: async () => ({ kind: 'unrecovered', lastError: 'no answer', attempts: 1 }),
    counter: () => {},
  })
  t.after(() => monitor.dispose())
  t.after(
    brokerLoadEventFeed.subscribe(runId, e => {
      events.push(e)
      monitor.observe(e)
    }),
  )
  const opens = () =>
    events.filter(e => e.kind === 'broker.origin_breaker_open').map(e => e.consecutiveOpens)
  return { o, broker, send, sendSeq, opens, losses }
}

describe('origin breaker: in-flight echoes never count as a re-open', () => {
  it('10 concurrent 502s open once; only a post-backoff failure re-opens (consecutiveOpens 2 = 1 loss)', async t => {
    const h = await harness(t, 'run-esa-echo-burst')
    h.o.holdUntil(10)
    const burst = await Promise.all(Array.from({ length: 10 }, () => h.send()))
    assert.equal(burst.length, 10)
    assert.ok(burst.includes('open'), 'the burst trips the breaker')
    assert.deepEqual(h.opens(), [1], 'one open for the whole in-flight burst')
    assert.equal(h.broker.getCircuitState(h.o.origin).consecutiveOpens, 1)
    assert.equal(h.losses.length, 0, 'one open may be a blip')

    await sleep(BACKOFF_MS * 1.5)
    const after = await h.sendSeq(5)
    assert.equal(after[0], 'open', 'the half-open probe failed: the breaker re-opens on it')
    assert.deepEqual(h.opens(), [1, 2])
    await sleep(0) // the recovery watch settles asynchronously
    assert.equal(h.losses.length, 1)
    assert.equal(h.losses[0]!.consecutiveOpens, 2)
    assert.equal(h.losses[0]!.status, 502)
  })
})

describe('origin breaker: an application answer between opens restarts the backoff sequence', () => {
  for (const answer of [404, 500]) {
    it(`5x502 -> backoff -> HTTP ${answer} -> 5x502 re-opens with consecutiveOpens 1 (no loss)`, async t => {
      const h = await harness(t, `run-esa-answer-${answer}`)
      assert.deepEqual(await h.sendSeq(5), [502, 502, 502, 502, 'open'])
      await sleep(BACKOFF_MS * 1.5)
      h.o.set(answer)
      assert.equal(await h.send(), answer, 'the origin answered: it is alive')
      assert.equal(h.broker.getCircuitState(h.o.origin).consecutiveOpens, 0)
      h.o.set(502)
      assert.deepEqual(await h.sendSeq(5), [502, 502, 502, 502, 'open'])
      assert.deepEqual(h.opens(), [1, 1])
      assert.equal(h.losses.length, 0)
    })
  }

  it('continuous 503s across the backoff still lose liveness exactly once', async t => {
    const h = await harness(t, 'run-esa-dead-503')
    h.o.set(503)
    assert.deepEqual(await h.sendSeq(5), [503, 503, 503, 503, 'open'])
    await sleep(BACKOFF_MS * 1.5)
    assert.equal(await h.send(), 'open')
    assert.deepEqual(h.opens(), [1, 2])
    await sleep(0) // the recovery watch settles asynchronously
    assert.equal(h.losses.length, 1)
    assert.equal(h.losses[0]!.status, 503)
  })
})
