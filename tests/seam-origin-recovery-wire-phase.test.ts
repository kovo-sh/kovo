/**
 * Origin-recovery wire phase (< 5s, real broker against a 127.0.0.1 origin): the seam's origin-open recovery
 * re-admits ONLY a refusal the broker raised before the exchange's first dispatch (`wire: 'unsent'`). An origin
 * breaker tripped by the exchange's own 502 (response-capture), or an admission refusal on a later redirect hop of an
 * exchange whose first hop already reached the target, is `wire: 'sent'` and propagates untouched: a possibly
 * state-changing prove request is never silently written twice.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  isTransientOriginOpen,
  sendThroughOriginRecovery,
} from '../src/server/boundary/transport/origin-outage-recovery.ts'

const BACKOFF_MS = 40

/** Loopback origin: `/write` answers `writeStatus`; `/redir` parks until released, then 302s to `/next`. */
async function loopbackOrigin() {
  const hits = new Map<string, number>()
  let writeStatus = 502
  let parked: ServerResponse | null = null
  let onParked: () => void = () => {}
  const server = createServer((req, res) => {
    const path = req.url ?? '/'
    hits.set(path, (hits.get(path) ?? 0) + 1)
    if (path === '/redir') {
      parked = res
      onParked()
      return
    }
    const status = path === '/write' ? writeStatus : path === '/down' ? 502 : 200
    res.writeHead(status, { 'content-type': 'text/plain' })
    res.end(String(status))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    hits: (path: string) => hits.get(path) ?? 0,
    setWriteStatus: (s: number) => void (writeStatus = s),
    parkedArrived: () =>
      new Promise<void>(r => {
        if (parked) r()
        else onParked = r
      }),
    releaseRedirect: () => {
      parked?.writeHead(302, { location: '/next' })
      parked?.end()
    },
    close: () =>
      new Promise<void>(r => {
        server.close(() => r())
        server.closeAllConnections()
      }),
  }
}

async function harness(t: { after: (fn: () => unknown) => void }, backoffMs: number) {
  const o = await loopbackOrigin()
  t.after(() => o.close())
  const broker = new RequestBroker({
    admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }),
    circuit5xxThreshold: 1,
    circuitBackoffBaseMs: backoffMs,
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
  const exchange = (req: Omit<BrokerHttpRequest, 'origin'>) =>
    broker.executeHttp({ origin: o.origin, ...req }, grant, AbortSignal.timeout(3_000))
  return { o, exchange }
}

const policy = { graceMs: 1_000, pollMs: BACKOFF_MS, now: Date.now }

describe('seam origin recovery re-admits only pre-dispatch refusals', () => {
  it('a 502 that trips the origin breaker on response-capture is never re-sent', async t => {
    const h = await harness(t, BACKOFF_MS)
    let waits = 0
    const write = {
      method: 'POST' as const,
      pathAndQuery: '/write',
      body: '{"n":1}',
      hopCustody: 'host_choreography' as const,
      egress: { plane: 'script_http', roundId: null } as const,
    }
    await assert.rejects(
      sendThroughOriginRecovery(
        () => h.exchange(write),
        'unconnected',
        AbortSignal.timeout(2_000),
        policy,
        () => void (waits += 1),
        () => null,
      ),
      e => e instanceof BrokerCircuitOpen && e.scope === 'origin' && e.wire === 'sent',
    )
    assert.equal(h.o.hits('/write'), 1, 'the write reached the target once and was never replayed')
    assert.equal(waits, 0)
  })

  it('an admission refusal before the first dispatch is unsent and re-admits once the breaker half-opens', async t => {
    const h = await harness(t, BACKOFF_MS)
    await assert.rejects(
      h.exchange({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'GET',
        pathAndQuery: '/down',
      }),
      e => e instanceof BrokerCircuitOpen && e.wire === 'sent',
    )
    h.o.setWriteStatus(200)
    let waits = 0
    const out = await sendThroughOriginRecovery(
      () =>
        h.exchange({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          method: 'POST',
          pathAndQuery: '/write',
          body: '{"n":2}',
        }),
      'unconnected',
      AbortSignal.timeout(2_000),
      policy,
      () => void (waits += 1),
      () => null,
    )
    assert.equal(out.status, 200)
    assert.ok(waits >= 1, 'the pre-wire refusal was waited out')
    assert.equal(h.o.hits('/write'), 1, 'only the admitted attempt reached the target')
  })

  it('a redirect hop refused at admission after hop 0 reached the target is stamped sent', async t => {
    const h = await harness(t, 2_000)
    const first = h.exchange({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      method: 'POST',
      pathAndQuery: '/redir',
      body: 'x',
      followRedirects: true,
    })
    await h.o.parkedArrived()
    await assert.rejects(
      h.exchange({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'GET',
        pathAndQuery: '/down',
      }),
      e => e instanceof BrokerCircuitOpen,
    )
    h.o.releaseRedirect()
    const err = await first.then(
      () => assert.fail('the redirect hop must be refused by the open breaker'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof BrokerCircuitOpen && err.scope === 'origin')
    assert.equal(err.wire, 'sent')
    assert.equal(isTransientOriginOpen(err), false)
    assert.equal(h.o.hits('/redir'), 1)
    assert.equal(h.o.hits('/next'), 0)
  })
})
