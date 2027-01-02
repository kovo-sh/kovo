/**
 * Reflex #19 (< 5s, $0, loopback only): a target restart that resets / refuses a prove hop's socket is
 * transport-indeterminate, never a plain proof rejection.
 *
 *   - the seam re-sends only a connect refusal (zero bytes left) of a single-hop request; a mid-flight reset (read or
 *     write: it reached the target) and any loss on a redirect-following exchange propagate (never a silent re-send);
 *   - a residual socket-loss verdict (`ECONNRESET` / `ws_EPIPE` / a `fetch failed` cause code) reaches no prove round,
 *     so it never settles an obligation attempt.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  reachedNoProveRound,
  socketLossOf,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  resendScopeOf,
  sendThroughOriginRecovery,
  type ResendScope,
} from '../src/server/boundary/transport/origin-outage-recovery.ts'
import {
  ProveHttpTransportError,
  settlementTransportRejection,
  transportReasonCodeOf,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'

const ORIGIN = 'http://127.0.0.1:9'
const policy = { graceMs: 1_000, pollMs: 5, now: Date.now }
const socketError = (code: string): Error => Object.assign(new Error(code), { code })
const fetchFailed = (code: string): Error =>
  new TypeError('fetch failed', { cause: socketError(code) })

/** `send` failing with `errs` in order, then answering `ok`. */
function scripted(errs: readonly Error[]) {
  let calls = 0
  const send = async (): Promise<string> => {
    const err = errs[calls]
    calls += 1
    if (err !== undefined) throw err
    return 'ok'
  }
  return { send, calls: () => calls }
}

async function resend(scope: ResendScope, errs: readonly Error[]) {
  const s = scripted(errs)
  const waited: unknown[] = []
  const out = await sendThroughOriginRecovery(
    s.send,
    scope,
    AbortSignal.timeout(2_000),
    policy,
    err => void waited.push(err),
    () => null,
  ).then(
    v => v,
    (e: unknown) => e,
  )
  return { out, calls: s.calls(), waited }
}

describe('socket-loss classification', () => {
  it('reads the structural code on the error or its cause chain, never the message', () => {
    assert.equal(socketLossOf(socketError('ECONNREFUSED')), 'unconnected')
    assert.equal(socketLossOf(socketError('ECONNRESET')), 'mid_flight')
    assert.equal(socketLossOf(fetchFailed('UND_ERR_SOCKET')), 'mid_flight')
    assert.equal(socketLossOf(new Error('socket hang up')), null)
    assert.equal(socketLossOf(socketError('ETIMEDOUT')), null)
    assert.equal(transportReasonCodeOf(fetchFailed('UND_ERR_SOCKET')), 'UND_ERR_SOCKET')
    assert.equal(transportReasonCodeOf(socketError('ECONNRESET')), 'ECONNRESET')
  })

  it('a residual socket-loss http_error verdict reached no prove round (never an attempt)', () => {
    const verdict = (reasonCode: string, errorClass: 'http_error' | 'script_error') => ({
      confirmed: false,
      reasonCode,
      failedStage: 'http_error',
      errorClass,
    })
    for (const code of ['ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'UND_ERR_SOCKET', 'ws_ECONNRESET'])
      assert.equal(reachedNoProveRound(verdict(code, 'http_error')), true, code)
    assert.equal(reachedNoProveRound(verdict('ECONNRESET', 'script_error')), false)
    assert.equal(reachedNoProveRound(verdict('transport_error', 'http_error')), false)
    assert.equal(reachedNoProveRound(verdict('ETIMEDOUT', 'http_error')), false)
  })

  it('a host settlement send lost the same way reached no prove round either', () => {
    const settled = (code: string) =>
      settlementTransportRejection(new ProveHttpTransportError('x', code), '/a', undefined)
    const sends = [
      ...['ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'UND_ERR_SOCKET'],
      ...['BROKER_CIRCUIT_OPEN', 'HOST_QUARANTINED', 'ERR_SQLITE_ERROR'],
    ]
    for (const code of sends.flatMap(c => [c, `ws_${c}`])) {
      const rejection = settled(code)
      assert.equal(rejection.reasonCode, 'settlement_transport_error')
      assert.equal('sendCode' in rejection && rejection.sendCode, code)
      assert.equal(reachedNoProveRound(rejection), true, code)
    }
    for (const code of ['transport_error', 'ETIMEDOUT', 'BROKER_THROTTLED', 'off_scope_origin'])
      assert.equal(reachedNoProveRound(settled(code)), false, code)
  })

  it('the resend scope follows the request shape', () => {
    assert.equal(resendScopeOf(false), 'unconnected')
    assert.equal(resendScopeOf(true), 'unsent')
  })
})

describe('sendThroughOriginRecovery: socket loss within the resend scope', () => {
  it('a single-hop request waits out the restart refusals, then answers', async () => {
    const r = await resend('unconnected', [
      socketError('ECONNREFUSED'),
      fetchFailed('ECONNREFUSED'),
      new BrokerCircuitOpen(ORIGIN, 'refused x5', 'unsent'),
    ])
    assert.equal(r.out, 'ok')
    assert.equal(r.calls, 4)
    assert.equal(r.waited.length, 3)
  })

  it('a mid-flight loss (it reached the target) propagates after the refusals, never re-sent', async () => {
    for (const lost of [socketError('ECONNRESET'), fetchFailed('UND_ERR_SOCKET')]) {
      const r = await resend('unconnected', [socketError('ECONNREFUSED'), lost])
      assert.equal(r.out, lost)
      assert.equal(r.calls, 2, 'the reset exchange is never re-sent')
      assert.equal(r.waited.length, 1)
    }
  })

  it('a redirect-following exchange re-sends no socket loss (it may come from a later hop)', async () => {
    const refused = socketError('ECONNREFUSED')
    const r = await resend('unsent', [refused])
    assert.equal(r.out, refused)
    assert.equal(r.calls, 1)
  })

  it('a connect refusal outlasting the grace propagates unchanged (fail closed)', async () => {
    const errs = Array.from({ length: 1_000 }, () => socketError('ECONNREFUSED'))
    const s = scripted(errs)
    await assert.rejects(
      sendThroughOriginRecovery(
        s.send,
        'unconnected',
        AbortSignal.timeout(2_000),
        { ...policy, graceMs: 30 },
        () => {},
        () => null,
      ),
      e => socketLossOf(e) === 'unconnected',
    )
    assert.ok(s.calls() >= 2 && s.calls() < 50, `${s.calls()} attempts within a 30ms window`)
  })
})

/** Loopback origin whose first `resets` requests are dropped mid-flight (a restarting container), then answer 200. */
async function restartingOrigin(t: TestContext, resets: number) {
  let hits = 0
  const server = createServer((req, res) => {
    hits += 1
    if (hits <= resets) return void req.socket.destroy()
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('up')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const broker = new RequestBroker({
    admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }),
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
  const exchange = (req: Omit<BrokerHttpRequest, 'origin'>) => () =>
    broker.executeHttp({ origin, ...req }, grant, AbortSignal.timeout(3_000))
  return { exchange, hits: () => hits }
}

describe('real broker against a loopback origin that resets mid-flight', () => {
  it('a GET or POST reset mid-flight reaches the target once and is never re-sent', async t => {
    const reqs: ReadonlyArray<Omit<BrokerHttpRequest, 'origin'>> = [
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'GET',
        pathAndQuery: '/api/o',
      },
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'POST',
        pathAndQuery: '/api/o',
        body: '{"n":1}',
      },
    ]
    for (const req of reqs) {
      const origin = await restartingOrigin(t, 1)
      await assert.rejects(
        sendThroughOriginRecovery(
          origin.exchange(req),
          resendScopeOf(false),
          AbortSignal.timeout(2_000),
          policy,
          () => assert.fail('a mid-flight reset is never waited / re-sent'),
          () => null,
        ),
        e => transportReasonCodeOf(e) === 'ECONNRESET',
      )
      assert.equal(origin.hits(), 1, `${req.method} reached the target once, never replayed`)
    }
  })
})
