/**
 * Typed broker circuit outcomes (< 5s, $0): the real prove host -> seam send -> request broker over a 127.0.0.1 origin
 * that drops connections and then recovers.
 *   (a) an origin circuit that refuses a request before it is sent is waited out, and the request goes through once;
 *   (b) a request the target may have received is never sent again, and says so (`in_flight_or_sent`);
 *   (c) the rejection records the circuit's `scope` and `sentState`, and counts as an origin outage, never as a script
 *       or setup defect; a script defect on the same host stays one.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import {
  attemptDispositionOf,
  circuitOutcomeOfProve,
  reachedNoProveRound,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  notAskedRefusal,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  noAnswerError,
  proveSendFailureOf,
  settlementTransportRejection,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** An origin that reads each request, then drops its socket until `recover()`. */
async function droppingOrigin(t: TestContext) {
  const wire: string[] = []
  let dropping = true
  const server = createServer((req, res) => {
    wire.push(`${req.method} ${req.url}`)
    if (dropping) req.socket.destroy()
    else res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    recover: () => void (dropping = false),
    hits: (line: string) => wire.filter(l => l === line).length,
  }
}

/** The real prove stack whose origin circuit opens on the first dropped connection, for `backoffMs`. */
function liveHost(t: TestContext, origin: string, backoffMs: number, graceMs: number) {
  const restore = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: String(graceMs) })
  try {
    const live = exportedArtifactLiveHost(
      origin,
      { alice: 't-a' },
      { alice: 'tok-alice-0123456789' },
      {},
      { circuit5xxThreshold: 1, circuitBackoffBaseMs: backoffMs, circuitBackoffMaxMs: backoffMs },
    )
    t.after(() => live.close())
    return live
  } finally {
    restore[Symbol.dispose]()
  }
}

const sending = (method: string, path: string) => `
  const res = await kovo.users.alice.fetch('${path}', { method: '${method}' })
  throw new Error('answered ' + res.status)`
const prove = (host: ReturnType<typeof liveHost>['host'], script: string) =>
  host.runProofScript({ oracle: 'cross_tenant_read', script })
const gapSlotsOf = (o: ProofScriptOutcome) => o.rejectionFacts?.contractGaps.map(g => g.slot)

describe('a prove on an origin that drops connections and recovers', () => {
  it('(a, b) never replays the dropped write, then waits the open circuit out for the next request', async t => {
    const target = await droppingOrigin(t)
    const { host, counters } = liveHost(t, target.origin, 400, 3_000)

    const cut = await prove(host, sending('POST', '/write'))
    assert.deepEqual(
      circuitOutcomeOfProve(cut),
      { scope: 'origin', sentState: 'in_flight_or_sent' },
      JSON.stringify(cut),
    )
    assert.equal(target.hits('POST /write'), 1)
    assert.equal(counters.get('broker.circuit_open_wait'), undefined, 'a sent request never waits')
    assert.equal(counters.get('broker.circuit_open.origin.in_flight_or_sent'), 1)

    target.recover()
    const next = await prove(host, sending('POST', '/next'))
    assert.match(next.hint ?? '', /answered 200/, JSON.stringify(next))
    assert.ok(
      (counters.get('broker.circuit_open_wait') ?? 0) >= 1,
      'the open circuit was waited out',
    )
    assert.equal(target.hits('POST /next'), 1, 'the refused request reached the target once')
    assert.equal(target.hits('POST /write'), 1, 'recovery never replays the dropped write')
  })

  it('(c) an outage past the grace is an origin outage; a script defect stays a script defect', async t => {
    const target = await droppingOrigin(t)
    const { host, counters } = liveHost(t, target.origin, 60_000, 20)
    await prove(host, sending('GET', '/first'))

    const outage = await prove(host, sending('GET', '/second'))
    assert.equal(outage.reasonCode, 'BROKER_CIRCUIT_OPEN')
    assert.deepEqual(circuitOutcomeOfProve(outage), { scope: 'origin', sentState: 'unsent' })
    assert.equal(target.hits('GET /second'), 0)
    assert.equal(counters.get('broker.circuit_open.origin.unsent'), 1)
    assert.equal(attemptDispositionOf(outage), 'origin_outage')
    assert.equal(reachedNoProveRound(outage), true)
    assert.deepEqual(gapSlotsOf(outage), [], 'an outage leaves no contract slot to the script')

    for (const script of [`throw new Error('my bug')`, `kovo.mint('noSuchKind')`]) {
      const misuse = await prove(host, script)
      assert.equal(circuitOutcomeOfProve(misuse), null)
      assert.match(
        attemptDispositionOf(misuse),
        /^(runtime|preflight)_misuse$/,
        JSON.stringify(misuse),
      )
    }
    const thrown = await prove(host, `throw new Error('my bug')`)
    assert.deepEqual(thrown.rejectionFacts?.witness, { kind: 'round_fault', line: 1 })
    assert.deepEqual(gapSlotsOf(thrown), [])
  })
})

describe('the outcome a failed send carries', () => {
  const ORIGIN = 'http://127.0.0.1:9'
  const refusalOf = (cause: Error) =>
    new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', ORIGIN, 'down', cause)
  const settled = (cause: Error, channel: 'http' | 'ws') =>
    settlementTransportRejection(noAnswerError(proveSendFailureOf(cause, channel)), '/x', undefined)

  it('keeps scope and sent state through the seam refusal, on both channels and in settlement', () => {
    const route = new BrokerCircuitOpen(ORIGIN, 'route 5xx', 'sent', 'route', '/x')
    const quarantine = {
      ...({ kind: 'quarantined', origin: ORIGIN, reason: 'timeouts' } as const),
      hasAnswered: true,
    }
    const cases = [
      [refusalOf(new BrokerCircuitOpen(ORIGIN, '502s', 'unsent')), 'origin', 'unsent'],
      [refusalOf(new BrokerCircuitOpen(ORIGIN, '502s', 'sent')), 'origin', 'in_flight_or_sent'],
      [refusalOf(route), 'route', 'in_flight_or_sent'],
      [notAskedRefusal(quarantine, ORIGIN), 'origin', 'unsent'],
    ] as const
    for (const [refusal, scope, sentState] of cases)
      for (const channel of ['http', 'ws'] as const) {
        assert.deepEqual(refusal.circuit, { scope, sentState })
        assert.deepEqual(proveSendFailureOf(refusal, channel).circuit, { scope, sentState })
        assert.deepEqual(settled(refusal, channel).facts, {
          kind: 'control_or_budget_gap',
          gap: { gap: 'broker_circuit_open', scope, sentState },
        })
      }
  })

  it('names no circuit for a socket error', () => {
    const reset = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    assert.equal(proveSendFailureOf(reset, 'http').circuit, null)
    assert.equal(settled(reset, 'http').facts, undefined)
  })
})
