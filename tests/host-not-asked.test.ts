/**
 * An address Kovo did not ask, on the real egress and the real seam send: each reason keeps its own name, and nothing that
 * was refused here counts as sent.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { BrokerCircuitOutcome } from '../src/server/core/coverage/broker-circuit-outcome.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { createV9BrokerWebSocketTransport } from '../src/server/engine/live-egress.ts'
import { proveSendFailureOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realSeamSend } from './helpers/real-seam-send.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const UNREADABLE = 'ftp://127.0.0.1:21'
const UNSENT: BrokerCircuitOutcome = { scope: 'origin', sentState: 'unsent' }
/** The addresses one run tracks (`ORIGIN_STATES_PER_RUN`). */
const TRACKED_ADDRESSES = 4_096

async function scan(t: TestContext) {
  let hits = 0
  const { origin } = await listenDisposable(t, (_req, res) => {
    hits += 1
    res.end('{}')
  })
  const run = realGrant(t, { origins: [origin] })
  const breaker = new OriginBudgetBreaker(resolveHostTimeoutConfig({ maxConsecutiveTimeouts: 1 }))
  const egress = { ...realEgressContext(run), breaker }
  const { send, state } = realSeamSend(run, undefined, egress)
  const upgrade = createV9BrokerWebSocketTransport(egress)
  const failureOf = async (sent: Promise<unknown>): Promise<unknown> => {
    const failure = await sent.then(
      () => null,
      (cause: unknown) => cause,
    )
    assert.ok(failure !== null, 'it was refused')
    return failure
  }
  return {
    ...{ origin, breaker, egress, counters: state.counters, hits: () => hits },
    http: async (to: string): Promise<SeamBrokerRefusal> => {
      const round = { kind: 'no_round', reason: 'test' } as const
      const refusal = await failureOf(send('anonymous', { method: 'GET', url: `${to}/x`, round }))
      assert.ok(refusal instanceof SeamBrokerRefusal, String(refusal))
      return refusal
    },
    /** What the prove host makes of the refused conversation. */
    ws: async (to: string) => {
      const req = { origin: to, pathAndQuery: '/socket', originHeader: to, timeoutMs: 300 }
      const rest = [{ kind: 'hop_lease' }, 'ws-1', 'explore:1', null, RUN_SESSION_CALLER] as const
      return proveSendFailureOf(await failureOf(upgrade(null, req, ...rest)), 'ws')
    },
  }
}

describe('an address Kovo did not ask', () => {
  it('one that stopped answering is an open circuit, over HTTP and WebSocket', async t => {
    const { origin, breaker, http, ws, counters, hits } = await scan(t)
    breaker.recordTimeout(origin)
    const { reason } = breaker.check(origin)
    const refusal = await http(origin)
    assert.equal(
      refusal.message,
      `BROKER_CIRCUIT_OPEN (${reason}): ${origin} — scope=origin`,
      'the text the model reads',
    )
    assert.deepEqual(refusal.circuit, UNSENT)
    assert.deepEqual(proveSendFailureOf(refusal, 'http').circuit, UNSENT)
    assert.equal(counters.get('broker.circuit_open.origin.unsent'), 1)
    assert.deepEqual(await ws(origin), {
      kind: 'no_answer',
      message: `kovo.ws: Host quarantined after consecutive timeouts: ${origin}`,
      reasonCode: 'ws_HOST_QUARANTINED',
      retryAfterMs: null,
      circuit: UNSENT,
    })
    assert.equal(hits(), 0)
  })

  it('a refused WebSocket is not counted as a probe the run sent', async t => {
    const { origin, breaker, ws, egress } = await scan(t)
    breaker.recordTimeout(origin)
    await ws(origin)
    assert.equal(egress.metrics.probesSent, 0)
  })

  it('an HTTP address Kovo cannot read is denied, and no circuit is open', async t => {
    const { http, counters } = await scan(t)
    const refusal = await http(UNREADABLE)
    assert.deepEqual([refusal.error, refusal.reasonCode], ['BROKER_DENIED', 'malformed_origin'])
    assert.match(refusal.message, /origin is not a canonical http\(s\)\/ws\(s\) origin$/)
    assert.equal(refusal.circuit, null)
    assert.equal(counters.get('broker.circuit_open.origin.unsent'), undefined)
  })

  it('a WebSocket address Kovo cannot read is denied, and no timeout is named', async t => {
    const { ws } = await scan(t)
    const failure = await ws(UNREADABLE)
    assert.equal(failure.reasonCode, 'ws_BROKER_DENIED')
    assert.doesNotMatch(failure.message, /timeout/)
    assert.match(failure.message, /origin is not a canonical http\(s\)\/ws\(s\) origin/)
    assert.equal(failure.circuit, null)
  })

  it('one past the addresses a run can track never timed out', async t => {
    const { origin, breaker, http, ws } = await scan(t)
    for (let i = 0; i < TRACKED_ADDRESSES; i += 1) breaker.admit(`http://a${i}.test`)
    const refusal = await http(origin)
    const reason = 'per-run origin tracking ceiling reached'
    assert.equal(refusal.message, `BROKER_CIRCUIT_OPEN (${reason}): ${origin} — scope=origin`)
    const failure = await ws(origin)
    assert.equal(failure.reasonCode, 'ws_BROKER_CIRCUIT_OPEN')
    assert.doesNotMatch(failure.message, /timeout/)
    assert.match(failure.message, /tracking ceiling reached/)
    assert.deepEqual(failure.circuit, UNSENT)
  })
})
