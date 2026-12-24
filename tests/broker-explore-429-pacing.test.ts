/**
 * Gate-2 explore 429 pacing guard (<5s, in-process fake transport, no live targets):
 *   (a) an origin-wide 429 pace step takes effect on the very next dispatch (the burst allowance banked at the old
 *       rate is dropped), so requests queued behind an explore burst never each land as a fresh pace step;
 *   (b) 429 exhaustion arms an origin pacing cooldown, never the hard breaker: the exhausting response is delivered
 *       and the next admission waits the cooldown out on the wire-free admission path;
 *   (c) clean twin: gateway 502 opens stay the hard `BROKER_CIRCUIT_OPEN`, never softened into a throttle.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerThrottled,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { brokerThrottleOf } from '../src/server/boundary/transport/broker-types.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://explore-429.example.test'
const BACKOFF_MS = 120

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

/** Fake wire: `/ok*` answers 200, `/down*` answers 502, every other path answers 429 (no Retry-After). */
function exploreBroker(threshold429: number) {
  const dials: Array<{ path: string; at: number }> = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      dials.push({ path: url.pathname, at: performance.now() })
      if (url.pathname.startsWith('/ok'))
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
      if (url.pathname.startsWith('/down'))
        return { status: 502, headers: { 'content-type': 'text/plain' }, body: 'bad gateway' }
      return { status: 429, headers: { 'content-type': 'text/plain' }, body: 'slow down' }
    },
    circuit429Threshold: threshold429,
    circuit5xxThreshold: 1,
    circuitBackoffBaseMs: BACKOFF_MS,
  })
  const send = (path: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        runId: 'run-g2-explore',
        timeoutMs: 2_000,
      },
      { ...grantFor(ORIGIN), maxRpsPerOrigin: 10 },
      AbortSignal.timeout(2_500),
    )
  return { broker, send, dials }
}

const isHardOpen = (err: unknown) =>
  err instanceof BrokerCircuitOpen &&
  !(err instanceof BrokerThrottled) &&
  brokerThrottleOf(err) === null

test('(a) an origin-wide pace step paces the very next dispatch at the decreased rate', async () => {
  const { broker, send, dials } = exploreBroker(8)
  assert.equal((await send('/a')).status, 429) // route-scoped: one template
  assert.equal((await send('/b')).status, 429) // second template escalates origin-wide: AIMD 10 -> 5 rps
  assert.equal(broker.getCircuitState(ORIGIN).adaptiveRps, 5)
  const pacedAt = dials.at(-1)!.at
  // An explore worker queued behind the burst: before, the 8 tokens banked at 10 rps let it dial immediately.
  assert.equal((await send('/ok-next')).status, 200)
  const gap = dials.at(-1)!.at - pacedAt
  assert.ok(
    gap >= 150,
    `next dispatch must wait ~1/adaptiveRps (200ms) after the pace step, waited ${gap.toFixed(0)}ms`,
  )
  assert.equal(broker.getCircuitState(ORIGIN).open, false)
})

test('(b) 429 exhaustion arms an origin pacing cooldown; the next admission waits it out', async () => {
  const { broker, send, dials } = exploreBroker(2)
  assert.equal((await send('/a')).status, 429)
  // The exhausting request still delivers its 429 answer; nothing throws and the hard breaker stays closed.
  assert.equal((await send('/b')).status, 429)
  const armedAt = dials.at(-1)!.at
  const st = broker.getCircuitState(ORIGIN)
  assert.equal(st.open, false)
  assert.equal(st.errors429, 0, 'the exhausted window is cleared once the cooldown is armed')
  assert.ok((st.retryAfterUntil ?? 0) > Date.now(), 'origin cooldown armed')

  assert.equal((await send('/ok-next')).status, 200, 'the queued admission waits, never refused')
  const gap = dials.at(-1)!.at - armedAt
  assert.ok(
    gap >= BACKOFF_MS - 20,
    `admission must wait out the ${BACKOFF_MS}ms cooldown, waited ${gap.toFixed(0)}ms`,
  )
  assert.equal(broker.isCircuitOpen(ORIGIN), false)
})

test('(c) gateway 502 opens stay the hard BROKER_CIRCUIT_OPEN, never softened into a throttle', async () => {
  const { send } = exploreBroker(2)
  await assert.rejects(send('/down'), isHardOpen)
  await assert.rejects(send('/ok-after-down'), isHardOpen)
})
