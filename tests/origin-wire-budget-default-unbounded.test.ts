/**
 * An origin has no wire-dial cap unless an operator sets one, and a spent budget ends the send at once (< 5s, $0).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { BrokerCircuitOpen, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  type OriginBudgetBreakerConfig,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { sendThroughOriginRecovery } from '../src/server/boundary/transport/origin-outage-recovery.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app-a.example.test'
const OLD_DEFAULT_CAP = 5_000

function denialOf(breaker: OriginBudgetBreaker, origin = ORIGIN): string | null {
  const permit = breaker.tryAcquireWirePermit(origin)
  return permit.ok ? null : permit.reason
}

describe('wire budget of one origin', () => {
  it('admits dials past the old fixed cap on the production default config', () => {
    const breaker = new OriginBudgetBreaker(resolveHostTimeoutConfig({}))
    for (let i = 0; i <= OLD_DEFAULT_CAP; i += 1) assert.equal(denialOf(breaker), null, `dial ${i}`)
    const [row] = breaker.snapshot()
    assert.deepEqual([row?.granted, row?.denied], [OLD_DEFAULT_CAP + 1, 0])
  })

  it('still enforces a configured budget exactly, and names why it refused', () => {
    const now = () => 0
    const fixed = new OriginBudgetBreaker({ wireBurstRequests: 2, now })
    assert.deepEqual(
      [1, 2, 3].map(() => denialOf(fixed)),
      [null, null, 'budget_exhausted'],
    )
    const refilling = new OriginBudgetBreaker({ wireBurstRequests: 1, wireRefillRps: 1, now })
    assert.deepEqual(
      [1, 2].map(() => denialOf(refilling)),
      [null, 'budget_refilling'],
    )
    const run = new OriginBudgetBreaker({ runWireRequests: 1, now })
    assert.equal(denialOf(run), null)
    assert.equal(denialOf(run, 'https://app-b.example.test'), 'run_cap')
  })

  it('refuses a configured budget that is not positive instead of running uncapped', () => {
    for (const wireBurstRequests of [0, -1, Number.NaN])
      assert.throws(() => new OriginBudgetBreaker({ wireBurstRequests }), RangeError)
  })
})

/** The real broker over a loopback origin, each send going through the origin recovery wait. */
async function recoveringSends(t: TestContext, originBudgetBreaker: OriginBudgetBreakerConfig) {
  let hits = 0
  const server = createServer((_req, res) => {
    hits += 1
    res.end('ok')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const broker = new SealedRunBroker({ originBudgetBreaker })
  const runId = `wire-budget-${randomUUID()}`
  t.after(async () => {
    runAllRunDisposers(runId)
    await broker.closeTransport()
    server.closeAllConnections()
    server.close()
  })
  const grant: Grant = {
    ...{ origin, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
    canRead: o => o === origin,
    audit: () => undefined,
  }
  let waits = 0
  const signal = AbortSignal.timeout(4_000)
  const send = async () => {
    const res = await sendThroughOriginRecovery(
      () =>
        broker.executeHttp(
          {
            ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
            ...{ origin, method: 'GET', pathAndQuery: '/', runId },
          },
          grant,
          signal,
        ),
      'unconnected',
      signal,
      { graceMs: 3_000, pollMs: 20, now: () => performance.now() },
      () => void (waits += 1),
      () => null,
    )
    return res.status
  }
  return { send, hits: () => hits, waits: () => waits }
}

describe('a send refused by a spent wire budget', () => {
  for (const [reason, config] of [
    ['budget_exhausted', { wireBurstRequests: 1, wireRefillRps: 0 }],
    ['run_cap', { runWireRequests: 1 }],
  ] as const)
    it(`fails at once with no recovery wait (${reason})`, async t => {
      const s = await recoveringSends(t, config)
      assert.equal(await s.send(), 200)
      await assert.rejects(s.send(), err => {
        assert.ok(err instanceof BrokerCircuitOpen, String(err))
        assert.deepEqual([err.recovery, err.wire, err.scope], ['terminal', 'unsent', 'origin'])
        assert.equal(err.reason, `pre-dial ${reason}`)
        return true
      })
      assert.deepEqual([s.waits(), s.hits()], [0, 1])
    })

  it('waits out a budget that refills, then sends once', async t => {
    const s = await recoveringSends(t, { wireBurstRequests: 1, wireRefillRps: 5 })
    assert.equal(await s.send(), 200)
    assert.equal(await s.send(), 200)
    assert.ok(s.waits() >= 1)
    assert.equal(s.hits(), 2)
  })
})
