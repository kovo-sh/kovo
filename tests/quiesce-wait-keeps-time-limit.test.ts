/**
 * A request that waits behind a proof keeps its whole time limit: the limit starts when its turn has come. The wait keeps its
 * own end, and stops at once with its caller.
 *
 * The real broker and its real quiesce lease, over a loopback app.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { OriginQuiesceError } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { STREAM_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const LIMIT_MS = 1_000
const WS_BUDGETS = STREAM_CAPTURE_BUDGETS.ws
const pause = (ms: number) => new Promise(done => setTimeout(done, ms))

async function scan(t: TestContext) {
  const hits: string[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    hits.push(req.url ?? '')
    req.resume()
    if (req.url !== '/hang') res.end('{}')
  })
  server.on('upgrade', (req, socket) => {
    hits.push(req.url ?? '')
    acceptWsUpgrade(req, socket, null)
    t.after(() => socket.destroy())
  })
  const broker = new SealedRunBroker({ originBudgetBreaker: {} })
  const runId = `turn-${randomUUID()}`
  t.after(async () => {
    broker.disposeRun(runId)
    runAllRunDisposers(runId)
    await broker.closeTransport()
  })
  const grant: Grant = {
    ...{ origin, tier: 2, maxRpsPerOrigin: 100, allowLocalLab: true },
    ...{ canRead: o => o === origin, audit: () => undefined },
  }
  const post = async (pathAndQuery: string, signal: AbortSignal) =>
    (
      await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method: 'POST', pathAndQuery, runId, assignmentId: 'worker-waits' },
          timeoutMs: LIMIT_MS,
        },
        grant,
        signal,
      )
    ).status
  const upgrade = async (signal: AbortSignal) =>
    (
      await broker.probeWebsocket(
        {
          custody: {
            ...{ kind: 'run', runId, assignmentId: 'worker-waits', roundId: null, lane: null },
            ...{ allowSessionDestructive: false, forkDial: null },
          },
          ...{ origin, pathAndQuery: '/socket', timeoutMs: WS_BUDGETS.minTimeoutMs },
        },
        grant,
        signal,
      )
    ).upgradeStatus
  /** A proof holds the site for `ms`. */
  const proof = async (ms: number) => {
    const lease = await broker.acquireQuiesceLease(
      { runId, assignmentId: 'worker-proof', origin },
      null,
    )
    return pause(ms).then(() => void broker.releaseQuiesceLease(runId, lease))
  }
  return { hits, post, upgrade, proof, broker, runId, origin }
}

test('a write that waits longer than its time limit is still sent', async t => {
  const s = await scan(t)
  const held = s.proof(LIMIT_MS + 300)
  assert.equal(await s.post('/write', AbortSignal.timeout(4_000)), 200)
  await held
  assert.deepEqual(s.hits, ['/write'])
})

test('the time limit still ends a request the site does not answer', async t => {
  const s = await scan(t)
  const held = s.proof(300)
  const from = performance.now()
  await assert.rejects(s.post('/hang', AbortSignal.timeout(4_000)), { name: 'TimeoutError' })
  const took = performance.now() - from
  assert.ok(took >= 300 + LIMIT_MS - 50, `${took} ms`)
  await held
})

test('a WebSocket that waits longer than its time limit still opens', async t => {
  const s = await scan(t)
  const held = s.proof(WS_BUDGETS.minTimeoutMs + WS_BUDGETS.deadlineGraceMs + 300)
  assert.equal(await s.upgrade(AbortSignal.timeout(4_500)), 101)
  await held
})

test('the wait ends at once with its caller', async t => {
  const s = await scan(t)
  let over = false
  const held = s.proof(700).then(() => (over = true))
  for (const send of [(signal: AbortSignal) => s.post('/write', signal), s.upgrade])
    await assert.rejects(send(AbortSignal.timeout(100)), OriginQuiesceError)
  assert.equal(over, false, 'the proof still holds the site')
  await held
  assert.deepEqual(s.hits, [])
})
