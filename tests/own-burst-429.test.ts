/**
 * A 429 that answers our own burst is not the site's pace: only that route waits, as long as the site asks. A holder that
 * sends one request after another, and a request outside the burst, still slow the scan down.
 *
 * The real broker and its real quiesce lease, over a loopback app that answers 429 on `/limited*`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const RPS = 100
const HOLDER = 'worker-holder'

/** `together`: the app answers the limited requests only once this many of them have arrived. */
async function scan(
  t: TestContext,
  { together, retryAfter = null }: { together: number; retryAfter?: number | null },
) {
  const waiting: (() => void)[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    if (!req.url?.startsWith('/limited')) return void res.end('{}')
    res.statusCode = 429
    if (retryAfter !== null) res.setHeader('retry-after', String(retryAfter))
    waiting.push(() => res.end('{}'))
    if (waiting.length >= together) for (const answer of waiting.splice(0)) answer()
  })
  const events: BrokerLoadEvent[] = []
  const broker = new SealedRunBroker({
    originBudgetBreaker: {},
    onLoadEvent: e => void events.push(e),
  })
  const runId = `burst-${randomUUID()}`
  t.after(async () => {
    broker.disposeRun(runId)
    runAllRunDisposers(runId)
    await broker.closeTransport()
  })
  const grant: Grant = {
    ...{ origin, tier: 2, maxRpsPerOrigin: RPS, allowLocalLab: true },
    ...{ canRead: o => o === origin, audit: () => undefined },
  }
  const send = async (pathAndQuery: string, leaseToken: string | null = null, timeoutMs = 2_000) =>
    (
      await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method: 'GET', pathAndQuery, runId, timeoutMs },
          ...(leaseToken === null
            ? { assignmentId: 'worker-other' }
            : { assignmentId: HOLDER, leaseToken }),
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    ).status
  const hold = () => broker.acquireQuiesceLease({ runId, assignmentId: HOLDER, origin }, null)
  const pace = () => broker.getCircuitState(origin).adaptiveRps
  /** The 429s that count against the site. */
  const counted = () => broker.getCircuitState(origin).errors429
  const reasons = () =>
    events.filter(e => e.kind === 'broker.target_throttled').map(e => e.reason.includes('burst'))
  return { send, hold, pace, counted, reasons }
}

const ROUTES = ['/limited-a', '/limited-b', '/limited-c']

test('our own burst never slows the scan down', async t => {
  const s = await scan(t, { together: 3 })
  const lease = await s.hold()
  assert.deepEqual(await Promise.all(ROUTES.map(r => s.send(r, lease))), [429, 429, 429])
  assert.deepEqual(s.reasons(), [true, true, true])
  assert.deepEqual([s.pace(), s.counted()], [null, 0])
})

test('only the route of the burst waits, as long as the site asks', async t => {
  const s = await scan(t, { together: 2, retryAfter: 1 })
  const lease = await s.hold()
  await Promise.all([s.send('/limited-a?n=1', lease), s.send('/limited-a?n=2', lease)])
  const from = performance.now()
  const answered: string[] = []
  const go = (path: string) => s.send(path, lease).then(() => void answered.push(path))
  await Promise.all([go('/limited-a?n=3'), go('/limited-a?n=4'), go('/free')])
  assert.equal(answered[0], '/free', 'another route does not wait')
  assert.ok(performance.now() - from > 800, 'this route waits for its Retry-After')
})

test('a holder that sends one request after another meets the pace of the site', async t => {
  const s = await scan(t, { together: 1 })
  const lease = await s.hold()
  for (const route of ROUTES) assert.equal(await s.send(route, lease), 429)
  assert.deepEqual(s.reasons(), [false, false, false])
  assert.ok((s.pace() ?? RPS) < RPS)
})

test('a request outside the burst at the same time counts against the site', async t => {
  const s = await scan(t, { together: 3 })
  const lease = await s.hold()
  await Promise.all([
    ...['/limited-a', '/limited-b'].map(r => s.send(r, lease)),
    s.send('/limited-c'),
  ])
  assert.deepEqual(s.reasons().sort(), [false, true, true])
  assert.equal(s.counted(), 1)
})
