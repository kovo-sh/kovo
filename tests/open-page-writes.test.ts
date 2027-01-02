/**
 * A page's write that outlives its page (`open-page-writes.ts`): it runs to its answer in the background, and that answer is
 * one more fact of the scan. Nothing is sent because of it: no redirect is followed, no session renewed, no request
 * repeated. A write that had not left yet is not sent at all. What a proof makes of it:
 * `tests/cut-page-write-proof-window.test.ts`.
 *
 * Defensive QA verification only: loopback app, no model, no outside service.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { setImmediate as turn, setTimeout as delay } from 'node:timers/promises'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { valueOf } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NO_BROWSER = await chromiumGap()

const DESK = `<!doctype html><title>Desk</title>
<button onclick="fetch('/api/undo', { method: 'POST' })">Undo</button>`

/** An app that answers "Undo" only when told to, and all it was asked. */
async function deskApp(t: TestContext) {
  const asked: string[] = []
  const undo = Promise.withResolvers<ServerResponse>()
  const { origin } = await listenDisposable(t, (req, res) => {
    asked.push(`${req.method} ${req.url}`)
    if (req.method === 'POST') return undo.resolve(res)
    res.writeHead(200, { 'content-type': 'text/html' }).end(DESK)
  })
  return { origin, asked, undo: undo.promise }
}

for (const [name, status, headers] of [
  ['200', 200, {}],
  ['401: the session is not renewed for it', 401, {}],
  ['302: the redirect is not followed', 302, { location: '/elsewhere' }],
  ['503: it is not repeated', 503, { 'retry-after': '0' }],
] as const)
  test(`a write whose script ended is answered ${name}`, async t => {
    if (NO_BROWSER !== null) return t.skip(NO_BROWSER)
    const app = await deskApp(t)
    let renewals = 0
    const mint = async () => ({ secret: `olga-session-${(renewals += 1)}` })
    const rt = await createSeamScanRuntime({
      ...{ target: app.origin, browser: true, forkUniverse: remoteForkUniverse() },
      personas: {
        olga: { headers: { authorization: 'Bearer olga-session-0' }, tenant: 'org-a', mint },
      },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runExploreScript({
      script: `
        const page = await kovo.user('olga').newPage()
        await page.goto('/desk')
        const sent = page.waitForRequest('**/api/undo')
        await page.locator('button').click()
        await sent`,
    })
    assert.equal(out.ok, true, JSON.stringify(out))
    const answer = await app.undo
    const factLog = rt.cell.seam.swarmRuntime?.factLog ?? assert.fail('the scan has a fact log')
    const open = () => originDispatchLedgerOf(factLog).unrecorded()
    const answers = () =>
      factLog
        .orderedExchanges()
        .filter(fact => fact.method === 'POST' && fact.pathAndQuery === '/api/undo')
    assert.equal(open().length, 1, 'its mark is open')
    assert.deepEqual(answers(), [])
    const before = [...app.asked]

    answer.writeHead(status, headers).end()
    while (open().length > 0) await delay(5, undefined, { signal: t.signal })
    assert.deepEqual(
      answers().map(fact => fact.status),
      [status],
      'its answer is a fact, which ends the mark',
    )
    // Whatever the answer might set off would leave at once.
    await delay(300)
    assert.deepEqual(app.asked, before, 'nothing more was sent')
    assert.equal(renewals, 0)
  })

test('a write that has not left yet when its page ends is never sent', async t => {
  const app = await deskApp(t)
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const grant: Grant = { tier: 3, canRead: () => true, audit: () => {} }
  const pageEnded = new Error('the page ended')
  await assert.rejects(
    broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin: app.origin, method: 'POST', pathAndQuery: '/api/undo' },
        askedBy: AbortSignal.abort(pageEnded),
      },
      grant,
      AbortSignal.timeout(3_000),
    ),
  )
  assert.deepEqual(app.asked, [])
})

test('the next exclusive hold waits for a write that outlives its lease, and only for that one', async () => {
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('open-page-writes')
  const at = { origin: 'http://127.0.0.1:4100', signal: null, mutating: true }
  const enter = (leaseToken: string, mode: 'EXPLORE_MUTATION' | 'EXCLUSIVE_PROVE') =>
    barrier.enterHop({ ...at, leaseToken, workerId: 'w0', mode }).then(valueOf)
  const lease = () => barrier.openLease({ origin: at.origin, workerId: 'w0' })

  const page = lease()
  const outlives = await enter(page, 'EXPLORE_MUTATION')
  outlives.outliveLease()
  await enter(page, 'EXPLORE_MUTATION')
  assert.equal(valueOf(barrier.retireUncertainEpoch(page)), 1, 'the other one ends with its lease')
  barrier.releaseLease(page)

  let held = false
  const proof = enter(lease(), 'EXCLUSIVE_PROVE').then(hop => ((held = true), hop))
  await turn()
  assert.equal(held, false)
  outlives.release()
  ;(await proof).release()
})
