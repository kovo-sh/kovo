/**
 * Rung-1 (<5s, no Chromium): a proof round's browser page subrequests ride the round's own `EXCLUSIVE_PROVE`
 * origin quiesce lease exactly like its `user.fetch` / `kovo.ws` hops (`roundBrowserQuiesceOf` -> the seam binding's
 * `forRound` -> `withBrowserQuiesce` -> `bindScopedBrowserGrant` -> WireTap `quiesceOf` -> `broker.executeHttp`
 * `{ assignmentId, leaseToken }` -> the barrier's re-entry), so a page whose data loads through a mutating POST never
 * parks behind the round's own hold. Clean twins: the same mutating subrequest from an explore round (no round lease)
 * or from a proof round that does not hold the origin still queues behind a foreign exclusive holder until release.
 * The visit also says which copy of the app it opens: a round on a copy sends its page's request there.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { V9QuiesceHold } from '../src/server/engine/live-egress.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import {
  buildProveHostCore,
  type ProveBrowserBinding,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { releaseRoundFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundBrowserOf } from '../src/server/verify/coding-prove/prove-round-browser.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { valueOf } from './helpers/result-arms.ts'

const RUN = 'run-browser-round-lease'
const ROUND_WORKER = 'prove-round-worker'

const tick = (ms = 60) => new Promise(resolve => setTimeout(resolve, ms))

/** Settles with `'pending'` when `p` has not settled within `ms` (the barrier's wait ceiling is far longer). */
const settledWithin = <T>(p: Promise<T>, ms: number): Promise<T | 'pending'> =>
  Promise.race([p, tick(ms).then(() => 'pending' as const)])

/** 127.0.0.1 target: every request is logged `METHOD path` and answered with a small JSON body. */
async function loopbackTarget(): Promise<{ server: Server; origin: string; wire: string[] }> {
  const wire: string[] = []
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      wire.push(`${req.method} ${req.url}`)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"notes":[]}')
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { server, origin: `http://127.0.0.1:${port}`, wire }
}

/**
 * The page under test, without Chromium: each visit's page issues ONE mutating `fetch` POST (its data query) that the
 * real WireTap sends through the real broker on the visit's `quiesceOf` (`HOP_LEASE_ONLY` when none rides the visit).
 */
function pageWithMutatingDataFetch(broker: RequestBroker, grant: Grant, origin: string) {
  const fulfilled: number[] = []
  const visitPage = async (
    req: BrowserVisitRequest,
    _grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult> => {
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}/api/notes/query`,
        method: () => 'POST',
        headers: () => ({ 'content-type': 'application/json' }),
        postData: () => '{"filter":"open"}',
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async code => assert.fail(`the page's data fetch was aborted (${String(code)})`),
      fulfill: async res => void fulfilled.push(res.status ?? 0),
    }
    const context = { addInitScript: async () => undefined, route: async () => undefined }
    await interceptBrowserRequest(route, context, wireTapDeps, {
      broker,
      grant,
      tier: 3,
      allowLocalLab: true,
      assetScope: undefined,
      pageOrigin: origin,
      persona: undefined,
      brokerScope: {
        runId: RUN,
        ...(req.universe.kind === 'fork' ? { forkDial: req.universe.dial } : {}),
      },
      requestGuard: { kind: 'unguarded' },
      beforeWireSend: async () => undefined,
      quiesceOf: req.quiesceOf ?? HOP_LEASE_ONLY,
      secrets: [],
      timeoutMs: 4_000,
      signal,
      xhrBodyBudget: { chars: 0 },
      harvestMode: 'safe_interactive',
      onDenied: o => assert.fail(`the page's data fetch was denied on ${o}`),
      onRecord: () => undefined,
    })
    return {
      ...QUIESCED_VISIT_OUTCOME,
      ...{ origin, finalUrl: `${origin}${req.pathAndQuery}`, title: 'notes', status: 200 },
      ...{ domSnippet: '<main></main>', links: [], forms: [], xhrRequests: [], blockedOrigins: [] },
      ...{ consoleMessages: [], cookieNames: [], localStorageKeys: [], sessionStorageKeys: [] },
      postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
      domSinkTraces: [],
    } as unknown as BrowserVisitResult
  }
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: { openLivePage: unexpectedHandleLivePage, visitPage },
      close: async () => undefined,
    }),
  })
  return { runtime: bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] }), fulfilled }
}

/** A prove host core whose round custody (HTTP send, quiesce port, browser binding) is the seam's real one. */
async function harness(
  t: { after: (fn: () => unknown) => void },
  ports: Pick<ReturnType<typeof proveHostTestPorts>, 'forkUniverse'> = proveHostTestPorts(),
) {
  const target = await loopbackTarget()
  const { origin } = target
  const broker = new SealedRunBroker()
  // Every lease a test holds is released at test end even when an assertion fails first (a parked visit would
  // otherwise keep the process alive until the barrier's wait cap).
  const held = new Set<string>()
  const release = (leaseToken: string) => {
    if (held.delete(leaseToken)) broker.releaseQuiesceLease(RUN, leaseToken)
  }
  t.after(() => {
    // Round end: every round's held origin lease goes too (what the prove host's round teardown releases).
    for (const origins of core.roundLeases.values())
      for (const { state } of origins.values())
        if (state.kind === 'held') held.add(state.leaseToken)
    for (const leaseToken of [...held]) release(leaseToken)
    broker.closeTransport()
    target.server.closeAllConnections()
    target.server.close()
  })
  const roundIds: (string | null)[] = []
  const execute = broker.executeHttp.bind(broker)
  broker.executeHttp = (req, ...rest) => {
    roundIds.push(req.egress.roundId)
    return execute(req, ...rest)
  }
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
  }
  const page = pageWithMutatingDataFetch(broker, grant, origin)
  const httpHolds: unknown[] = []
  const seam = {
    v9ProveRoundBroker: { workerId: ROUND_WORKER, broker },
    browser: page.runtime,
  } as unknown as V9Option7ExecutionSeam
  const custody = createSeamRoundCustody(
    { runId: RUN, seam, counters: new Map(), bump: () => undefined },
    async (...a) => {
      httpHolds.push(a[4])
      return { status: 200, headers: {}, body: '{}' }
    },
  )
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    forkUniverse: ports.forkUniverse,
    runId: RUN,
    targetOrigin: origin,
    send: custody.send,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    originQuiesce: custody.originQuiesce,
    browserPort: custody.browser,
  })
  /** One round's browser port, opened exactly as `openRoundSandbox` opens it; `visit` renders one page on it. */
  const roundBrowser = (round: 0 | 1, session: number) => {
    const { state } = openRoundSandbox(
      ...[
        core,
        session,
        round,
        { args: {} },
        new Set<string>(),
        new Map(),
        [],
        PROOF_ROUND_IO,
        null,
      ],
    )
    const browser = roundBrowserOf(core, state)
    assert.ok(browser.kind === 'bound')
    const visit = (persona: string, path: string) =>
      browser.port.visitPage(persona, `${origin}${path}`, {
        requestGuard: UNGUARDED_REQUESTS,
        onCounter: () => undefined,
        signal: undefined,
      })
    return { state, visit }
  }
  const foreignHold = async () => {
    const leaseToken = await broker.acquireQuiesceLease(
      { runId: RUN, assignmentId: 'foreign-round', origin },
      AbortSignal.timeout(2_000),
    )
    held.add(leaseToken)
    return leaseToken
  }
  const rest = { httpHolds, roundIds, roundBrowser, foreignHold, release }
  return { ...target, broker, core, page, ...rest }
}

describe('browser proof subrequests ride the round quiesce lease', () => {
  test('a round holding the origin loads a page whose data fetch is a mutating POST without waiting', async t => {
    const h = await harness(t)
    const { state, visit: open } = h.roundBrowser(1, 1)
    await dispatchExchange(h.core, state, 'alice', { url: `${h.origin}/notes`, method: 'POST' })
    assert.deepEqual(h.httpHolds.length, 1)
    const hold = h.httpHolds[0] as V9QuiesceHold
    assert.equal(hold.assignmentId, ROUND_WORKER, 'the HTTP proof hop took the round lease')

    const visit = await settledWithin(open('alice', '/notes'), 1_500)
    assert.notEqual(visit, 'pending', 'the page subrequest never waits out its own round hold')
    assert.deepEqual(h.page.fulfilled, [200])
    assert.deepEqual(h.wire, ['POST /api/notes/query'])
    // The visit rides no session jar, yet its hop is judged and latched with the round's own.
    assert.deepEqual(h.roundIds, [roundSessionBrokerHandle(state.session)])
    const snap = valueOf(h.broker.snapshotQuiesceLease(RUN, hold.leaseToken))
    assert.equal(
      snap.holdsExclusive,
      true,
      'the round still holds its exclusive lease after the visit',
    )
  })

  test('clean twin: the same subrequest outside a proof round queues behind a foreign holder', async t => {
    const h = await harness(t)
    const foreign = await h.foreignHold()
    const { visit: open } = h.roundBrowser(0, 2)
    const visit = open('alice', '/notes')
    assert.equal(await settledWithin(visit, 200), 'pending', 'the explore page waits')
    assert.deepEqual(h.wire, [], 'no mutating byte leaves while a foreign round holds the origin')

    h.release(foreign)
    assert.notEqual(
      await settledWithin(visit, 1_500),
      'pending',
      'the page loads once the holder releases',
    )
    assert.deepEqual(h.wire, ['POST /api/notes/query'])
  })

  test('clean twin: a proof round that does not hold the origin still queues behind a foreign holder', async t => {
    const h = await harness(t)
    const foreign = await h.foreignHold()
    const { visit: open } = h.roundBrowser(1, 3)
    const visit = open('alice', '/notes')
    assert.equal(await settledWithin(visit, 200), 'pending', 'another round never rides the holder')
    assert.deepEqual(h.wire, [])

    h.release(foreign)
    assert.notEqual(
      await settledWithin(visit, 1_500),
      'pending',
      'the page loads once the holder releases',
    )
    assert.deepEqual(h.wire, ['POST /api/notes/query'])
  })

  test('a round on a copy sends the request of its page to the copy, never to the live target', async t => {
    const copy = await loopbackTarget()
    t.after(() => {
      copy.server.closeAllConnections()
      copy.server.close()
    })
    const forkUniverse: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            ...{ forkId: 'kovo_fork_0000000000000001', origin: copy.origin },
            ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => undefined,
          },
        }),
      },
    }
    const h = await harness(t, { forkUniverse })
    const { state, visit: open } = h.roundBrowser(1, 4)
    t.after(() => releaseRoundFork(state, h.core))
    await open('alice', '/notes')
    assert.deepEqual(h.page.fulfilled, [200])
    assert.deepEqual(
      { live: h.wire, copy: copy.wire },
      { live: [], copy: ['POST /api/notes/query'] },
    )
  })

  test('static guard: a bound browser binding cannot skip the per-round quiesce admission', () => {
    const runtime = bindScopedBrowserGrant({
      port: createBrowserPort({ openBrowser: async () => assert.fail('never opened') }),
      grant: { canRead: () => true, audit: () => undefined, allowLocalLab: true, tier: 2 },
      allowedOrigins: ['http://127.0.0.1:1'],
    })
    // @ts-expect-error a raw runtime is not a bound binding: a round must open it `forRound(quiesceOf)`
    const unleased: ProveBrowserBinding = { kind: 'bound', port: runtime }
    assert.equal(unleased.kind, 'bound')
  })
})
