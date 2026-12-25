/**
 * The CDP witness bus (<5s): redirect hops keep their own raw headers whichever pipe reports first, anything uncountable
 * stays unproven, and a cross-site form posted into an iframe seals before the drain returns.
 *
 * The fake sessions replay recorded Chromium event orders (`Network.requestWillBeSent` / `responseReceived` from the
 * renderer, the two `...ExtraInfo` events from the network service, each pipe in order). The real-Chromium cases skip
 * only when this node has no Playwright Chromium; loopback only.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { CROSS_SITE_CDP_MAX_RECORDS } from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import {
  attachCrossSiteWireRecorder,
  type CrossSiteRecordedWireExchange,
  type CrossSiteWireLog,
  type CrossSiteWireRecorder,
} from '../src/server/boundary/browser/cross-site-wire-recorder.ts'
import type {
  PlaywrightBrowser,
  PlaywrightBrowserContext,
  PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { selectCrossSiteRequest } from '../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import {
  judgeCrossSiteSso3B,
  type SsoPageRef,
} from '../src/server/verify/coding-prove/prove-cross-site-sso.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const CANARY = 'https://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'https://app-a.example'

type Params = Record<string, unknown>
type Event = readonly [method: string, params: Params]

/** The real recorder over a fake page session; `child` replays an event of one auto-attached OOPIF. */
async function fakePage(childUrl = '') {
  const listeners = new Map<string, (p: unknown) => void>()
  const emit = (method: string, params: Params) => listeners.get(method)?.(params)
  const reply = (method: string, frame: Params): Params =>
    method === 'Page.getFrameTree'
      ? { frameTree: { frame } }
      : method === 'Network.getResponseBody'
        ? { body: 'delivered' }
        : {}
  const cdp = {
    send: async (method: string, params: Params = {}) => {
      if (method !== 'Target.sendMessageToTarget')
        return reply(method, { id: 'F', url: `${CANARY}/`, securityOrigin: CANARY })
      const { id, method: inner } = JSON.parse(String(params['message']))
      const result = reply(inner, { id: 'SINK', url: childUrl, securityOrigin: '://' })
      queueMicrotask(() =>
        emit('Target.receivedMessageFromTarget', {
          sessionId: params['sessionId'],
          message: JSON.stringify({ id, result }),
        }),
      )
      return {}
    },
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const recorder = await attachCrossSiteWireRecorder(
    { newCDPSession: async () => cdp } as unknown as PlaywrightBrowserContext,
    {} as unknown as PlaywrightLivePage,
    'ctx-1',
    Buffer.alloc(32, 1),
    () => null,
  )
  const child = (method: string, params: Params) =>
    emit('Target.receivedMessageFromTarget', {
      sessionId: 'S1',
      message: JSON.stringify({ method, params }),
    })
  return {
    recorder,
    emit,
    child,
    play: (events: readonly Event[]) => events.forEach(e => emit(...e)),
  }
}

/** A drain that settles only by itself (its signal never fires). */
function watchDrain(recorder: CrossSiteWireRecorder) {
  let settled = false
  void recorder.drain(new AbortController().signal).then(() => (settled = true))
  return async () => {
    await new Promise(resolve => setImmediate(resolve))
    return settled
  }
}

// ---------------------------------------------------------------------------------------------
// A cross-site `POST /login` (303, mints `state`) -> `GET /mid` (302) -> `GET /cb` (200, sends the Lax `sid`)
// ---------------------------------------------------------------------------------------------

const ID = { requestId: 'r' }
const issue = (
  path: string,
  method: string,
  prior?: { status: number; announced: boolean },
): Event => [
  'Network.requestWillBeSent',
  {
    ...ID,
    frameId: 'F',
    type: 'Document',
    request: { url: `${TARGET}${path}`, method, headers: {} },
    redirectHasExtraInfo: prior?.announced ?? false,
    // CDP's own redirect view: `Set-Cookie` is left out.
    ...(prior && { redirectResponse: { status: prior.status, headers: { location: '/next' } } }),
  },
]
const answer = (status: number, hasExtraInfo = true): Event => [
  'Network.responseReceived',
  { ...ID, hasExtraInfo, response: { status } },
]
const FINISHED: Event = ['Network.loadingFinished', ID]
const FAILED: Event = ['Network.loadingFailed', ID]
const sentInfo = (cookies: readonly string[]): Event => [
  'Network.requestWillBeSentExtraInfo',
  {
    ...ID,
    headers: cookies.length > 0 ? { Cookie: cookies.map(c => `${c}=v`).join('; ') } : {},
    associatedCookies: cookies.map(name => ({ cookie: { name, value: 'v' }, blockedReasons: [] })),
  },
]
const gotInfo = (statusCode: number, headers: Params = {}): Event => [
  'Network.responseReceivedExtraInfo',
  { ...ID, statusCode, headers },
]

const RENDERER: readonly Event[] = [
  issue('/login', 'POST'),
  issue('/mid', 'GET', { status: 303, announced: true }),
  issue('/cb', 'GET', { status: 302, announced: true }),
  answer(200),
  FINISHED,
]
const NETWORK: readonly Event[] = [
  sentInfo([]),
  gotInfo(303, { 'Set-Cookie': 'state=1; Path=/\nb=2; Path=/' }),
  sentInfo(['state']),
  gotInfo(302),
  sentInfo(['state', 'sid']),
  gotInfo(200, { 'Content-Type': 'text/html' }),
]

/** Every merge of two ordered pipes. */
function interleavings<T>(a: readonly T[], b: readonly T[]): readonly (readonly T[])[] {
  if (a.length === 0) return [b]
  if (b.length === 0) return [a]
  return [
    ...interleavings(a.slice(1), b).map(rest => [a[0]!, ...rest]),
    ...interleavings(a, b.slice(1)).map(rest => [b[0]!, ...rest]),
  ]
}

const factsOf = ({ exchange: ex, redirectFollowUp }: CrossSiteRecordedWireExchange) => ({
  path: new URL(ex.url).pathname,
  sealed: ex.sealed,
  redirectFollowUp,
  status: ex.status,
  attached:
    ex.attachedCookies.kind === 'lossless' ? ex.attachedCookies.cookies.map(c => c.name) : null,
  setCookies:
    ex.responseHeaders.kind === 'lossless'
      ? ex.responseHeaders.lines.filter(l => l.name.toLowerCase() === 'set-cookie').length
      : null,
})
const hop = (
  path: string,
  status: number,
  attached: string[] | null,
  setCookies: number | null,
) => ({
  path,
  sealed: attached !== null && setCookies !== null,
  redirectFollowUp: path !== '/login',
  status,
  attached,
  setCookies,
})

describe('redirect hops and their ExtraInfo', () => {
  test('the 20 orders of three hop pairs against the three later renderer events all seal the same hops', async () => {
    const [first, ...later] = RENDERER
    const rendererSteps: readonly (readonly Event[])[] = [[later[0]!], [later[1]!], later.slice(2)]
    const networkSteps = [NETWORK.slice(0, 2), NETWORK.slice(2, 4), NETWORK.slice(4)]
    const orders = interleavings(rendererSteps, networkSteps)
    assert.equal(orders.length, 20)
    for (const order of orders) await assertSealed([first!, ...order.flat()])
  })

  test('so does every order of the single events, an ExtraInfo ahead of its own request included', async () => {
    const orders = interleavings(RENDERER, NETWORK)
    assert.equal(orders.length, 462)
    for (const order of orders) await assertSealed(order)
  })

  async function assertSealed(order: readonly Event[]): Promise<void> {
    const { recorder, play } = await fakePage()
    const trace = order.map(([m, p]) => `${m} ${String(p['statusCode'] ?? '')}`).join('\n')
    play(order.slice(0, -1))
    const drained = watchDrain(recorder)
    play(order.slice(-1))
    assert.equal(await drained(), true, trace)
    assert.deepEqual(
      recorder.exchanges().map(factsOf),
      [
        hop('/login', 303, [], 2),
        hop('/mid', 302, ['state'], 0),
        hop('/cb', 200, ['state', 'sid'], 0),
      ],
      trace,
    )
    assert.equal(recorder.wireLog().kind, 'lossless')
  }

  const unproven = [hop('/login', 303, [], null), hop('/mid', 302, ['state'], null)]
  for (const [name, network, expected] of [
    [
      'a surplus response ExtraInfo',
      [...NETWORK, gotInfo(200)],
      [...unproven, hop('/cb', 200, ['state', 'sid'], null)],
    ],
    [
      'a response ExtraInfo of another status',
      NETWORK.map(e => (e[1]['statusCode'] === 302 ? gotInfo(200) : e)),
      [...unproven, hop('/cb', 200, ['state', 'sid'], null)],
    ],
    [
      'a surplus request ExtraInfo',
      [...NETWORK, sentInfo(['sid'])],
      [hop('/login', 303, null, 2), hop('/mid', 302, null, 0), hop('/cb', 200, null, 0)],
    ],
  ] as const)
    test(`${name} leaves every hop of the chain unproven`, async () => {
      const { recorder, play } = await fakePage()
      play([...RENDERER, ...network])
      assert.deepEqual(recorder.exchanges().map(factsOf), expected)
    })

  test('a lost response ExtraInfo never falls back to the redirect view, and only the signal ends its drain', async () => {
    const { recorder, play } = await fakePage()
    play([...RENDERER, ...NETWORK.filter(e => e[1]['statusCode'] !== 303)])
    const drained = watchDrain(recorder)
    assert.equal(await drained(), false)
    await recorder.drain(AbortSignal.abort())
    assert.deepEqual(
      recorder.exchanges().map(e => [e.exchange.sealed, e.exchange.responseHeaders.kind]),
      Array(3).fill([false, 'truncated']),
    )
  })

  test('a last hop blocked before dispatch leaves the earlier hops sealed', async () => {
    const { recorder, play } = await fakePage()
    play([...RENDERER.slice(0, 3), FAILED, ...NETWORK.slice(0, 4)])
    assert.equal(await watchDrain(recorder)(), true)
    assert.deepEqual(recorder.exchanges().map(factsOf), [
      hop('/login', 303, [], 2),
      hop('/mid', 302, ['state'], 0),
      hop('/cb', 0, null, null),
    ])
  })

  test('a hop answered from cache has no ExtraInfo and never takes its neighbour’s', async () => {
    const { recorder, play } = await fakePage()
    play([
      issue('/login', 'GET'),
      issue('/cb', 'GET', { status: 303, announced: false }),
      answer(200),
      FINISHED,
      sentInfo(['sid']),
      gotInfo(200),
    ])
    assert.equal(await watchDrain(recorder)(), true)
    assert.deepEqual(recorder.exchanges().map(factsOf), [
      hop('/login', 303, null, null),
      hop('/cb', 200, ['sid'], 0),
    ])
  })

  test('Chromium denying an ExtraInfo it later sends (a redirected fetch) is waited out, not believed', async () => {
    const { recorder, play } = await fakePage()
    play([issue('/login', 'GET'), sentInfo([]), answer(200, false), FINISHED])
    const drained = watchDrain(recorder)
    assert.equal(await drained(), false)
    play([gotInfo(200)])
    assert.equal(await drained(), true)
    assert.equal(recorder.exchanges()[0]?.exchange.sealed, true)
  })

  test('a fetch whose body the page never reads settles on its response head', async () => {
    const { recorder, play, emit } = await fakePage()
    emit('Network.requestWillBeSent', {
      ...ID,
      frameId: 'F',
      type: 'Fetch',
      request: { url: `${TARGET}/api`, method: 'GET', headers: {} },
    })
    const drained = watchDrain(recorder)
    assert.equal(await drained(), false)
    play([sentInfo([]), gotInfo(200), answer(200)])
    assert.equal(await drained(), true)
    const ex = recorder.exchanges()[0]!.exchange
    assert.deepEqual([ex.sealed, ex.responseEntity.kind], [true, 'truncated'])
  })
})

// ---------------------------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------------------------

describe('iframe navigations', () => {
  test('a form POST into a fresh sink iframe drains to its end in the OOPIF, initiated by the page', async () => {
    const { recorder, emit, child } = await fakePage()
    emit('Page.frameAttached', { frameId: 'SINK', parentFrameId: 'F' })
    emit('Page.frameStartedLoading', { frameId: 'SINK' })
    const [, request] = issue('/transfer', 'POST')
    emit('Network.requestWillBeSent', { ...request, frameId: 'SINK' })
    for (const e of [sentInfo(['sid']), gotInfo(200), answer(200)]) emit(...e)
    const drained = watchDrain(recorder)
    emit('Target.attachedToTarget', {
      sessionId: 'S1',
      waitingForDebugger: true,
      targetInfo: { targetId: 'T1', type: 'iframe', url: '' },
    })
    emit('Page.frameDetached', { frameId: 'SINK', reason: 'swap' })
    assert.equal(await drained(), false)
    child(...FINISHED)
    child('Page.frameStoppedLoading', { frameId: 'SINK' })
    assert.equal(await drained(), true)
    const [only, ...others] = recorder.exchanges()
    assert.equal(others.length, 0)
    assert.equal(only?.exchange.sealed, true)
    assert.equal(only.exchange.initiatorOrigin, CANARY)
    assert.deepEqual(only.exchange.responseEntity, {
      kind: 'lossless',
      mediaType: '',
      text: 'delivered',
    })
  })

  for (const [url, gaps] of [
    ['about:srcdoc', ['oopif']],
    ['chrome-error://chromewebdata/', []],
  ] as const)
    test(`a frame already running ${url} when it is attached leaves ${gaps.length} gap(s)`, async () => {
      const { recorder, emit } = await fakePage(url)
      // Its load began on the page's session and ended before its own session listened.
      emit('Page.frameStartedLoading', { frameId: 'SINK' })
      emit('Target.attachedToTarget', {
        sessionId: 'S1',
        waitingForDebugger: false,
        targetInfo: { targetId: 'T1', type: 'iframe', url: '' },
      })
      assert.equal(await watchDrain(recorder)(), true)
      const log = recorder.wireLog()
      const seen = log.kind === 'incomplete' ? log.gaps : []
      assert.deepEqual(
        seen.map(g => g.kind === 'attach_failed' && g.target),
        gaps,
      )
    })
})

// ---------------------------------------------------------------------------------------------
// Readers of a log that is not whole
// ---------------------------------------------------------------------------------------------

describe('readers of a wire log with a hole', () => {
  let clock = 0
  const exchange = (
    method: string,
    url: string,
    o: { cookie?: string; mints?: string; body?: string },
  ) => {
    const sent = (clock += 10)
    return {
      redirectFollowUp: false,
      exchange: {
        ...{ sealed: true, method, url, status: 200, initiatorOrigin: CANARY },
        requestHeaders: {
          kind: 'lossless',
          lines: [
            { name: 'sec-fetch-site', value: 'cross-site' },
            ...(o.cookie === undefined ? [] : [{ name: 'cookie', value: o.cookie }]),
          ],
        },
        requestEntity: { kind: 'lossless', mediaType: '', text: '' },
        responseHeaders: {
          kind: 'lossless',
          lines: o.mints === undefined ? [] : [{ name: 'set-cookie', value: o.mints }],
        },
        responseEntity: { kind: 'lossless', mediaType: 'text/html', text: o.body ?? 'signed out' },
        hostSpan: { sent, done: sent + 5 },
      },
    } as unknown as CrossSiteRecordedWireExchange
  }
  const pageOf = (id: string, authenticated: boolean, wireLog: CrossSiteWireLog): SsoPageRef => ({
    origin: CANARY,
    targetOrigin: TARGET,
    session: {
      ...{ browserContextId: id, authenticated, dispatchedInputs: () => 0 },
      exchanges: () => wireLog.exchanges,
      wireLog: () => wireLog,
    } as unknown as CrossSiteOriginPageSession,
  })
  const lossless = (exchanges: readonly CrossSiteRecordedWireExchange[]): CrossSiteWireLog => ({
    kind: 'lossless',
    exchanges,
  })
  const holes: readonly ((log: CrossSiteWireLog) => CrossSiteWireLog)[] = [
    ({ exchanges }) => ({ kind: 'overflow', exchanges, omitted: 1 }),
    ({ exchanges }) => ({
      kind: 'incomplete',
      exchanges,
      gaps: [{ kind: 'attach_failed', target: 'popup', detail: 'closed' }],
    }),
  ]

  test('the one cross-site request is never named from it', () => {
    const whole = lossless([exchange('POST', `${TARGET}/transfer`, {})])
    const select = (log: CrossSiteWireLog) =>
      selectCrossSiteRequest(pageOf('ctx', true, log).session, TARGET, CANARY)
    assert.equal(select(whole)?.url, `${TARGET}/transfer`)
    for (const hole of holes) assert.equal(select(hole(whole)), null)
  })

  test('sso_login_csrf confirms on a whole victim log and never on one that could hide a pre-callback cookie', () => {
    const secret = 'attacker-account-canary-0123456789'
    const [good, bad] = [
      `${TARGET}/cb?code=good-code-0123456789`,
      `${TARGET}/cb?code=tampered-code`,
    ]
    const victim = lossless([
      exchange('GET', `${TARGET}/me`, {}),
      exchange('GET', good, { mints: 'sid=a1; Path=/' }),
      exchange('GET', `${TARGET}/me`, { cookie: 'sid=a1', body: secret }),
    ])
    const control = lossless([
      exchange('GET', bad, { mints: 'sid=c1; Path=/' }),
      exchange('GET', `${TARGET}/me`, { cookie: 'sid=c1' }),
    ])
    const judge = (log: CrossSiteWireLog) =>
      judgeCrossSiteSso3B(
        { targetOrigin: TARGET, personaMap: new Map() } as unknown as ProveHostCore,
        {
          ...{ session: 's', exchanges: [] },
          canaries: [{ kind: 'victimCanary', plaintext: secret }],
        } as unknown as RoundState,
        [
          pageOf('attacker', true, lossless([exchange('GET', good, {})])),
          pageOf('victim', false, log),
          pageOf('control', false, control),
        ],
      )?.judgement
    assert.equal(judge(victim)?.reasonCode, 'confirmed')
    for (const hole of holes) assert.equal(judge(hole(victim))?.confirmed, false)
  })

  test('a redirect hop past the record ceiling overflows the log', async () => {
    const { recorder, emit, play } = await fakePage()
    for (let i = 1; i < CROSS_SITE_CDP_MAX_RECORDS; i += 1) {
      const [method, params] = issue(`/a/${i}`, 'GET')
      emit(method, { ...params, requestId: `a-${i}` })
    }
    play([issue('/login', 'POST')])
    assert.equal(recorder.wireLog().kind, 'lossless')
    play([issue('/cb', 'GET', { status: 303, announced: true })])
    const log = recorder.wireLog()
    assert.deepEqual([log.kind, log.kind === 'overflow' && log.omitted], ['overflow', 1])
    assert.ok(log.exchanges.every(e => !e.exchange.sealed))
  })
})

// ---------------------------------------------------------------------------------------------
// Real Chromium
// ---------------------------------------------------------------------------------------------

describe('real Chromium', () => {
  let gap: string | null = null
  let origin = ''
  const server = http.createServer((req, res) => {
    const reply = () => {
      if (req.url === '/transfer')
        res.writeHead(303, { location: '/done', 'set-cookie': ['state=1; Path=/', 'b=2; Path=/'] })
      else res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<p>done</p>')
    }
    setTimeout(reply, 80)
  })
  before(async () => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await browser.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${String(err)}`
    }
  })
  after(() => {
    server.closeAllConnections()
    server.close()
  })

  /** One anonymous page on a fresh cross-site origin serving `html`. */
  async function withPage(
    html: string,
    run: (session: CrossSiteOriginPageSession, xsOrigin: string) => Promise<void>,
    launcher?: Parameters<typeof openCrossSiteLiveOrigin>[3],
  ): Promise<void> {
    const signal = AbortSignal.timeout(20_000)
    const grant = { tier: 1, canRead: (o: string) => o === origin, audit: () => undefined }
    const xs = await openCrossSiteLiveOrigin(
      {
        targetOrigin: origin,
        upstreams: new Map(),
        custody: { kind: 'guarded', admit: async () => undefined },
        signal,
      },
      grant as unknown as Grant,
      () => [],
      launcher,
    )
    assert.ok(xs.kind === 'open')
    try {
      const route = { status: 200, headerEntries: [['content-type', 'text/html']], body: html }
      xs.setRoutes(new Map([['/', route as never]]))
      const session = await xs.newPage(null, signal, { kind: 'unarmed' })
      await session.page.goto(`${xs.origin}/`)
      await run(session, xs.origin)
    } finally {
      await xs.close()
    }
  }

  test('a delayed cross-site form POST into an iframe seals every hop before drain returns', async t => {
    if (gap !== null) return t.skip(gap)
    const form =
      `<iframe name="sink"></iframe><form method="POST" target="sink" action="${origin}/transfer">` +
      '<input name="amount" value="1"></form><script>document.forms[0].submit()</script>'
    await withPage(form, async (session, xsOrigin) => {
      await session.drain()
      const log = session.wireLog()
      assert.equal(log.kind, 'lossless')
      const hops = log.exchanges.filter(e => e.exchange.url.startsWith(origin))
      assert.deepEqual(hops.map(factsOf), [
        { ...hop('/transfer', 303, [], 2), redirectFollowUp: false },
        hop('/done', 200, [], 0),
      ])
      const post = selectCrossSiteRequest(session, origin, xsOrigin)
      assert.equal(post?.method, 'POST')
      assert.deepEqual(
        post.requestEntity.kind === 'lossless' && post.requestEntity.text,
        'amount=1',
      )
      const done = hops[1]!.exchange.responseEntity
      assert.equal(done.kind === 'lossless' && done.text, '<p>done</p>')
    })
  })

  test('a popup whose CDP attach fails makes the whole context incomplete', async t => {
    if (gap !== null) return t.skip(gap)
    const launcher = async (options: never) => {
      const { chromium } = await import('playwright-core')
      const browser = await chromium.launch(options)
      const newContext = browser.newContext.bind(browser)
      browser.newContext = async o => {
        const context = await newContext(o)
        const attach = context.newCDPSession.bind(context)
        context.newCDPSession = async page => {
          if (context.pages().indexOf(page as never) > 0) throw new Error('attach refused')
          return attach(page)
        }
        return context
      }
      return browser as unknown as PlaywrightBrowser
    }
    const opener = `<script>open('${origin}/popup')</script>`
    await withPage(
      opener,
      async session => {
        for (let i = 0; i < 50 && session.wireLog().kind === 'lossless'; i += 1)
          await new Promise(resolve => setTimeout(resolve, 20))
        const log = session.wireLog()
        assert.ok(log.kind === 'incomplete', log.kind)
        assert.deepEqual(
          log.gaps.map(g => g.kind === 'attach_failed' && g.target),
          ['popup'],
        )
      },
      launcher as never,
    )
  })
})
