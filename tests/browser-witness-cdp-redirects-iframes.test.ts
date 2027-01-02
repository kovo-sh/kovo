/**
 * The CDP witness bus (<5s): redirect hops keep their own raw headers whichever pipe reports first, anything uncountable
 * stays unproven, and a cross-site form posted into an iframe seals before the drain returns.
 *
 * The fake sessions replay recorded Chromium event orders (`Network.requestWillBeSent` / `responseReceived` from the
 * renderer, the two `...ExtraInfo` events from the network service, each pipe in order). The same bus on
 * real Chromium: `tests/ui/browser-witness-cdp-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { CROSS_SITE_WITNESS_BUDGET } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { crossSiteHostNow } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireLog,
} from '../src/server/core/ports/browser-witness.ts'
import {
  attachCrossSiteWireRecorder,
  type CrossSiteWireRecorder,
} from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type { PlaywrightLivePage } from '../src/server/boundary/browser/launch.ts'
import { selectCrossSiteRequest } from '../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import {
  judgeCrossSiteSso3B,
  type SsoPageRef,
} from '../src/server/verify/coding-prove/prove-cross-site-sso.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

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
    { newCDPSession: async () => cdp },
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
      recorder.wireLog().exchanges.map(factsOf),
      [
        hop('/login', 303, [], 2),
        hop('/mid', 302, ['state'], 0),
        hop('/cb', 200, ['state', 'sid'], 0),
      ],
      trace,
    )
    assert.equal(recorder.wireLog().kind, 'lossless')
  }

  test('every hop of a chain keeps its CDP request id, whatever else the page loads in between', async () => {
    const { recorder, play } = await fakePage()
    const as = (requestId: string, [method, params]: Event): Event => [
      method,
      { ...params, requestId },
    ]
    play([RENDERER[0]!, as('other', issue('/asset', 'GET')), ...RENDERER.slice(1)])
    assert.deepEqual(
      recorder
        .wireLog()
        .exchanges.map(e => [e.requestId, new URL(e.exchange.url).pathname, e.redirectFollowUp]),
      [
        ['r', '/login', false],
        ['other', '/asset', false],
        ['r', '/mid', true],
        ['r', '/cb', true],
      ],
    )
  })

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
      assert.deepEqual(recorder.wireLog().exchanges.map(factsOf), expected)
    })

  test('a lost response ExtraInfo never falls back to the redirect view, and only the signal ends its drain', async () => {
    const { recorder, play } = await fakePage()
    play([...RENDERER, ...NETWORK.filter(e => e[1]['statusCode'] !== 303)])
    const drained = watchDrain(recorder)
    assert.equal(await drained(), false)
    assert.deepEqual(await recorder.drain(AbortSignal.abort()), {
      kind: 'deadline',
      pending: ['wire'],
    })
    assert.deepEqual(
      recorder.wireLog().exchanges.map(e => [e.exchange.sealed, e.exchange.responseHeaders.kind]),
      Array(3).fill([false, 'truncated']),
    )
  })

  test('a settled wire drains as settled, even under a signal that already fired', async () => {
    const { recorder, play } = await fakePage()
    play([...RENDERER.slice(0, 3), FAILED, ...NETWORK.slice(0, 4)])
    assert.deepEqual(await recorder.drain(AbortSignal.abort()), { kind: 'settled' })
  })

  test('a last hop blocked before dispatch leaves the earlier hops sealed', async () => {
    const { recorder, play } = await fakePage()
    play([...RENDERER.slice(0, 3), FAILED, ...NETWORK.slice(0, 4)])
    assert.equal(await watchDrain(recorder)(), true)
    assert.deepEqual(recorder.wireLog().exchanges.map(factsOf), [
      hop('/login', 303, [], 2),
      hop('/mid', 302, ['state'], 0),
      hop('/cb', 0, null, null),
    ])
  })

  test('an answered load the page could not read seals its wire, marked failed, with the body unread', async () => {
    // CORS refuses the answer: Chromium reports no `responseReceived`, only the raw headers and the failure.
    for (const order of interleavings(
      [issue('/login', 'POST'), FAILED],
      [sentInfo(['sid']), gotInfo(200)],
    )) {
      const { recorder, play } = await fakePage()
      play(order)
      assert.equal(await watchDrain(recorder)(), true)
      assert.deepEqual(recorder.wireLog().exchanges.map(factsOf), [hop('/login', 200, ['sid'], 0)])
      const ex = recorder.wireLog().exchanges[0]!.exchange
      assert.deepEqual([ex.loadFailed, ex.responseEntity.kind], [true, 'truncated'])
      assert.ok(Number.isFinite(ex.hostSpan.done))
    }
  })

  for (const [name, network] of [
    ['never answered', [sentInfo(['sid'])]],
    ['whose sent headers are unwitnessed', [gotInfo(200)]],
    ['answered twice', [sentInfo(['sid']), gotInfo(200), gotInfo(200)]],
  ] as const)
    test(`a failed load ${name} stays unsealed`, async () => {
      const { recorder, play } = await fakePage()
      play([issue('/login', 'POST'), ...network, FAILED])
      const ex = recorder.wireLog().exchanges[0]!.exchange
      assert.deepEqual([ex.sealed, ex.loadFailed], [false, true])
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
    assert.deepEqual(recorder.wireLog().exchanges.map(factsOf), [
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
    assert.equal(recorder.wireLog().exchanges[0]?.exchange.sealed, true)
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
    const ex = recorder.wireLog().exchanges[0]!.exchange
    assert.deepEqual([ex.sealed, ex.responseEntity.kind], [true, 'truncated'])
  })

  test('an XHR is waited out to its end; cut before it, only an answered and recorded one is a stream', async () => {
    const { recorder, play, emit } = await fakePage()
    emit('Network.requestWillBeSent', {
      ...ID,
      frameId: 'F',
      type: 'XHR',
      request: { url: `${TARGET}/xhr_streaming`, method: 'POST', headers: {} },
    })
    const drained = watchDrain(recorder)
    const cut = () => recorder.drain(AbortSignal.abort())
    assert.deepEqual(await cut(), { kind: 'deadline', pending: ['wire'] })
    play([sentInfo([]), answer(200)])
    assert.deepEqual(await cut(), { kind: 'deadline', pending: ['wire'] })
    play([gotInfo(200)])
    assert.deepEqual(await cut(), { kind: 'deadline', pending: ['stream'] })
    assert.equal(await drained(), false)
    play([FINISHED])
    assert.equal(await drained(), true)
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
    const [only, ...others] = recorder.wireLog().exchanges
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
      const reportedAfter = crossSiteHostNow()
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
      for (const g of seen)
        assert.ok(g.kind === 'attach_failed' && g.target === 'oopif' && g.since >= reportedAfter)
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
      wireLog: () => wireLog,
    } as unknown as CrossSiteOriginPageSession,
  })
  const lossless = (exchanges: readonly CrossSiteRecordedWireExchange[]): CrossSiteWireLog => ({
    kind: 'lossless',
    exchanges,
  })
  type Hole = (log: CrossSiteWireLog) => CrossSiteWireLog
  /** Every hole whose first unseen request the host can date, dated `since`. */
  const datedHoles = (since: number): readonly Hole[] => [
    ({ exchanges }) => ({ kind: 'overflow', exchanges, omitted: 1, since }),
    ({ exchanges }) => ({
      kind: 'incomplete',
      exchanges,
      gaps: [{ kind: 'attach_failed', target: 'oopif', detail: 'late', since }],
    }),
    ({ exchanges }) => ({
      kind: 'incomplete',
      exchanges,
      gaps: [
        { kind: 'attach_failed', target: 'oopif', detail: 'late', since: Infinity },
        { kind: 'record_overflow', omitted: 1, since },
      ],
    }),
  ]
  const popupHole: Hole = ({ exchanges }) => ({
    kind: 'incomplete',
    exchanges,
    gaps: [{ kind: 'attach_failed', target: 'popup', detail: 'closed' }],
  })

  test('the one cross-site request is never named from it', () => {
    const whole = lossless([exchange('POST', `${TARGET}/transfer`, {})])
    const select = (log: CrossSiteWireLog) =>
      selectCrossSiteRequest(pageOf('ctx', true, log).session, TARGET, CANARY)
    assert.equal(select(whole)?.url, `${TARGET}/transfer`)
    for (const hole of [popupHole, ...datedHoles(Infinity)]) assert.equal(select(hole(whole)), null)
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
    const judge = (log: CrossSiteWireLog, controlLog: CrossSiteWireLog = control) =>
      judgeCrossSiteSso3B(
        testProveHostCore({ targetOrigin: TARGET, personas: [] }),
        {
          ...{ session: 's', exchanges: [] },
          canaries: [{ kind: 'victimCanary', plaintext: secret }],
        } as unknown as RoundState,
        [
          pageOf('attacker', true, lossless([exchange('GET', good, {})])),
          pageOf('victim', false, log),
          pageOf('control', false, controlLog),
        ],
        evaluate => evaluate(),
      )?.judgement
    assert.equal(judge(victim)?.reasonCode, 'confirmed')
    const callbackSentAt = victim.exchanges[1]!.exchange.hostSpan.sent
    for (const since of [-Infinity, callbackSentAt - 1, callbackSentAt, Number.NaN])
      for (const hole of [popupHole, ...datedHoles(since)])
        assert.equal(judge(hole(victim))?.reasonCode, 'sso_malformed_input', String(since))
    for (const hole of datedHoles(callbackSentAt + 1))
      assert.equal(judge(hole(victim))?.reasonCode, 'confirmed')

    // A control whose pre-callback cookies are unprovable still counts when its later readback presents only minted ones.
    const controlLog = (before: string, cookie: string, after = 'signed out') =>
      popupHole(
        lossless([
          exchange('GET', `${TARGET}/me`, { body: before }),
          exchange('GET', bad, { mints: 'sid=c1; Path=/' }),
          exchange('GET', `${TARGET}/me`, { cookie, body: after }),
        ]),
      )
    const invalid = 'sso_invalid_callback_control_invalid'
    assert.equal(judge(victim, controlLog('signed out', 'sid=c1'))?.reasonCode, 'confirmed')
    assert.equal(judge(victim, controlLog('signed out', 'sid=c1; pref=p'))?.reasonCode, invalid)
    assert.equal(judge(victim, controlLog(secret, 'sid=c1'))?.reasonCode, invalid)
    const accepted = judge(victim, controlLog('signed out', 'sid=c1', secret))
    assert.equal(accepted?.confirmed, false)
    assert.match(accepted?.reason ?? '', /sso_invalid_callback_accepted/)
  })

  test('a redirect hop past the retention ceiling overflows the log, and nothing on it seals', async () => {
    const { recorder, play } = await fakePage()
    const before = crossSiteHostNow()
    play([issue('/login', 'POST')])
    assert.equal(recorder.wireLog().kind, 'lossless')
    const [method, params] = issue('/cb', 'POST', { status: 307, announced: true })
    const postData = 'x'.repeat(CROSS_SITE_WITNESS_BUDGET.maxRetainedBytes)
    play([[method, { ...params, request: { ...(params['request'] as Params), postData } }]])
    play([sentInfo([]), gotInfo(307), FINISHED])
    const log = recorder.wireLog()
    assert.deepEqual([log.kind, log.kind === 'overflow' && log.omitted], ['overflow', 1])
    const lastKept = Math.max(...log.exchanges.map(e => e.exchange.hostSpan.sent))
    assert.ok(before <= lastKept && log.kind === 'overflow' && log.since >= lastKept)
    assert.deepEqual(
      log.exchanges.map(e => [new URL(e.exchange.url).pathname, e.exchange.sealed]),
      [['/login', false]],
    )
  })
})

// ---------------------------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------------------------

describe('what the ledger retains', () => {
  /** One whole load of `path`, answered as `mimeType`. */
  const load = (path: string, type: string, mimeType: string): readonly Event[] => {
    const [, request] = issue(path, 'GET')
    const events: readonly Event[] = [
      ['Network.requestWillBeSent', { ...request, type }],
      sentInfo(['sid']),
      gotInfo(200, { 'Content-Type': mimeType }),
      ['Network.responseReceived', { hasExtraInfo: true, response: { status: 200, mimeType } }],
      FINISHED,
    ]
    return events.map(([method, params]) => [method, { ...params, requestId: path }])
  }

  test('a page of 700 modules is witnessed whole, every hop sealed with its body', async () => {
    const { recorder, play } = await fakePage()
    for (let i = 0; i < 700; i += 1) play(load(`/m/${i}.js`, 'Script', 'text/javascript'))
    play(load('/api/me', 'Fetch', 'application/json'))
    assert.equal(await watchDrain(recorder)(), true)
    const log = recorder.wireLog()
    assert.deepEqual([log.kind, log.exchanges.length], ['lossless', 701])
    assert.ok(
      log.exchanges.every(e => e.exchange.sealed && e.exchange.responseEntity.kind === 'lossless'),
    )
  })

  for (const [type, mimeType, read] of [
    ['Image', 'image/png', false],
    ['Font', 'font/woff2', false],
    ['Media', 'video/mp4', false],
    ['Image', 'image/svg+xml', true],
    ['Image', 'application/json', true],
    ['Fetch', 'image/png', true],
    ['Image', '', true],
  ] as const)
    test(`a ${type} answered as "${mimeType}" seals with its body ${read ? 'read' : 'unread'}`, async () => {
      const { recorder, play } = await fakePage()
      play(load('/asset', type, mimeType))
      assert.equal(await watchDrain(recorder)(), true)
      const ex = recorder.wireLog().exchanges[0]!.exchange
      assert.deepEqual([ex.sealed, ex.responseEntity.kind], [true, read ? 'lossless' : 'truncated'])
    })
})
