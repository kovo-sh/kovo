/**
 * The page requests Playwright's `context.route` cannot hand the WireTap (`layer: boundary`), paused where they would
 * leave Chromium and handed to the same route handler:
 *
 *  - a redirect hop: Playwright routes only the first URL of a redirect chain and continues every followed request
 *    itself, so it would leave without the broker (no `HttpOnly` cookie or auth header, no `Set-Cookie` custody). The
 *    host follows none for the page: between two hops Chromium applies its own CORS rules (each answer must permit the
 *    read, the redirect's included; `Origin` turns `null`; a preflight per app), which `cors-fulfill-parity.ts` feeds;
 *  - a request that declares a body Playwright shows no bytes of: it reports a bodiless request and an unreadable
 *    upload (a stream, a file on disk) alike, while `Fetch.requestPaused` tells them apart ({@link exposesNoBody});
 *  - a request whose cookies Chromium must be asked for again (`CredentialMarkers.mustAskAgain`). A document, and a hop
 *    that is at the gate already, are asked for again by a redirect to their own URL (`CredentialMarkers.sendBack`).
 *
 * One CDP `Fetch` session on the BROWSER target sits nearest to the network, behind Playwright's own routes: it sees only
 * what Playwright lets go, and Playwright keeps its own record of every hop (`redirectedFrom()`, `response.url()`).
 * The pooled process serves many contexts, so a paused hop is joined to the Playwright request it is: by method and URL,
 * and by Chromium's frame id when several are alike. Alike and undecided is refused, never sent for another context.
 *
 * The page a redirect lands on keeps its WebSockets, which Chromium dials through the visit's proxy itself:
 *  - a document fulfilled over CDP has no network address, so Chromium's Local Network Access check would refuse it a
 *    loopback socket: its origin alone is granted that permission;
 *  - Playwright answers the proxy's credential challenge for a request, never for a socket: the context's first
 *    followed document hop passes that challenge on a URL the proxy answers itself, before the broker's answer replaces it.
 * Every request and socket still passes the WireTap, the scope guard and the visit's proxy.
 */
import { bindContractSnapshot, withoutContractScope } from '../../core/contracts/index.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { LOOPBACK_PROXY_HANDSHAKE_URL } from '../egress/gateway-loopback-handlers.ts'
import { hostCdpSessionOf } from './browser-witness-cdp.ts'
import { cdpObj, cdpStr } from './browser-witness-wire-ledger.ts'
import type {
  PlaywrightBrowserContext,
  PlaywrightCdpSession,
  PlaywrightLiveRoute,
  PlaywrightRequest,
} from './launch.ts'
import { attestEmptyBody, tappedBodyOf } from './wire-tap-resource-types.ts'
import type { WireTapRoute } from './wire-tap.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import {
  type CredentialMarkers,
  isOwnAppRequest,
  type SelfRedirect,
} from './browser-credentials-mode.ts'

const LOCAL_NETWORK_ACCESS = 'local-network-access'

/** The members of a `Fetch.requestPaused` event the gate reads. */
interface PausedRequest {
  readonly requestId: string
  readonly frameId: string
  /** Set once the request was answered (or failed): the gate asks for that of a proxy handshake only. */
  readonly responseStatusCode?: number
  readonly responseErrorReason?: string
  readonly request: {
    readonly url: string
    readonly method: string
    readonly headers: Readonly<Record<string, string>>
    readonly hasPostData?: boolean
    readonly postDataEntries?: readonly { readonly bytes?: string }[]
  }
}

/** A WireTap route over a genuine Playwright request (its identity keys the lease's redirect links). */
export type PageRoute = Omit<WireTapRoute, 'request'> & { request(): PlaywrightRequest }
type PageRouteHandler = (route: PageRoute) => Promise<void> | void

/** One Playwright request on its way to the gate, and the context's handler that answers it. */
interface ExpectedHop {
  readonly key: string
  readonly request: PlaywrightRequest
  readonly context: PlaywrightBrowserContext
  /** The answer that has Chromium show the request once more, if the `headers` it shows now leave its cookies open. */
  readonly sendBack: (headers: Readonly<Record<string, string>>) => Promise<SelfRedirect | null>
  readonly answer: (route: PageRoute) => Promise<void>
}

function hopKey(method: string, rawUrl: string): string {
  const url = URL.parse(rawUrl)
  if (url !== null) url.hash = ''
  return `${method.toUpperCase()} ${url?.href ?? rawUrl}`
}

/** Chromium says the request carries no body byte. An entry without `bytes` is a body it does not show: never empty. */
export function exposesNoBody(request: Omit<PausedRequest['request'], 'headers'>): boolean {
  if (request.hasPostData !== true) return true
  const entries = request.postDataEntries ?? []
  return entries.length > 0 && entries.every(entry => entry.bytes === '')
}

function treeHolds(tree: unknown, frameId: string): boolean {
  const { frame, childFrames } = cdpObj(tree)
  if (cdpStr(cdpObj(frame).id) === frameId) return true
  return Array.isArray(childFrames) && childFrames.some(child => treeHolds(child, frameId))
}

/**
 * Whether `hop` was issued in Chromium's frame `frameId` (`false` when its page cannot say). A main frame's id is its
 * page's target id, which the browser process answers: the renderer answers nothing while its page navigates.
 */
async function issuedIn(hop: ExpectedHop, frameId: string): Promise<boolean> {
  try {
    const frame = hop.request.frame()
    const session = await hostCdpSessionOf(hop.context, frame.page())
    if (session === null) return false
    const { targetInfo } = cdpObj(await session.send('Target.getTargetInfo'))
    const inMain = cdpStr(cdpObj(targetInfo).targetId) === frameId
    if (inMain || frame.parentFrame() === null) return inMain && frame.parentFrame() === null
    return treeHolds(cdpObj(await session.send('Page.getFrameTree')).frameTree, frameId)
  } catch {
    // A page that is closing or not reported yet joins nothing: the caller refuses an undecided hop.
    return false
  }
}

/** The network-nearest gate of one Chromium process; it lives and dies with that process. */
class NativeHopGate {
  readonly #session: Pick<PlaywrightCdpSession, 'send' | 'on'>
  readonly #expected = new Set<ExpectedHop>()
  /** Followed document hops at the proxy's own URL, by paused request id. */
  readonly #handshakes = new Map<string, { context: PlaywrightBrowserContext; done: () => void }>()
  readonly #proxied = new WeakSet<PlaywrightBrowserContext>()

  constructor(session: Pick<PlaywrightCdpSession, 'send' | 'on'>) {
    this.#session = session
  }

  async open(): Promise<this> {
    this.#session.on('Fetch.requestPaused', paused => {
      this.#onPaused(paused).catch((err: unknown) => {
        console.warn(`page hop refused: ${err instanceof Error ? err.message : String(err)}`)
        // A page that is already gone has forgotten the hop, and nothing leaves for it.
        this.#refuse(paused.requestId).catch(reportCustodyFailure('route_abort'))
      })
    })
    // Proxy credentials stay Playwright's.
    await this.#session.send('Fetch.enable', {
      handleAuthRequests: false,
      patterns: [{ urlPattern: '*', requestStage: 'Request' }],
    })
    return this
  }

  expect(hop: ExpectedHop): void {
    this.#expected.add(hop)
  }

  /** Forget the hops of a request that ended, or of a whole closed context. */
  forget(gone: PlaywrightRequest | PlaywrightBrowserContext): void {
    for (const hop of this.#expected)
      if (hop.request === gone || hop.context === gone) this.#expected.delete(hop)
    for (const [id, { context }] of this.#handshakes)
      if (context === gone) this.#handshakes.delete(id)
  }

  async #refuse(requestId: string): Promise<void> {
    await this.#session.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' })
  }

  async #onPaused(paused: PausedRequest): Promise<void> {
    const { requestId, request } = paused
    if (paused.responseStatusCode !== undefined || paused.responseErrorReason !== undefined) {
      this.#handshakes.get(requestId)?.done()
      this.#handshakes.delete(requestId)
      return
    }
    const key = hopKey(request.method, request.url)
    const alike = [...this.#expected].filter(hop => hop.key === key)
    if (alike.length === 0) {
      await this.#session.send('Fetch.continueRequest', { requestId })
      return
    }
    const hop = alike.length === 1 ? alike[0] : await this.#issuerOf(alike, paused.frameId)
    if (hop === undefined || !this.#expected.delete(hop)) return await this.#refuse(requestId)
    const route = this.#routeOf(requestId, hop.request)
    const again = await hop.sendBack(request.headers)
    if (again !== null) return await route.fulfill(again)
    if (exposesNoBody(request)) attestEmptyBody(hop.request)
    if (hop.request.redirectedFrom() !== null && hop.request.resourceType() === 'document') {
      const { origin } = new URL(request.url)
      await hop.context.grantPermissions([LOCAL_NETWORK_ACCESS], { origin })
      await this.#passProxyChallenge(requestId, hop.context)
    }
    await hop.answer(route)
  }

  /** Chromium holds the context's proxy credentials once one of its requests passed the challenge. */
  async #passProxyChallenge(requestId: string, context: PlaywrightBrowserContext): Promise<void> {
    if (this.#proxied.has(context)) return
    const answered = new Promise<void>(done => this.#handshakes.set(requestId, { context, done }))
    await this.#session.send('Fetch.continueRequest', {
      requestId,
      url: LOOPBACK_PROXY_HANDSHAKE_URL,
      method: 'GET',
      headers: [{ name: 'accept', value: '*/*' }],
      interceptResponse: true,
    })
    await answered
    this.#proxied.add(context)
  }

  async #issuerOf(alike: readonly ExpectedHop[], frameId: string) {
    const issued = await Promise.all(alike.map(hop => issuedIn(hop, frameId)))
    // Two alike of one frame are interchangeable; one a parallel pause took meanwhile is no longer a candidate.
    return alike.find((hop, i) => issued[i] === true && this.#expected.has(hop))
  }

  #routeOf(requestId: string, request: PlaywrightRequest): PageRoute {
    return {
      request: () => request,
      abort: () => this.#refuse(requestId),
      fulfill: async ({ status, headers, contentType, body }) => {
        const fields = new Map(Object.entries(headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]))
        if (contentType !== undefined) fields.set('content-type', contentType)
        await this.#session.send('Fetch.fulfillRequest', {
          requestId,
          responseCode: status ?? 200,
          responseHeaders: [...fields].map(([name, value]) => ({ name, value })),
          body: Buffer.from(body ?? '').toString('base64'),
        })
      },
    }
  }
}

/** One gate per Chromium process, dropped with it. */
const gates = new WeakMap<object, Promise<NativeHopGate>>()

/** The gate of the context's process; `null`: a structural context with no Chromium behind it. */
async function nativeHopGateOf(
  context: Partial<PlaywrightBrowserContext>,
): Promise<NativeHopGate | null> {
  const browser = context.browser?.() ?? null
  if (browser === null || typeof browser.newBrowserCDPSession !== 'function') return null
  const held = gates.get(browser)
  if (held !== undefined) return await held
  // Every run on the process shares the gate, so its own events report into no run's scope.
  const opening = withoutContractScope(async () =>
    new NativeHopGate(await browser.newBrowserCDPSession!()).open(),
  )
  gates.set(browser, opening)
  opening.catch(() => gates.delete(browser))
  return await opening
}

/** Playwright shows a declared body it has no bytes of: only the gate can say whether there is one. */
function bodyUndecided(request: PlaywrightRequest): boolean {
  const headers = asRawCallerHeaders(request.headers())
  return tappedBodyOf(request.method().toUpperCase(), headers, request).kind === 'unavailable'
}

/**
 * `context.route(url, handler)` for every request of the context, the ones Playwright does not route included. Call it
 * before the context opens a page. A structural context gets Playwright's route alone. `pageOrigin`: the page's own app,
 * whose requests carry every cookie, so that nobody asks Chromium about them.
 */
export async function routeEveryHop(
  raw: unknown,
  url: string,
  handler: PageRouteHandler,
  markers: CredentialMarkers,
  pageOrigin: () => string | null,
): Promise<void> {
  const context = raw as PlaywrightBrowserContext
  const gate = await nativeHopGateOf(context)
  if (gate === null) return void (await context.route(url, handler))
  // The gate's session is shared: its events must not run in the async context of whichever visit opened it.
  const inOwner = bindContractSnapshot(handler)
  const isOwn = (request: PlaywrightRequest): boolean =>
    isOwnAppRequest(request, URL.parse(request.url()), pageOrigin())
  const sendBack = async (
    request: PlaywrightRequest,
    headers: Readonly<Record<string, string>>,
  ): Promise<SelfRedirect | null> => {
    if (isOwn(request)) return null
    markers.read(request, headers)
    return await markers.sendBack(request)
  }
  const expect = (request: PlaywrightRequest): void =>
    gate.expect({
      key: hopKey(request.method(), request.url()),
      request,
      context,
      sendBack: headers => sendBack(request, headers),
      answer: async route => await inOwner(route),
    })
  // Playwright reports a followed request as it continues it, before the gate can see it paused.
  context.on('request', request => {
    if (request.redirectedFrom() !== null) expect(request)
  })
  context.on('requestfailed', request => gate.forget(request))
  context.on('close', () => gate.forget(context))
  await context.route(url, async (route: PlaywrightLiveRoute) => {
    const request = route.request()
    if (request.resourceType() === 'document') {
      const again = await sendBack(request, request.headers())
      if (again !== null) return await route.fulfill(again)
    }
    const askAgain = !isOwn(request) && (await markers.mustAskAgain(request))
    if (!askAgain && !bodyUndecided(request)) return await handler(route)
    expect(request)
    await route.continue()
  })
}
