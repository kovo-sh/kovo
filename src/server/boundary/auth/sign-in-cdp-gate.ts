/**
 * Chromium sends a sign-in page's requests itself; this pauses each one before it leaves and again before its answer
 * reaches the page (`layer: boundary`), and does what `form-login-write-guard.ts` says.
 *
 * One CDP `Fetch` session on the BROWSER target, enabled before the first page opens, sees every page, popup, frame
 * (an out-of-process one too), worker and beacon, nearest to the network: after Playwright's own routes on the way out,
 * before them on the way in. A session per page would have to be attached to each new target in a race with its first
 * request. Proxy credentials stay Playwright's (`handleAuthRequests: false`).
 *
 * The gate reads the cookie jar once, before the first page opens: only an empty one lets the page write before the host
 * does anything. Every request refused here is told to `onRefusedWrite` with its reason and the rule that refused it
 * (`SignInGateRefusal`), whether or not it cost the sign-in.
 *
 * Every hop tells its frame, and a write its `Origin`: a script of another site's frame is not the page's, and writes nothing
 * to the app (`foreign_script`). Who asks for a hand-off is told more strictly, for the sign-in's own page too (`sentByOf`).
 *
 * To an outside host the lab lists, only what `sign-in-listed-hosts.ts` lets through leaves: page parts, never data.
 *
 * The browser target tells no `Set-Cookie`, so the sign-in page's own `Network` session does. An answer whose cookies
 * nobody told once that session was asked (a popup's, an out-of-process frame's) counts as one that set some.
 *
 * A request that got no answer ends with the browser's own reason, which tells a change of the computer's network
 * (`sign-in-network-change.ts`) from a refusal made here.
 *
 * A request that is given up ends in no paused answer. The page's own session tells that by loader id; for a popup or an
 * out-of-process frame Playwright's `requestfailed` does. A write of a worker that was terminated is told by nobody: a
 * sign-in held for it is refused when its step ends.
 */
import type {
  AuthBrowserContext,
  AuthBrowserPage,
  AuthBrowserRoute,
} from './auth-browser-driver.ts'
import { CREDENTIAL_PROVENANCE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import {
  asRawCallerHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
  type LosslessHeaderList,
} from '../../core/http/header-planes.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'
import { ownAnswerReason } from '../egress/gateway-headers.ts'
import type { SignInAnswer, SignInCustodyGate, SignInDelivery } from './form-login-write-guard.ts'
import { hiddenValues, shownAddress } from './login-observation.ts'
import { cookieCredentialShape } from './persona-token-discovery.ts'
import type { RefusedHop, RefusedWrite, SignInGateRefusal } from './sign-in-blocked-requests.ts'
import type { ListedHostGate } from './sign-in-listed-hosts.ts'
import { requestKey } from './sign-in-page-activity.ts'
import {
  deliveredValues,
  headerCarriedValues,
  readSignInRequest,
  redirectTargetOf,
  type DeclaredSignInHeaders,
  type SignInDestination,
  type SignInRequest,
  type SignInRequestBody,
  type SignInSender,
} from './sign-in-write-surface.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** What `Fetch.requestPaused` tells of one hop, before it leaves and once its answer's head is here. */
interface PausedHop {
  readonly requestId: string
  readonly networkId?: string
  readonly frameId: string
  readonly resourceType: string
  readonly redirectedRequestId?: string
  readonly request: {
    readonly url: string
    readonly urlFragment?: string
    readonly method: string
    readonly headers: Readonly<Record<string, string>>
    readonly hasPostData?: boolean
    readonly postDataEntries?: readonly { readonly bytes?: string }[]
  }
  readonly responseErrorReason?: string
  readonly responseStatusCode?: number
  readonly responseHeaders?: readonly { readonly name: string; readonly value: string }[]
}

type RedirectRefusal = Pick<RefusedHop, 'reason' | 'refusedBy' | 'overHttps'>

export interface SignInCdpGateConfig {
  readonly writes: SignInCustodyGate
  readonly destinationOf: (url: URL) => SignInDestination
  /** Scope and DNS pins of a redirect hop, which no Playwright route sees; why it is refused and by what, or null. */
  readonly refusesHop: (hop: {
    url: URL
    method: string
    document: boolean
  }) => Promise<RedirectRefusal | null>
  /** Judges every hop to an outside host the lab lists. */
  readonly listedHosts: ListedHostGate
  readonly declaredHeaders: DeclaredSignInHeaders
  /** What no log may show of an address, as of now (`HiddenValues.everywhere`). */
  readonly hidden: () => readonly string[]
  readonly timeoutMs: number
  /** A refused write the page sent after a secret left: its headers may hold the session. */
  readonly observeRefusedWrite: (
    request: { method: string; url: string },
    headers: LosslessHeaderList,
  ) => void
  /** Every refusal of this gate, a write's or not, with its kind. */
  readonly onRefusedWrite: (refusal: SignInGateRefusal) => void
}

/** `unavailable`: the driver has no CDP. Nothing judges a write then, so none may leave. */
export type SignInCdpGate =
  | { readonly kind: 'unavailable' }
  | {
      readonly kind: 'attached'
      readonly attachPage: (page: AuthBrowserPage) => Promise<void>
      /** Call once the context is closed: Chromium lets every request go that is still paused. */
      readonly dispose: () => Promise<void>
    }

type PlaywrightRequest = ReturnType<AuthBrowserRoute['request']>

/** The requests of the whole context, popups and out-of-process frames included, that have not ended yet. */
class LiveRequests {
  readonly #byKey = new Map<string, Set<PlaywrightRequest>>()

  /** `onGone`: no request of that method and URL is left. Two alike are told apart by nobody, so both must end. */
  constructor(context: Pick<AuthBrowserContext, 'on'>, onGone: (key: string) => void) {
    context.on?.('request', request => {
      const key = requestKey(request.method?.() ?? '', request.url())
      const alike = this.#byKey.get(key) ?? new Set()
      this.#byKey.set(key, alike.add(request))
    })
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        const key = requestKey(request.method?.() ?? '', request.url())
        const alike = this.#byKey.get(key)
        if (alike?.delete(request) !== true || alike.size > 0) return
        this.#byKey.delete(key)
        onGone(key)
      })
  }
}

/**
 * Whether a script or a form asks for writes of a CDP `Network.ResourceType`. The browser itself sends the others, such as a report on
 * a content policy, and the `ping` of a link, which has a header of its own that `navigator.sendBeacon` cannot set.
 */
function isAskedByPage(resourceType: string, headers: LosslessHeaderList): boolean {
  switch (resourceType) {
    case 'Document':
    case 'XHR':
    case 'Fetch':
      return true
    case 'Ping':
      return singleHeaderValue(headers, 'ping-to').kind === 'absent'
    default:
      return false
  }
}

function bodyOf({ request }: PausedHop): SignInRequestBody {
  if (request.hasPostData !== true) return { kind: 'none' }
  const parts = (request.postDataEntries ?? []).map(entry => entry.bytes)
  const told = parts.filter(bytes => bytes !== undefined)
  // A stream, or a part Chromium does not show.
  if (parts.length === 0 || told.length < parts.length) return { kind: 'opaque_stream' }
  return { kind: 'bytes', bytes: Buffer.concat(told.map(bytes => Buffer.from(bytes, 'base64'))) }
}

/** The `Set-Cookie` side channel of the sign-in page: per loader id, whether each hop's answer set a cookie. It goes with its browser. */
class AnswerCookies {
  readonly #hops = new Map<string, { readonly told: boolean[]; read: number }>()
  #session: Pick<PlaywrightCdpSession, 'send'> | null = null

  /** Call before the page goes anywhere. */
  follow(session: Pick<PlaywrightCdpSession, 'send' | 'on'>): void {
    this.#session = session
    session.on('Network.responseReceivedExtraInfo', ({ requestId, headers }) =>
      this.#of(requestId).told.push(
        Object.keys(headers).some(name => name.toLowerCase() === 'set-cookie'),
      ),
    )
  }

  #of(networkId: string) {
    const hops = this.#hops.get(networkId) ?? { told: [], read: 0 }
    this.#hops.set(networkId, hops)
    return hops
  }

  forget(networkId: string): void {
    this.#hops.delete(networkId)
  }

  /** The next hop's index: called once per answer, whether or not anybody asks about its cookies. */
  answered(networkId: string | undefined): number {
    return networkId === undefined ? 0 : this.#of(networkId).read++
  }

  /**
   * Whether that answer set a cookie; true when the browser does not tell. It tells of an answer before the gate gets it, but
   * a busy machine may bring that word later. So the browser's network process is asked something, on the same session: what it
   * told before comes before what it says to that. The page itself is not asked, for its script may stand still until it has
   * this very answer.
   */
  async setsCookie(networkId: string | undefined, hop: number, { href }: URL): Promise<boolean> {
    if (networkId === undefined) return true
    const { told } = this.#of(networkId)
    if (told.length <= hop)
      await this.#session
        ?.send('Network.getCookies', { urls: [href] })
        .catch(reportCustodyFailure('response_body'))
    return told[hop] ?? true
  }
}

/** The error text may hold what a request carried, so only its kind is told. */
function reportFailure(err: unknown): void {
  const error = err instanceof Error ? err.name : typeof err
  console.warn(JSON.stringify({ type: 'auth.sign_in_gate.failed', error }))
}

export async function attachSignInCdpGate(
  context: Pick<AuthBrowserContext, 'browser' | 'newCDPSession' | 'cookies' | 'on'>,
  config: SignInCdpGateConfig,
): Promise<SignInCdpGate> {
  const browser = context.browser?.() ?? null
  if (browser === null || context.newCDPSession === undefined) return { kind: 'unavailable' }
  const { writes, listedHosts } = config
  const session = await browser.newBrowserCDPSession()
  const cookies = new AnswerCookies()
  /** Requests that left and have no answer yet, by the id of their hop. */
  const sent = new Map<string, SignInRequest>()
  /** The same by loader id, for the ones that end without an answer. */
  const loading = new Map<string, string>()
  const refusedWrites = new Set<string>()
  /** Where each page stands, and each frame that has a process of its own, by the id of its frame. */
  const standsAt = new Map<string, URL | null>()
  let pageFrame: string | null = null

  const isApp = (url: URL | null): boolean => url !== null && config.destinationOf(url) === 'exact'
  /** The origin the browser gives for a write. A page's script cannot write that header. */
  const originOf = (headers: LosslessHeaderList): string | null => {
    const origin = singleHeaderValue(headers, 'origin')
    return origin.kind === 'unique' ? origin.value : null
  }
  const isFromApp = (headers: LosslessHeaderList): boolean =>
    isApp(URL.parse(originOf(headers) ?? ''))
  /** A form of the sign-in's own page, while it stands at the app, that says it comes from nowhere: `Referrer-Policy: no-referrer`. */
  const isOwnFormWithoutOrigin = (
    { frameId, resourceType }: PausedHop,
    headers: LosslessHeaderList,
  ): boolean =>
    originOf(headers) === 'null' &&
    resourceType === 'Document' &&
    frameId === pageFrame &&
    isApp(standsAt.get(frameId) ?? null)
  /**
   * Whether a script or a form of the app's pages asked for a write. Its origin has to be the app's, and so has the address of its
   * frame and of the sign-in's page. A frame without a process of its own, or at an address without an origin (`about:srcdoc`),
   * is known by the origin of the request alone. Only a form of the sign-in's own page may have no origin.
   */
  const sentByOf = (hop: PausedHop, headers: LosslessHeaderList): SignInSender => {
    const stand = [hop.frameId, pageFrame].map(id => (id === null ? null : standsAt.get(id)))
    const isElsewhere = stand.some(url => url != null && url.origin !== 'null' && !isApp(url))
    const isAsked = isAskedByPage(hop.resourceType, headers)
    const isOfApp = isFromApp(headers) || isOwnFormWithoutOrigin(hop, headers)
    return isOfApp && !isElsewhere && isAsked ? 'app_page' : 'unknown'
  }

  const lose = (id: string): void => {
    listedHosts.ended(id)
    const request = sent.get(id)
    sent.delete(id)
    if (request) writes.onBeforeResponse(request, { kind: 'lost' })
  }
  new LiveRequests(context, key => {
    for (const [id, { method, url }] of sent) if (requestKey(method, url.href) === key) lose(id)
  })
  /** Answers a paused hop; Chromium has forgotten one the page gave up, which is then lost. */
  const reply = async (requestId: string, answering: Promise<unknown>): Promise<void> => {
    await answering.catch(() => lose(requestId))
  }
  // `Aborted` leaves the page as it is; any other failure of its own form submit replaces it with an error page.
  const fail = (requestId: string, errorReason: 'Aborted' | 'BlockedByClient') =>
    reply(requestId, session.send('Fetch.failRequest', { requestId, errorReason }))

  const refusedWrite = (
    { method, url: { href, origin } }: SignInRequest,
    code: 'scope_denied' | 'redirect_blocked',
    reason: string,
    { lostSignIn, makesNothing }: Pick<RefusedWrite, 'lostSignIn' | 'makesNothing'>,
  ) =>
    config.onRefusedWrite({
      ...{ kind: 'write', method, url: href, origin, code, reason, lostSignIn, makesNothing },
    })

  const beforeRequest = async (hop: PausedHop): Promise<void> => {
    const { requestId, networkId } = hop
    const url = new URL(hop.request.url)
    if (url.protocol !== 'https:' && url.protocol !== 'http:')
      return await reply(requestId, session.send('Fetch.continueRequest', { requestId }))
    const document = hop.resourceType === 'Document'
    const method = canonicalMethod(hop.request.method)
    url.hash = hop.request.urlFragment ?? url.hash
    const headers = toLosslessHeaderList(hop.request.headers)
    const fetchDest = singleHeaderValue(headers, 'sec-fetch-dest')
    if (
      fetchDest.kind === 'unique' &&
      (fetchDest.value === 'sharedworker' || fetchDest.value === 'serviceworker')
    ) {
      const reason = 'a sign-in page may run no shared or service worker'
      config.onRefusedWrite({ kind: 'kovo', url, reason })
      return await fail(requestId, 'BlockedByClient')
    }
    const ownPage = pageFrame !== null && hop.frameId === pageFrame
    const ofPage = pageFrame === null || ownPage || isFromApp(headers)
    const script = ofPage ? 'subresource' : 'foreign_script'
    const request = await readSignInRequest({
      ...{ id: requestId, method, url, destination: config.destinationOf(url) },
      target: !document ? script : ownPage ? 'page_navigation' : 'foreign_navigation',
      ...{ sentBy: sentByOf(hop, headers), headers: asRawCallerHeaders(hop.request.headers) },
      ...{ body: bodyOf(hop), declaredHeaders: config.declaredHeaders },
    })
    if (hop.redirectedRequestId !== undefined) {
      const why = await config.refusesHop({ url, method, document })
      if (why !== null) {
        const { reason, refusedBy, overHttps } = why
        config.onRefusedWrite({ kind: 'redirect', url, reason, refusedBy, overHttps })
        return await fail(requestId, 'BlockedByClient')
      }
    }
    if (listedHosts.covers(url)) {
      const { resourceType, request: asked } = hop
      const reason = await listedHosts.refuses({
        ...{ requestId, networkId, resourceType, method, url },
        headers,
        hasBody: asked.hasPostData === true,
      })
      if (reason !== null) {
        config.onRefusedWrite({ kind: 'listed_host', url, reason })
        return await fail(requestId, 'BlockedByClient')
      }
    }
    const ruling = await writes.onBeforeRequest(request)
    if (ruling.kind === 'refuse') {
      // Said once per method and origin: a refused long-polling fallback retries for as long as the page is open.
      if (!refusedWrites.has(`${method} ${url.origin}`)) {
        // A session the app gave a moment ago is known by the refused request itself, which came with it.
        const session = headerCarriedValues(request).filter(
          value => cookieCredentialShape(value) !== null,
        )
        const { everywhere } = hiddenValues([...config.hidden(), ...session], [])
        const asked = `${method} ${shownAddress(url.href, everywhere) ?? url.origin}`
        console.info(JSON.stringify({ type: 'auth.sign_in_write.refused', request: asked }))
      }
      refusedWrites.add(`${method} ${url.origin}`)
      if (ruling.evidence) config.observeRefusedWrite({ method, url: url.href }, headers)
      const why = `${ruling.reason}, so the ${method} was not sent`
      const { lostSignIn, makesNothing } = ruling
      refusedWrite(request, 'scope_denied', why, { lostSignIn: lostSignIn !== null, makesNothing })
      return await fail(requestId, 'Aborted')
    }
    sent.set(requestId, request)
    if (networkId !== undefined) loading.set(networkId, requestId)
    await reply(requestId, session.send('Fetch.continueRequest', { requestId }))
  }

  /** The answer's body as text, or null when it cannot be read whole within the budget. */
  const readBody = async (hop: PausedHop, headers: LosslessHeaderList): Promise<string | null> => {
    const { requestId } = hop
    const length = singleHeaderValue(headers, 'content-length')
    const type = singleHeaderValue(headers, 'content-type')
    const max = CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars
    if (length.kind === 'unique' && Number(length.value) > max) return null
    // An event stream ends with its page.
    if (type.kind === 'unique' && hasMediaType({ 'content-type': type.value }, 'text/event-stream'))
      return null
    const { promise: late, resolve } = Promise.withResolvers<null>()
    const timer = setTimeout(() => resolve(null), config.timeoutMs)
    const whole = session.send('Fetch.getResponseBody', { requestId }).then(
      ({ body, base64Encoded }) =>
        new TextDecoder().decode(Buffer.from(body, base64Encoded ? 'base64' : 'utf8')),
      (err: unknown) => {
        reportCustodyFailure('response_body')(err)
        return null
      },
    )
    const text = await Promise.race([whole, late])
    clearTimeout(timer)
    return text === null || text.length > max ? null : text
  }

  const readDelivery = async (
    hop: PausedHop,
    request: SignInRequest,
    status: number,
    headers: LosslessHeaderList,
    index: number,
  ): Promise<SignInDelivery> => {
    const wanted = writes.inspects(request)
    if (wanted === 'nothing') return { kind: 'not_inspected' }
    // An identity provider's cookies are not the app's.
    const setsCookie =
      request.destination === 'exact' &&
      (await cookies.setsCookie(hop.networkId, index, request.url))
    if (wanted === 'cookies') return { kind: 'read', setsCookie, values: [] }
    // A script is handed the body of what it fetched; a redirect has none, and a document is a page of its own.
    const scripted = hop.resourceType === 'XHR' || hop.resourceType === 'Fetch'
    const redirects = status >= 300 && status < 400
    const body = scripted && !redirects ? await readBody(hop, headers) : ''
    if (body === null) return { kind: 'unreadable' }
    const values = deliveredValues({ url: request.url, status, headers, body })
    return { kind: 'read', setsCookie, values }
  }

  const beforeResponse = async (hop: PausedHop): Promise<void> => {
    const { requestId, networkId } = hop
    const status = hop.responseStatusCode
    if (networkId !== undefined) loading.delete(networkId)
    listedHosts.ended(requestId)
    if (status === undefined) {
      lose(requestId)
      // Nothing is sent again by this: the request ends with the reason it failed for.
      return await reply(requestId, session.send('Fetch.continueResponse', { requestId }))
    }
    const index = cookies.answered(networkId)
    const request = sent.get(requestId)
    // From here on this answer is what became of the request: that the page gives it up meanwhile is no second end.
    sent.delete(requestId)
    if (request !== undefined) {
      const told = (hop.responseHeaders ?? []).map(({ name, value }) => [name, value] as const)
      const headers = toLosslessHeaderList(told)
      if (ownAnswerReason(request.url.href, Object.fromEntries(told)) !== null)
        writes.onNoAppAnswer(request)
      writes.onAnswerHead(request)
      const to = redirectTargetOf(status, headers, request.url)
      const redirect = to === null ? null : { url: to, destination: config.destinationOf(to) }
      const answer = (delivery: SignInDelivery): SignInAnswer => ({
        ...{ kind: 'answered', status, redirect, delivery },
      })
      // A commit is ruled on in this very turn: nothing the page or the wire does comes in between.
      const ruling = writes.onBeforeResponse(
        request,
        answer(
          writes.inspects(request) === 'nothing'
            ? { kind: 'not_inspected' }
            : await readDelivery(hop, request, status, headers, index).catch((err: unknown) => {
                reportFailure(err)
                return { kind: 'unreadable' } as const
              }),
        ),
      )
      if (ruling.kind === 'veto') {
        const cost = { lostSignIn: true, makesNothing: false }
        refusedWrite(request, 'redirect_blocked', ruling.reason, cost)
        return await fail(requestId, 'Aborted')
      }
    }
    await reply(requestId, session.send('Fetch.continueResponse', { requestId }))
  }

  session.on('Fetch.requestPaused', hop => {
    const answered = hop.responseStatusCode !== undefined || hop.responseErrorReason !== undefined
    const judging = answered ? beforeResponse(hop) : beforeRequest(hop)
    judging.catch(async (err: unknown) => {
      reportFailure(err)
      lose(hop.requestId)
      const url = URL.parse(hop.request.url)
      if (url !== null)
        config.onRefusedWrite({ kind: 'kovo', url, reason: 'Kovo could not judge it' })
      await fail(hop.requestId, 'BlockedByClient')
    })
  })
  const stands = ({
    targetInfo: { targetId, url },
  }: {
    readonly targetInfo: { readonly targetId: string; readonly url: string }
  }): void => void standsAt.set(targetId, URL.parse(url))
  session.on('Target.targetCreated', stands)
  session.on('Target.targetInfoChanged', stands)
  session.on('Target.targetDestroyed', ({ targetId }) => void standsAt.delete(targetId))
  await session.send('Target.setDiscoverTargets', { discover: true })
  await session.send('Fetch.enable', {
    handleAuthRequests: false,
    patterns: [
      { urlPattern: '*', requestStage: 'Request' },
      { urlPattern: '*', requestStage: 'Response' },
    ],
  })

  if ((await context.cookies()).length === 0) writes.beginAnonymous()

  const newPageSession = context.newCDPSession.bind(context)
  const attachPage = async (page: AuthBrowserPage): Promise<void> => {
    const own: Pick<PlaywrightCdpSession, 'send' | 'on'> = await newPageSession(page)
    await listedHosts.attachPage(own)
    cookies.follow(own)
    own.on('Network.loadingFinished', ({ requestId }) => cookies.forget(requestId))
    own.on('Network.loadingFailed', ({ requestId }) => {
      cookies.forget(requestId)
      const id = loading.get(requestId)
      loading.delete(requestId)
      if (id !== undefined) lose(id)
    })
    await own.send('Network.enable')
    // The main frame of a page keeps the id of its target for good.
    pageFrame = (await own.send('Target.getTargetInfo')).targetInfo.targetId
    page.on?.('framenavigated', frame => {
      const url = URL.parse((frame as { url(): string }).url())
      if (url !== null) writes.observeFragment(url.hash)
    })
  }
  const dispose = async (): Promise<void> => {
    for (const id of [...sent.keys()]) lose(id)
    loading.clear()
    // A browser that is gone took the session with it.
    try {
      await session.send('Fetch.disable')
      await session.detach()
    } catch (err) {
      reportFailure(err)
    }
  }
  return { kind: 'attached', attachPage, dispose }
}
