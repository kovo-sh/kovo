/**
 * Chromium sends a sign-in page's requests itself; this pauses each one before it leaves and again before its answer
 * reaches the page (`layer: boundary`), and does what `form-login-write-guard.ts` says.
 *
 * One CDP `Fetch` session on the BROWSER target, enabled before the first page opens, sees every page, popup, frame
 * (an out-of-process one too), worker and beacon, nearest to the network: after Playwright's own routes on the way out,
 * before them on the way in. A session per page would have to be attached to each new target in a race with its first
 * request. Proxy credentials stay Playwright's (`handleAuthRequests: false`).
 *
 * The browser target tells no `Set-Cookie`, so the sign-in page's own `Network` session does. An answer whose cookies
 * nobody told (a popup's, an out-of-process frame's) counts as one that set some.
 */
import {
  CREDENTIAL_PROVENANCE_BUDGET,
  SIGN_IN_STEP_BUDGET,
} from '../../core/budgets/run-safety-budgets-auth.ts'
import {
  asRawCallerHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
  type LosslessHeaderList,
  type RawCallerHeaders,
} from '../../core/http/header-planes.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'
import type { SignInAnswer, SignInCustodyGate, SignInDelivery } from './form-login-write-guard.ts'
import type { PlaywrightFormContext, PlaywrightFormPage } from './persona-auth-types.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import type { SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import {
  deliveredValues,
  readSignInRequest,
  redirectTargetOf,
  type SignInDestination,
  type SignInRequest,
  type SignInRequestBody,
} from './sign-in-write-surface.ts'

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

export interface SignInCdpGateConfig {
  readonly writes: SignInCustodyGate
  readonly destinationOf: (url: URL) => SignInDestination
  /** Scope and DNS pins of a redirect hop, which no Playwright route sees; why it is refused, or null. */
  readonly refusesHop: (hop: {
    url: URL
    method: string
    document: boolean
  }) => Promise<string | null>
  /** `loginConfig.headers`: the operator's, not a session the page came by. */
  readonly declaredHeaders: RawCallerHeaders
  readonly timeoutMs: number
  /** A refused write the page sent after a secret left: its headers may hold the session. */
  readonly observeRefusedWrite: (
    request: { method: string; url: string },
    headers: LosslessHeaderList,
  ) => void
  readonly onRefusedWrite: SignInBlockRecorder['onDenied']
}

/** `unavailable`: the driver has no CDP. Nothing judges a write then, so none may leave. */
export type SignInCdpGate =
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'attached'; readonly attachPage: (page: PlaywrightFormPage) => Promise<void> }

function bodyOf({ request }: PausedHop): SignInRequestBody {
  if (request.hasPostData !== true) return { kind: 'none' }
  const parts = (request.postDataEntries ?? []).map(entry => entry.bytes)
  const told = parts.filter(bytes => bytes !== undefined)
  // A stream, or a part Chromium does not show.
  if (parts.length === 0 || told.length < parts.length) return { kind: 'opaque_stream' }
  return { kind: 'bytes', bytes: Buffer.concat(told.map(bytes => Buffer.from(bytes, 'base64'))) }
}

/** The `Set-Cookie` side channel of the sign-in page: per loader id, whether each hop's answer set a cookie. */
class AnswerCookies {
  readonly #hops = new Map<
    string,
    { told: boolean[]; read: number; wake: PromiseWithResolvers<void> }
  >()

  announce(networkId: string): void {
    if (!this.#hops.has(networkId))
      this.#hops.set(networkId, { told: [], read: 0, wake: Promise.withResolvers<void>() })
  }

  tell(networkId: string, setsCookie: boolean): void {
    const hops = this.#hops.get(networkId)
    if (hops === undefined) return
    hops.told.push(setsCookie)
    hops.wake.resolve()
    hops.wake = Promise.withResolvers<void>()
  }

  forget(networkId: string): void {
    this.#hops.delete(networkId)
  }

  /** The next hop's index: called once per answer, whether or not anybody asks about its cookies. */
  answered(networkId: string | undefined): number {
    const hops = networkId === undefined ? undefined : this.#hops.get(networkId)
    return hops === undefined ? 0 : hops.read++
  }

  /** Whether that answer set a cookie; true when the browser does not tell in time. */
  async setsCookie(networkId: string | undefined, hop: number): Promise<boolean> {
    const hops = networkId === undefined ? undefined : this.#hops.get(networkId)
    if (hops === undefined) return true
    const deadline = Promise.withResolvers<void>()
    let late = false
    const timer = setTimeout(() => {
      late = true
      deadline.resolve()
    }, SIGN_IN_STEP_BUDGET.quietSettleMs)
    while (hops.told.length <= hop && !late)
      await Promise.race([hops.wake.promise, deadline.promise])
    clearTimeout(timer)
    return hops.told[hop] ?? true
  }
}

export async function attachSignInCdpGate(
  context: PlaywrightFormContext,
  config: SignInCdpGateConfig,
): Promise<SignInCdpGate> {
  const browser = context.browser?.() ?? null
  if (browser === null || context.newCDPSession === undefined) return { kind: 'unavailable' }
  const { writes } = config
  const session = await browser.newBrowserCDPSession()
  const cookies = new AnswerCookies()
  /** Requests that left and have no answer yet, by the id of their hop. */
  const sent = new Map<string, SignInRequest>()
  /** The same by loader id, for the ones that end without an answer. */
  const loading = new Map<string, string>()
  const refusedWrites = new Set<string>()
  let pageFrame: string | null = null

  const lose = (id: string): void => {
    const request = sent.get(id)
    sent.delete(id)
    if (request) writes.onBeforeResponse(request, { kind: 'lost' })
  }
  /** Answers a paused hop; Chromium has forgotten one the page gave up, which is then lost. */
  const reply = async (requestId: string, answering: Promise<unknown>): Promise<void> => {
    await answering.catch(() => lose(requestId))
  }
  // `Aborted` leaves the page as it is; any other failure of its own form submit replaces it with an error page.
  const fail = (requestId: string, errorReason: 'Aborted' | 'BlockedByClient' | 'Failed') =>
    reply(requestId, session.send('Fetch.failRequest', { requestId, errorReason }))

  const refused = (
    request: SignInRequest,
    code: 'scope_denied' | 'redirect_blocked',
    why: string,
  ) =>
    config.onRefusedWrite({
      ...{ url: request.url.href, origin: request.url.origin, code },
      reason: why,
    })

  const beforeRequest = async (hop: PausedHop): Promise<void> => {
    const { requestId, networkId } = hop
    const url = new URL(hop.request.url)
    if (url.protocol !== 'https:' && url.protocol !== 'http:')
      return await reply(requestId, session.send('Fetch.continueRequest', { requestId }))
    const document = hop.resourceType === 'Document'
    const method = canonicalMethod(hop.request.method)
    url.hash = hop.request.urlFragment ?? url.hash
    const fetchDest = singleHeaderValue(toLosslessHeaderList(hop.request.headers), 'sec-fetch-dest')
    if (
      fetchDest.kind === 'unique' &&
      (fetchDest.value === 'sharedworker' || fetchDest.value === 'serviceworker')
    )
      return await fail(requestId, 'BlockedByClient')
    const ownPage = pageFrame !== null && hop.frameId === pageFrame
    const request = await readSignInRequest({
      ...{ id: requestId, method, url, destination: config.destinationOf(url) },
      target: !document ? 'subresource' : ownPage ? 'page_navigation' : 'foreign_navigation',
      headers: asRawCallerHeaders(hop.request.headers),
      ...{ body: bodyOf(hop), declaredHeaders: config.declaredHeaders },
    })
    if (hop.redirectedRequestId !== undefined) {
      const why = await config.refusesHop({ url, method, document })
      if (why !== null) {
        refused(request, 'scope_denied', why)
        return await fail(requestId, 'BlockedByClient')
      }
    }
    const ruling = await writes.onBeforeRequest(request)
    if (ruling.kind === 'refuse') {
      const asked = `${method} ${sanitizedOriginPath(url.href) ?? url.origin}`
      // Said once per method and origin: a refused long-polling fallback retries for as long as the page is open.
      if (!refusedWrites.has(`${method} ${url.origin}`))
        console.info(JSON.stringify({ type: 'auth.sign_in_write.refused', request: asked }))
      refusedWrites.add(`${method} ${url.origin}`)
      if (ruling.evidence)
        config.observeRefusedWrite(
          { method, url: url.href },
          toLosslessHeaderList(hop.request.headers),
        )
      if (ruling.lostSignIn !== null)
        refused(request, 'scope_denied', `${ruling.lostSignIn}, so the ${method} was not sent`)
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
      () => null,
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
      request.destination === 'exact' && (await cookies.setsCookie(hop.networkId, index))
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
    const request = sent.get(requestId)
    const status = hop.responseStatusCode
    if (status === undefined) {
      lose(requestId)
      return await fail(requestId, 'Failed')
    }
    const index = cookies.answered(networkId)
    if (request !== undefined) {
      const headers = toLosslessHeaderList(
        (hop.responseHeaders ?? []).map(({ name, value }) => [name, value] as const),
      )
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
            : await readDelivery(hop, request, status, headers, index),
        ),
      )
      sent.delete(requestId)
      if (networkId !== undefined) loading.delete(networkId)
      if (ruling.kind === 'veto') {
        refused(request, 'redirect_blocked', ruling.reason)
        return await fail(requestId, 'Aborted')
      }
    }
    await reply(requestId, session.send('Fetch.continueResponse', { requestId }))
  }

  session.on('Fetch.requestPaused', hop => {
    const answered = hop.responseStatusCode !== undefined || hop.responseErrorReason !== undefined
    const judging = answered ? beforeResponse(hop) : beforeRequest(hop)
    judging.catch(async (err: unknown) => {
      // The error text may hold what the request carried, so only its kind is told.
      const error = err instanceof Error ? err.name : typeof err
      console.warn(JSON.stringify({ type: 'auth.sign_in_gate.failed', error }))
      lose(hop.requestId)
      await fail(hop.requestId, 'BlockedByClient')
    })
  })
  await session.send('Fetch.enable', {
    handleAuthRequests: false,
    patterns: [
      { urlPattern: '*', requestStage: 'Request' },
      { urlPattern: '*', requestStage: 'Response' },
    ],
  })

  const newPageSession = context.newCDPSession.bind(context)
  const attachPage = async (page: PlaywrightFormPage): Promise<void> => {
    const own: Pick<PlaywrightCdpSession, 'send' | 'on'> = await newPageSession(page)
    own.on('Network.requestWillBeSent', ({ requestId }) => cookies.announce(requestId))
    own.on('Network.responseReceivedExtraInfo', ({ requestId, headers }) =>
      cookies.tell(
        requestId,
        Object.keys(headers).some(name => name.toLowerCase() === 'set-cookie'),
      ),
    )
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
  return { kind: 'attached', attachPage }
}
