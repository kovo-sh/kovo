/**
 * Which cookies plain Chromium would send with a page's request to another app (`layer: boundary`). Chromium names a
 * request's credentials mode nowhere, but it shows an intercepted request with the very cookies it would attach. So the
 * host puts marker cookies of its own into the browser, one per `SameSite` level, for every app of the grant, and reads
 * the answer off them: `credentials`, `withCredentials`, `crossorigin`, `SameSite`, a cross-site frame and a redirect
 * are all decided by Chromium itself.
 *
 * A marker is the host's alone. It is `HttpOnly` under a random name, {@link withoutMarkers} takes it out of every
 * header read, and nothing carries it off the machine: a page's requests leave through the broker, which never forwards
 * Chromium's `Cookie`, and the proxy takes it out of a `ws:` socket's upgrade. Only a `wss:` socket leaves unread, so it
 * goes out while the markers of its host are put away ({@link CredentialMarkers.putAway}). Chromium reads the cookies of
 * a dial before it asks the proxy for the tunnel, so they are back as soon as the proxy sees it. The proxy refuses
 * whatever else would reach a marked host.
 *
 * A request Chromium shows meanwhile has no marker, as one it sends without cookies has none. Which of the two it is, is
 * `unknown` ({@link CredentialMarkers.read}), and Chromium is asked again once the markers are back: a document or a
 * redirect hop too, which no less than any other request carries exactly what Chromium attaches. Nothing was sent by
 * then. A reading that stays `unknown` refuses the request.
 *
 * What an answer may set is another question than what its request carried: Chromium stores every cookie of an answer to
 * a navigation of a window, also where `SameSite` kept the window's cookies out of the request (a form another site
 * posts, as a sign-in provider does).
 *
 * One request Chromium shows with cookies it then leaves out: a `no-cors` `fetch` in the default mode. It looks exactly
 * like one with `include`, and its answer is opaque to the page either way. Where the host can tell it is `no-cors` (a
 * read), it goes out without cookies; a `no-cors` write looks like a permitted `include` one and keeps them.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  LAX_MARKER,
  NONE_MARKER,
  STRICT_MARKER,
  withoutHostMarkers,
} from '../egress/host-marker-cookies.ts'
import { cookieHeaderPairs } from '../transport/broker-hop-cookies.ts'
import type { BrokerHttpRequest } from '../transport/broker-types.ts'
import type { Grant } from '../transport/broker.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import {
  CookiesUnknown,
  corsSelfRedirectHeaders,
  type CorsRequestFacts,
  foreignOriginOf,
} from './cors-fulfill-parity.ts'
import { SocketTurns } from './socket-turns.ts'
import type { WireTapContext } from './wire-tap.ts'

/**
 * The cookies Chromium attaches, by how far the request is from their site: `every`; those a link from another site
 * still brings (`SameSite=Lax` and `None`); those every cross-site request brings (`None`); or `none`.
 */
export type AttachedCookies = 'every' | 'cross_site_navigation' | 'cross_site' | 'none'

/** What one look at a request says. `unknown`: the markers may have been away, so it says nothing. */
type CookieReading = AttachedCookies | 'unknown'

/** The cookies one request carries, and with them the ones its answer may set (`brokerCookieFieldsOf`). */
export type RequestCookies = AttachedCookies | 'cross_site_post_navigation'

/**
 * The marker cookies of one host, the one that says most first. They are put in in this order and taken out in the
 * reverse one, so a marker is never in without the ones before it: only a request without any marker can be `unknown`.
 */
export const markerCookiesOf = (hostname: string) =>
  (
    [
      [STRICT_MARKER, 'Strict'],
      [LAX_MARKER, 'Lax'],
      [NONE_MARKER, 'None'],
    ] as const
  ).map(([name, sameSite]) => ({
    ...{ name, value: '1', domain: hostname, path: '/', httpOnly: true, sameSite },
    ...(sameSite === 'None' ? { secure: true } : {}),
  }))

function markedBy(headers: HeaderBag): AttachedCookies {
  const names = new Set(cookieHeaderPairs(headerCI(headers, 'cookie')).map(([name]) => name))
  if (names.has(STRICT_MARKER)) return 'every'
  if (names.has(LAX_MARKER)) return 'cross_site_navigation'
  return names.has(NONE_MARKER) ? 'cross_site' : 'none'
}

/** `headers` as the page, the app and the record know them. */
export function withoutMarkers(headers: NonNullable<HeaderBag>): RawCallerHeaders {
  if (markedBy(headers) === 'none') return asRawCallerHeaders(headers)
  const own = Object.entries(headers).flatMap(([name, value]) => {
    if (name.toLowerCase() !== 'cookie') return [[name, value]]
    const cookies = withoutHostMarkers(value)
    return cookies === null ? [] : [[name, cookies]]
  })
  return asRawCallerHeaders(Object.fromEntries(own))
}

/** What Chromium last showed of a request: where it pauses one again, Playwright keeps the headers of the first time. */
interface Shown {
  readonly reading: CookieReading
  readonly cookie: string
}
const shown = new WeakMap<object, Shown>()

/** `request`'s headers with the cookies Chromium last showed, the markers among them. */
export function shownHeadersOf(request: Pick<CorsRequestFacts, 'headers'>): HeaderBag {
  const last = shown.get(request)
  return last === undefined ? request.headers() : { ...request.headers(), cookie: last.cookie }
}

interface IssuedRequest extends CorsRequestFacts {
  isNavigationRequest(): boolean
  frame(): object
}

/** The http(s) origin of the document that issued `request`; `null`: it has none, or Playwright cannot say. */
function issuerOriginOf(request: IssuedRequest): string | null {
  try {
    const frame = request.frame() as { readonly url?: () => string }
    const url = URL.parse(frame.url?.() ?? '')
    return url?.protocol === 'https:' || url?.protocol === 'http:' ? url.origin : null
  } catch {
    return null // a request without a frame: its markers are read as they are
  }
}

/** A `fetch` that reads another origin and names none of its own is `no-cors`: every other mode sends `Origin`. */
function isNoCorsRead(request: IssuedRequest, url: URL): boolean {
  if (request.resourceType() !== 'fetch' || headerCI(request.headers(), 'origin') !== '')
    return false
  const issuer = issuerOriginOf(request)
  return issuer !== null && issuer !== url.origin
}

/** Whether `request` loads a document into a window: the page's own or a popup's, never a frame inside one. */
function navigatesWindow(request: IssuedRequest): boolean {
  if (request.resourceType() !== 'document' || !request.isNavigationRequest()) return false
  try {
    const frame = request.frame() as { readonly parentFrame?: () => object | null }
    return frame.parentFrame?.() === null
  } catch {
    return true // Playwright has no frame yet for a popup's very first navigation alone
  }
}

/** The page's own app gets every cookie, as a page that signs its requests in expects: nobody asks Chromium. */
export const isOwnAppRequest = (
  request: Pick<CorsRequestFacts, 'headers'>,
  url: URL | null,
  pageOrigin: string | null,
): boolean => url !== null && url.origin === pageOrigin && foreignOriginOf(request, url) === ''

/**
 * The cookies `request` carries. For any app but the page's own Chromium decides; a host without markers gets none, since
 * nothing says that Chromium would send one. Throws {@link CookiesUnknown} when Chromium's decision could not be read.
 */
export function attachedCookiesOf(
  request: IssuedRequest,
  url: URL,
  pageOrigin: string,
): RequestCookies {
  if (isOwnAppRequest(request, url, pageOrigin)) return 'every'
  if (isNoCorsRead(request, url)) return 'none'
  const reading = shown.get(request)?.reading ?? markedBy(request.headers())
  switch (reading) {
    case 'unknown':
      throw new CookiesUnknown()
    case 'every':
    case 'cross_site_navigation':
      return reading
    case 'cross_site':
    case 'none':
      // A window's navigation is no request without credentials: there `none` says that no `None` cookie reaches `http:`.
      return navigatesWindow(request) ? 'cross_site_post_navigation' : reading
    default:
      return assertNever(reading, 'CookieReading')
  }
}

/** The broker request fields that leave out the cookies Chromium would not send, and would not store. */
export function brokerCookieFieldsOf(
  attached: RequestCookies,
): Pick<BrokerHttpRequest, 'hostTokenAlone' | 'hostCrossSite'> {
  switch (attached) {
    case 'every':
      return {}
    case 'none':
      return { hostTokenAlone: true }
    case 'cross_site':
      return { hostCrossSite: 'subresource' }
    case 'cross_site_navigation':
      return { hostCrossSite: 'navigation' }
    case 'cross_site_post_navigation':
      return { hostCrossSite: 'post_navigation' }
    default:
      return assertNever(attached, 'RequestCookies')
  }
}

/** Every app of the grant the host can name: the ones its policy lists and the ones a persona signs in to. */
function appsOf(grant: Grant): string[] {
  const { targetOrigins = [], authOrigins = [] } = grant.scopePolicy ?? {}
  const signedIn = [...(grant.personas?.values() ?? [])].flatMap(p => p.originAllowlist)
  const origins = [...targetOrigins, ...authOrigins, ...signedIn].flatMap(o => {
    const url = URL.parse(o)
    return url === null || !grant.canRead(url.origin) ? [] : [url.hostname]
  })
  return [...new Set(origins)]
}

const portOf = (url: URL): string => url.port || (url.protocol === 'https:' ? '443' : '80')

/** A `wss:` socket on its way: its host's markers are away until the proxy sees it, or it ends without having dialed. */
interface Dial {
  readonly port: string
  readonly release: () => void
}

type MarkerJar = Pick<WireTapContext, 'addCookies' | 'clearCookies'>
type AskedRequest = CorsRequestFacts & { url(): string; redirectedFrom(): object | null }

const hostnameOf = (request: Pick<AskedRequest, 'url'>): string =>
  URL.parse(request.url())?.hostname ?? ''

/** The answer that has Chromium show a request once more ({@link CredentialMarkers.sendBack}). */
export interface SelfRedirect {
  readonly status: 307
  readonly headers: NonNullable<HeaderBag>
}

/** Requests answered with a {@link SelfRedirect}: nothing was sent for them, the hop after them is the page's request. */
const sentBack = new WeakSet<object>()

/** Whether the host, and no app, answered `request`, to have Chromium show it once more. */
export const isSentBack = (request: object): boolean => sentBack.has(request)

/** The request whose answer, from an app, redirected Chromium to `request`. */
export function redirectSourceOf<R extends { redirectedFrom(): R | null }>(request: R): R | null {
  let from = request.redirectedFrom()
  while (from !== null && sentBack.has(from)) from = from.redirectedFrom()
  return from
}

/** The markers of a host are not in the browser. */
const AWAY = Number.POSITIVE_INFINITY

/** The markers of one browser context. */
export class CredentialMarkers {
  #jar: MarkerJar = {}
  /** Every marked host, and since when its markers are in without a break: a reading of `#clock`, or {@link AWAY}. */
  readonly #inSince = new Map<string, number>()
  /** Counts the times markers came back. */
  #clock = 0
  /** When Chromium was last told to show a request once more. */
  readonly #askedAt = new WeakMap<object, number>()
  /** The one dial of a host that is under way: sockets of one host dial in turn. */
  readonly #dials = new Map<string, Dial>()
  readonly #turns: SocketTurns

  constructor(turns: SocketTurns = new SocketTurns()) {
    this.#turns = turns
  }

  /** Mark every app of `grant` in a context that has opened no page yet. */
  async mark(jar: MarkerJar, grant: Grant): Promise<void> {
    if (jar.addCookies === undefined) return
    this.#jar = jar
    for (const hostname of appsOf(grant)) {
      this.#inSince.set(hostname, AWAY) // before the cookies: from here on the proxy keeps them in
      await this.#putIn(hostname, 0)
    }
  }

  /** Put the markers of `hostname` in, there from `since` on. They stay {@link AWAY} when Chromium does not take them. */
  async #putIn(hostname: string, since: number): Promise<void> {
    try {
      await this.#jar.addCookies?.(markerCookiesOf(hostname))
      this.#inSince.set(hostname, since)
    } catch (err) {
      reportCustodyFailure('cookie_mirror')(err)
    }
  }

  /**
   * Take the markers of `url`'s host out of the browser for a `wss:` socket about to dial it, once every earlier socket
   * of that host has dialed. The result puts them back (idempotent): the caller calls it however its socket ends.
   */
  async putAway(url: URL): Promise<() => void> {
    const { hostname } = url
    if (!this.#inSince.has(hostname)) return () => undefined
    let taken = Promise.resolve()
    let isOver = false
    const putBack = async (): Promise<void> => {
      isOver = true
      this.#dials.delete(hostname)
      await Promise.allSettled([taken]) // a turn that lapsed meanwhile: none may be taken after it was put back
      await this.#putIn(hostname, ++this.#clock)
    }
    const release = await this.#turns.take(hostname, putBack, "the host's markers are back.")
    this.#inSince.set(hostname, AWAY)
    taken = this.#takeOut(hostname)
    try {
      await taken
    } catch (err) {
      release()
      throw err // a socket that would carry a marker is not dialed
    }
    // A turn that lapsed meanwhile dials nothing: the proxy refuses its socket, which would carry the markers.
    if (!isOver) this.#dials.set(hostname, { port: portOf(url), release })
    return release
  }

  async #takeOut(hostname: string): Promise<void> {
    for (const { name, domain, path } of markerCookiesOf(hostname).reverse())
      await this.#jar.clearCookies?.({ name, domain, path })
  }

  /** The proxy is about to forward `hop`. Throws when it would take a marker out of the machine. */
  admitForward(hop: LoopbackForwardHop): void {
    switch (hop.kind) {
      case 'ws_c2s_frame':
      case 'ws_upgrade': // the proxy reads it, and forwards it without the markers
        return
      case 'request':
      case 'tunnel': {
        if (!this.#inSince.has(hop.url.hostname)) return
        const dial = this.#dials.get(hop.url.hostname)
        if (hop.kind === 'request' || dial?.port !== portOf(hop.url))
          throw new Error(
            'unrelayed_hop_refused: only a relayed WebSocket leaves the browser directly',
          )
        return dial.release()
      }
      default:
        return assertNever(hop, 'LoopbackForwardHop')
    }
  }

  /**
   * Chromium shows `request` with `headers`. No marker means `none` only when the markers were in all along since it was
   * told to show the request, or since the context opened.
   */
  read(request: AskedRequest, headers: HeaderBag): void {
    const asked = this.#askedAt.get(request) ?? this.#askedAt.get(request.redirectedFrom() ?? {})
    const attached = markedBy(headers)
    const sure =
      attached !== 'none' || (this.#inSince.get(hostnameOf(request)) ?? 0) <= (asked ?? 0)
    shown.set(request, {
      reading: sure ? attached : 'unknown',
      cookie: headerCI(headers, 'cookie'),
    })
  }

  /**
   * Whether Chromium is to show `request` once more, since what it {@link read} says nothing. By then the markers are
   * back. `false` as well when they are lost: the request stays `unknown`.
   */
  async #isToShowAgain(request: AskedRequest): Promise<boolean> {
    if (shown.get(request)?.reading !== 'unknown') return false
    const hostname = hostnameOf(request)
    await this.#turns.allOver(hostname)
    this.#askedAt.set(request, this.#clock)
    return this.#inSince.get(hostname) !== AWAY
  }

  /**
   * Whether a request Playwright paused must go on to the gate nearest to the network, where Chromium shows its cookies
   * once more. A document stays where Playwright paused it: one answered at the gate has no network address, and could
   * open no loopback socket.
   */
  async mustAskAgain(request: AskedRequest): Promise<boolean> {
    if (request.resourceType() === 'document') return false
    this.read(request, request.headers())
    return await this.#isToShowAgain(request)
  }

  /**
   * The redirect that has Chromium show `request` once more where no gate lies ahead of it: to the very URL it asks for,
   * as `307`, so that its method, its body and the site it comes from stay. `null`: its cookies are read.
   */
  async sendBack(request: AskedRequest): Promise<SelfRedirect | null> {
    if (!(await this.#isToShowAgain(request))) return null
    sentBack.add(request)
    return { status: 307, headers: corsSelfRedirectHeaders(request, request.url()) }
  }
}
