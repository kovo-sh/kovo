/**
 * Which cookies plain Chromium would send with a page's request to another app (`layer: boundary`). Chromium names a
 * request's credentials mode nowhere, but it shows an intercepted request with the very cookies it would attach. So the
 * host puts marker cookies of its own into the browser, one per `SameSite` level, for every app of the grant, and reads
 * the answer off them: `credentials`, `withCredentials`, `crossorigin`, `SameSite`, a cross-site frame and a redirect
 * are all decided by Chromium itself.
 *
 * A marker is the host's alone. It is `HttpOnly` under a random name, {@link withoutMarkers} takes it out of every
 * header read, and nothing carries it off the machine: a page's requests leave through the broker, which never forwards
 * Chromium's `Cookie`, and a WebSocket, which Chromium dials itself, goes out while the markers of its host are put away
 * ({@link CredentialMarkers.putAway}). Chromium reads the cookies of a dial before it asks the proxy for the tunnel, so
 * they are back as soon as the proxy sees it. The proxy refuses whatever else would reach a marked host.
 *
 * One request Chromium shows with cookies it then leaves out: a `no-cors` `fetch` in the default mode. It looks exactly
 * like one with `include`, and its answer is opaque to the page either way. Where the host can tell it is `no-cors` (a
 * read), it goes out without cookies; a `no-cors` write looks like a permitted `include` one and keeps them.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { cookieHeaderPairs } from '../transport/broker-hop-cookies.ts'
import type { BrokerHttpRequest } from '../transport/broker-types.ts'
import type { Grant } from '../transport/broker.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import { type CorsRequestFacts, foreignOriginOf } from './cors-fulfill-parity.ts'
import type { WireTapContext } from './wire-tap.ts'

/**
 * The cookies Chromium attaches, by how far the request is from their site: `every`; those a link from another site
 * still brings (`SameSite=Lax` and `None`); those every cross-site request brings (`None`); or `none`.
 */
export type AttachedCookies = 'every' | 'cross_site_navigation' | 'cross_site' | 'none'

const NAME = `m${randomBytes(12).toString('hex')}`
const STRICT = `${NAME}s`
const LAX = `${NAME}l`
const NONE = `${NAME}n`

/** The marker cookies of one host. */
export const markerCookiesOf = (hostname: string) =>
  (
    [
      [STRICT, 'Strict'],
      [LAX, 'Lax'],
      [NONE, 'None'],
    ] as const
  ).map(([name, sameSite]) => ({
    ...{ name, value: '1', domain: hostname, path: '/', httpOnly: true, sameSite },
    ...(sameSite === 'None' ? { secure: true } : {}),
  }))

const isMarker = (name: string): boolean => name.startsWith(NAME)

function markedBy(headers: HeaderBag): AttachedCookies {
  const names = new Set(cookieHeaderPairs(headerCI(headers, 'cookie')).map(([name]) => name))
  if (names.has(STRICT)) return 'every'
  if (names.has(LAX)) return 'cross_site_navigation'
  return names.has(NONE) ? 'cross_site' : 'none'
}

/** `headers` as the page, the app and the record know them. */
export function withoutMarkers(headers: NonNullable<HeaderBag>): RawCallerHeaders {
  if (markedBy(headers) === 'none') return asRawCallerHeaders(headers)
  const own = Object.entries(headers).flatMap(([name, value]) => {
    if (name.toLowerCase() !== 'cookie') return [[name, value]]
    const cookies = cookieHeaderPairs(value).filter(([cookie]) => !isMarker(cookie))
    return cookies.length === 0 ? [] : [[name, cookies.map(pair => pair.join('=')).join('; ')]]
  })
  return asRawCallerHeaders(Object.fromEntries(own))
}

/** What Chromium showed where it paused a request a second time; Playwright keeps the headers of the first. */
const readAgain = new WeakMap<object, AttachedCookies>()

/** Chromium paused `request` at the network-nearest gate (`wire-tap-native-hops.ts`) with these headers. */
export function noteAttachedCookies(request: object, headers: HeaderBag): void {
  readAgain.set(request, markedBy(headers))
}

interface IssuedRequest extends CorsRequestFacts {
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

/**
 * The cookies `request` carries. The page's own app gets every one, as a page that signs its requests in expects. For
 * any other app Chromium decides; a host without markers gets none, since nothing says that Chromium would send one.
 */
export function attachedCookiesOf(
  request: IssuedRequest,
  url: URL,
  pageOrigin: string,
): AttachedCookies {
  if (url.origin === pageOrigin && foreignOriginOf(request, url) === '') return 'every'
  if (isNoCorsRead(request, url)) return 'none'
  return readAgain.get(request) ?? markedBy(request.headers())
}

/** The broker request fields that leave out the cookies Chromium would not send. */
export function brokerCookieFieldsOf(
  attached: AttachedCookies,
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
    default:
      return assertNever(attached, 'AttachedCookies')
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

/** A socket on its way: its host's markers are away until the proxy sees it, or it ends without having dialed. */
interface Dial {
  readonly port: string
  readonly release: () => void
}

type MarkerJar = Pick<WireTapContext, 'addCookies' | 'clearCookies'>

/** The markers of one browser context. */
export class CredentialMarkers {
  #jar: MarkerJar = {}
  readonly #marked = new Set<string>()
  /** The one dial of a host that is under way: sockets of one host dial in turn. */
  readonly #dials = new Map<string, Dial>()
  readonly #turns = new Map<string, Promise<void>>()
  /** Hosts a socket was dialed to: a request of theirs may have been paused while the markers were away. */
  readonly #dialed = new Set<string>()

  /** Mark every app of `grant` in a context that has opened no page yet. */
  async mark(jar: MarkerJar, grant: Grant): Promise<void> {
    if (jar.addCookies === undefined) return
    this.#jar = jar
    for (const hostname of appsOf(grant)) {
      this.#marked.add(hostname) // before the cookies: from here on the proxy keeps them in
      await this.#set(hostname)
    }
  }

  async #set(hostname: string): Promise<void> {
    await this.#jar
      .addCookies?.(markerCookiesOf(hostname))
      .catch(reportCustodyFailure('cookie_mirror'))
  }

  /**
   * Take the markers of `url`'s host out of the browser for a socket about to dial it, once every earlier socket of that
   * host has dialed. The result puts them back (idempotent): the caller calls it however its socket ends.
   */
  async putAway(url: URL): Promise<() => void> {
    const { hostname } = url
    if (!this.#marked.has(hostname)) return () => undefined
    const earlier = this.#turns.get(hostname) ?? Promise.resolve()
    const { promise: over, resolve } = Promise.withResolvers<void>()
    this.#turns.set(
      hostname,
      earlier.then(() => over),
    )
    await earlier
    this.#dialed.add(hostname)
    const dial: Dial = {
      port: portOf(url),
      release: () => {
        if (this.#dials.get(hostname) !== dial) return
        this.#dials.delete(hostname)
        this.#set(hostname).then(resolve, resolve)
      },
    }
    this.#dials.set(hostname, dial)
    try {
      for (const { name, domain, path } of markerCookiesOf(hostname))
        await this.#jar.clearCookies?.({ name, domain, path })
    } catch (err) {
      dial.release()
      throw err // a socket that would carry a marker is not dialed
    }
    return dial.release
  }

  /** The proxy is about to forward `hop`. Throws when it would take a marker out of the machine. */
  admitForward(hop: LoopbackForwardHop): void {
    if (hop.kind === 'ws_c2s_frame' || !this.#marked.has(hop.url.hostname)) return
    const dial = this.#dials.get(hop.url.hostname)
    if (hop.kind === 'request' || dial?.port !== portOf(hop.url))
      throw new Error('unrelayed_hop_refused: only a relayed WebSocket leaves the browser directly')
    dial.release()
  }

  /**
   * Resolves `true` when Chromium must be asked again for the cookies of `request`: it came without all the markers, and
   * a socket to its host may have been the reason. The markers are back by then. A document stays where Playwright paused
   * it: one answered at the gate has no network address, and could open no loopback socket.
   */
  async mustAskAgain(request: CorsRequestFacts & { url(): string }): Promise<boolean> {
    if (request.resourceType() === 'document') return false
    const hostname = URL.parse(request.url())?.hostname ?? ''
    if (!this.#dialed.has(hostname) || markedBy(request.headers()) === 'every') return false
    let waited: Promise<void> | undefined
    while (this.#turns.get(hostname) !== waited) {
      waited = this.#turns.get(hostname) // a socket may have queued behind the one waited for
      await waited
    }
    return true
  }
}
