/**
 * Lab vendor routes: how Kovo's browsers reach a local-lab project's faked vendor pages (`domain/lab-vendor-routes.ts`).
 * An app in a lab redirects a signed-in persona to `https://checkout.stripe.com`; inside the lab that name is Kovo's
 * Emulate fake, served over HTTPS with a per-lab CA certificate, and the lab's egress gate is the one routing source.
 * Kovo's browsers follow the same route the app's containers take:
 *
 *   match    only an exact registered host of the project's own registered routes, `https:` on port 443; for the lab's
 *            own OpenID Connect provider, plain `http:` on its own port (`labVendorEndpoint`). Anything else is not a vendor hop and keeps its ordinary scope verdict (a non-declared host stays refused).
 *   dial     a proxy `CONNECT <host>:<port>` to the lab gate on the lab network the Kovo server joined; the gate sends it
 *            to the Emulate sidecar's HTTPS front, never out. A refused CONNECT (any non-200) fails closed: the name is
 *            never resolved through ordinary DNS, so real vendor hosts are never reached from a lab context.
 *   trust    TLS verifies the vendor host name against the lab CA alone (`ca` replaces the public roots for this one
 *            connection). Nothing is installed in the browser or the process: other contexts, other projects and
 *            other hosts never trust it.
 *   custody  a vendor hop is credentialless. No Authorization, Cookie or Kovo placeholder header is forwarded, a hop
 *            whose URL, headers or body hold a persona secret is refused before it is sent, and the only cookies a
 *            vendor host ever gets back are the ones it set itself in this session (kept host-side, per host).
 *            One host is the app's own and no imitation: the lab's Firebase sign-in service. What it alone may be sent,
 *            and in which one place, is in `lab-firebase-service.ts`; the rest of such a request is searched like any other.
 *
 * A vendor hop is navigation only: it never enters the broker, the exchange recorder or the evidence log, so a vendor
 * page is never a scan target and never yields a finding.
 */
import http from 'node:http'
import net from 'node:net'
import tls from 'node:tls'
import { labVendorEndpoint } from '../../../domain.ts'
import type { LabVendorEndpoint, LabVendorRoutes } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CREDENTIAL_HEADERS, RFC_CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { CONNECTION_SPECIFIC, HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { toLosslessHeaderList } from '../../core/http/header-planes.ts'
import type { LosslessHeaderList, RawCallerHeaders } from '../../core/http/header-planes.ts'
import type { WireBodyCapture } from '../../core/http/wire-contracts.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import { parseRawHeadersNullProto } from './gateway-headers.ts'
import {
  asksLabFirebase,
  LabFirebaseCustody,
  type FirebaseBrowser,
} from './lab-firebase-service.ts'
import { readWireBody } from './wire-body-reader.ts'

/** The registered routes of a project's lab (the `gate` variant). */
export type LabGateRoutes = Extract<LabVendorRoutes, { kind: 'gate' }>

export type LabVendorMatch =
  | {
      readonly kind: 'vendor'
      readonly host: string
      readonly endpoint: LabVendorEndpoint
      readonly routes: LabGateRoutes
    }
  | { readonly kind: 'not_vendor' }

const NOT_VENDOR: LabVendorMatch = Object.freeze({ kind: 'not_vendor' })
/** A grant or sign-in with no lab routes. */
export const NO_LAB_VENDOR_ROUTES: LabVendorRoutes = Object.freeze({ kind: 'none' })

/** A host as the gate holds it: lowercase, no trailing dot. */
function bareHost(hostname: string): string {
  let host = hostname.toLowerCase()
  while (host.endsWith('.')) host = host.slice(0, -1)
  return host
}

/** Whether `url` is a vendor hop of `routes`: an exact registered host at the scheme and port it answers on. */
export function matchLabVendorHost(routes: LabVendorRoutes, url: URL): LabVendorMatch {
  switch (routes.kind) {
    case 'none':
      return NOT_VENDOR
    case 'gate': {
      if (url.username !== '' || url.password !== '') return NOT_VENDOR
      const host = bareHost(url.hostname)
      const endpoint = labVendorEndpoint(host)
      const port = url.port === '' ? { 'http:': 80, 'https:': 443 }[url.protocol] : Number(url.port)
      return url.protocol === `${endpoint.scheme}:` &&
        port === endpoint.port &&
        routes.hosts.some(h => h.host === host)
        ? { kind: 'vendor', host, endpoint, routes }
        : NOT_VENDOR
    }
    default:
      return assertNever(routes, 'LabVendorRoutes')
  }
}

export interface LabVendorRequest {
  readonly method: string
  readonly url: URL
  /** The browser's request headers (any case); credential and transport-managed headers are dropped here. */
  readonly headers: RawCallerHeaders
  readonly body: Buffer | null
}

export interface LabVendorResponse {
  readonly status: number
  /** Response header lines as sent, without transport-managed headers or `Set-Cookie` (kept host-side). */
  readonly headers: LosslessHeaderList
  readonly body: Buffer
}

export type LabVendorOutcome =
  | { readonly kind: 'answered'; readonly response: LabVendorResponse }
  | { readonly kind: 'refused'; readonly code: LabVendorRefusal; readonly reason: string }

export type LabVendorRefusal =
  | 'persona_secret_in_request'
  /** A call the lab's Firebase sign-in service gets from no browser of Kovo's, or not now. */
  | 'sign_in_service_refused'
  | 'request_undecodable'
  | 'request_too_large'
  | 'gate_refused'
  | 'gate_unreachable'
  | 'tls_untrusted'
  | 'vendor_unreachable'
  | 'response_too_large'
  | 'aborted'

/**
 * Whether a browser request header is never forwarded to a vendor host: a credential carrier
 * (`core/http/credential-headers.ts`; the session's own vendor cookies are added back) or a transport-managed /
 * connection-specific header Node recomputes (`core/http/hop-by-hop.ts`). `accept-encoding` is among the latter and is
 * set to `identity`, so the page body needs no decoding before the browser gets it.
 */
const droppedRequestHeader = (lower: string): boolean =>
  CREDENTIAL_HEADERS.has(lower) || HOP_BY_HOP_HEADERS.has(lower) || CONNECTION_SPECIFIC.has(lower)
/**
 * Whether a vendor response header never reaches the page: a credential carrier (`set-cookie`, kept host-side) or a
 * transport-managed / connection-specific header (Playwright frames the fulfilled body itself).
 */
const droppedResponseHeader = (lower: string): boolean =>
  RFC_CREDENTIAL_HEADERS.has(lower) ||
  HOP_BY_HOP_HEADERS.has(lower) ||
  CONNECTION_SPECIFIC.has(lower)

/** Whose browser it is, for the lab's Firebase sign-in service; unless told, one that hands it no credential. */
const NO_ACCOUNT: FirebaseBrowser = Object.freeze({ kind: 'no_account' })

/**
 * One browser context's vendor hops: the cookies each vendor host set, sent back only to that host, and its calls to the
 * lab's Firebase sign-in service. Create one per browser context; it holds nothing else.
 */
export class LabVendorSession {
  readonly #jar = new Map<string, Map<string, string>>()
  readonly #firebase: LabFirebaseCustody

  constructor(browser: FirebaseBrowser = NO_ACCOUNT) {
    this.#firebase = new LabFirebaseCustody(browser)
  }

  /**
   * Send one browser request to its vendor host through the lab gate (`match` from {@link matchLabVendorHost}),
   * refusing it when its URL, headers or body hold any of the context's persona `secrets`, or a token the lab's Firebase
   * sign-in service gave this browser. That service gets a credential in the one place `lab-firebase-service.ts` names.
   */
  async exchange(
    match: Extract<LabVendorMatch, { kind: 'vendor' }>,
    req: LabVendorRequest,
    secrets: readonly string[],
    signal: AbortSignal,
  ): Promise<LabVendorOutcome> {
    const forwarded = new Map<string, string>()
    for (const [name, value] of Object.entries(req.headers)) {
      const lower = name.toLowerCase()
      if (droppedRequestHeader(lower) || lower.startsWith(':')) continue
      forwarded.set(lower, value)
    }
    const asked = asksLabFirebase(match, req.url)
      ? this.#firebase.admit(req.method, req.url, req.body)
      : null
    if (asked?.kind === 'refused')
      return refused('sign_in_service_refused', asked.reason)
    const { body } = asked ?? req
    const sent: SentBody =
      asked !== null
        ? { kind: 'texts', texts: asked.searched }
        : body === null
          ? { kind: 'none' }
          : { kind: 'bytes', bytes: body }
    const scan = carriesSecret(req.url, forwarded, sent, [...secrets, ...this.#firebase.issued()])
    if (scan === 'secret' && asked !== null)
      return refused(
        'sign_in_service_refused',
        "it had a password or a token outside the one place where the lab's Firebase sign-in service reads one",
      )
    if (scan === 'secret') {
      return {
        kind: 'refused',
        code: 'persona_secret_in_request',
        reason: `Kovo refused to send a persona credential to the faked vendor host ${match.host}.`,
      }
    }
    if (scan === 'undecodable') {
      return {
        kind: 'refused',
        code: 'request_undecodable',
        reason:
          `Kovo refused a request to the faked vendor host ${match.host}: its URL or body has a malformed percent ` +
          'escape, so it cannot be checked for persona credentials.',
      }
    }
    forwarded.set('accept-encoding', 'identity')
    const cookies = this.#jar.get(match.host)
    if (cookies !== undefined && cookies.size > 0)
      forwarded.set('cookie', [...cookies].map(([name, value]) => `${name}=${value}`).join('; '))
    if (body !== null) forwarded.set('content-length', String(body.length))
    forwarded.set('host', req.url.host)
    if (asked !== null) this.#firebase.leaves(asked.call)
    const outcome = await exchangeThroughGate(match, { ...req, body }, forwarded, signal)
    if (asked !== null && outcome.kind === 'answered')
      this.#firebase.answered(asked.call, outcome.response.status, outcome.response.body)
    if (outcome.kind === 'answered') this.#remember(match.host, outcome.setCookies)
    return outcome.kind === 'answered' ? { kind: 'answered', response: outcome.response } : outcome
  }

  #remember(host: string, setCookies: readonly string[]): void {
    for (const line of setCookies) {
      const pair = line.split(';', 1)[0] ?? ''
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const name = pair.slice(0, eq).trim()
      const value = pair.slice(eq + 1).trim()
      const attrs = line.slice(pair.length).toLowerCase()
      const jar = this.#jar.get(host) ?? new Map<string, string>()
      // A cookie the vendor expires (`Max-Age=0`) or empties is removed; every other attribute keeps host scope.
      if (value === '' || attrs.includes('max-age=0')) jar.delete(name)
      else jar.set(name, value)
      this.#jar.set(host, jar)
    }
  }
}

/** A body to search: its bytes, or every text of one that was read already, without the credential it may hold. */
type SentBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'bytes'; readonly bytes: Buffer }
  | { readonly kind: 'texts'; readonly texts: readonly string[] }

/**
 * Whether a persona secret appears in the request's URL or body (raw, percent-decoded, or form-decoded with `+` as a
 * space) or its forwarded headers. A URL or form body that does not percent-decode is `undecodable`: its escapes could
 * hide a secret, so the hop is refused rather than checked on its raw text alone. A body not declared as
 * a form (a file sent to a presigned upload URL) is not percent-encoded, so a stray `%` in it is data: it is checked raw
 * and with every well-formed escape decoded.
 */
function carriesSecret(
  url: URL,
  forwarded: ReadonlyMap<string, string>,
  body: SentBody,
  secrets: readonly string[],
): 'clean' | 'secret' | 'undecodable' {
  const wanted = secrets.filter(secret => secret.length > 0)
  if (wanted.length === 0) return 'clean'
  const texts: string[] = [...forwarded.values()]
  const encoded = [url.href]
  switch (body.kind) {
    case 'none':
      break
    case 'bytes':
      if (isFormBody(forwarded.get('content-type'))) encoded.push(body.bytes.toString('utf8'))
      else texts.push(...unescapedTexts(body.bytes))
      break
    case 'texts':
      // A header name reaches the wire in small letters.
      for (const name of forwarded.keys())
        if (wanted.some(secret => name.includes(secret.toLowerCase()))) return 'secret'
      texts.push(...body.texts.flatMap(text => unescapedTexts(Buffer.from(text))))
      break
    default:
      return assertNever(body, 'SentBody')
  }
  for (const text of encoded) {
    const decoded = decodeURIComponentOrNull(text)
    const formDecoded = decodeURIComponentOrNull(text.replaceAll('+', ' '))
    if (decoded === null || formDecoded === null) return 'undecodable'
    texts.push(text, decoded, formDecoded)
  }
  return wanted.some(secret => texts.some(text => text.includes(secret))) ? 'secret' : 'clean'
}

// @syntactic-regex: wire-grammar RFC 3986 §2.1 — one percent-encoded octet
const PERCENT_OCTET = /%[0-9a-fA-F]{2}/g

/** A body that is no form, raw and with every well-formed escape decoded. */
function unescapedTexts(body: Buffer): string[] {
  const bytes = body.toString('latin1')
  const unescaped = bytes.replace(PERCENT_OCTET, escape =>
    String.fromCharCode(Number.parseInt(escape.slice(1), 16)),
  )
  return [bytes, unescaped, unescaped.replaceAll('+', ' ')].map(text =>
    Buffer.from(text, 'latin1').toString('utf8'),
  )
}

/** Whether a content type declares a percent-encoded form body. */
const isFormBody = (contentType: string | undefined): boolean =>
  (contentType ?? '').split(';', 1)[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded'

function decodeURIComponentOrNull(text: string): string | null {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}

type GateExchange =
  | {
      readonly kind: 'answered'
      readonly response: LabVendorResponse
      readonly setCookies: readonly string[]
    }
  | Extract<LabVendorOutcome, { kind: 'refused' }>

const refused = (
  code: LabVendorRefusal,
  reason: string,
): Extract<LabVendorOutcome, { kind: 'refused' }> => ({
  kind: 'refused',
  code,
  reason,
})

/** Open the CONNECT tunnel through the lab gate: the raw socket once the gate answered 200, else a refusal. */
function connectThroughGate(
  { routes, host, endpoint }: Extract<LabVendorMatch, { kind: 'vendor' }>,
  signal: AbortSignal,
): Promise<
  { kind: 'tunnel'; socket: net.Socket } | Extract<LabVendorOutcome, { kind: 'refused' }>
> {
  return new Promise(resolve => {
    const socket = net.connect({ host: routes.proxy.host, port: routes.proxy.port })
    let head = Buffer.alloc(0)
    const done = (
      value:
        | { kind: 'tunnel'; socket: net.Socket }
        | Extract<LabVendorOutcome, { kind: 'refused' }>,
    ) => {
      socket.off('data', onData)
      signal.removeEventListener('abort', onAbort)
      if (value.kind !== 'tunnel') socket.destroy()
      resolve(value)
    }
    const onAbort = () => done(refused('aborted', `The request to ${host} was cancelled.`))
    const onData = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk])
      const end = head.indexOf('\r\n\r\n')
      if (end < 0) return
      const statusLine = head.subarray(0, head.indexOf('\r\n')).toString('latin1')
      const status = statusLine.split(' ')[1]
      // The client speaks first in the tunnel; a gate never sends bytes after its 200 before the client speaks.
      if (status === '200' && end + 4 === head.length) return done({ kind: 'tunnel', socket })
      done(refused('gate_refused', `The lab egress gate refused ${host}: ${statusLine}.`))
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    socket.on('data', onData)
    socket.once('error', error =>
      done(
        refused(
          'gate_unreachable',
          `The lab egress gate is unreachable (${errorCode(error)}); is the lab running?`,
        ),
      ),
    )
    socket.once('connect', () =>
      socket.write(
        `CONNECT ${host}:${endpoint.port} HTTP/1.1\r\nhost: ${host}:${endpoint.port}\r\n\r\n`,
      ),
    )
  })
}

function errorCode(error: unknown): string {
  if (error instanceof Error) return (error as NodeJS.ErrnoException).code ?? error.message
  return String(error)
}

/** The page's whole body, or why there is none: a browser is never given a cut or unreadable vendor page. */
function vendorPageBody(
  host: string,
  capture: WireBodyCapture,
):
  | { readonly kind: 'page'; readonly bytes: Buffer }
  | Extract<LabVendorOutcome, { kind: 'refused' }> {
  switch (capture.kind) {
    case 'bodiless':
      return { kind: 'page', bytes: Buffer.alloc(0) }
    case 'complete':
      return { kind: 'page', bytes: capture.rawBytes }
    case 'stream_horizon':
      return capture.horizon.linksTruncated
        ? refused('vendor_unreachable', `The faked vendor host ${host} never ended its stream.`)
        : { kind: 'page', bytes: capture.rawBytes }
    case 'truncated':
      return refused(
        'response_too_large',
        `The faked vendor page at ${host} exceeded ${capture.capBytes} bytes.`,
      )
    case 'unsupported_encoding':
    case 'decode_error':
      return refused(
        'vendor_unreachable',
        `The faked vendor page at ${host} is not readable as ${capture.contentEncoding}.`,
      )
    default:
      return assertNever(capture, 'WireBodyCapture')
  }
}

async function exchangeThroughGate(
  match: Extract<LabVendorMatch, { kind: 'vendor' }>,
  req: LabVendorRequest,
  headers: ReadonlyMap<string, string>,
  signal: AbortSignal,
): Promise<GateExchange> {
  const { caPem } = match.routes
  const secured = match.endpoint.scheme === 'https'
  if (secured && caPem === null)
    return refused('tls_untrusted', `The lab has no CA certificate to check ${match.host} against.`)
  const tunnel = await connectThroughGate(match, signal)
  if (tunnel.kind !== 'tunnel') return tunnel
  return new Promise<GateExchange>(resolve => {
    let settled = false
    const finish = (value: GateExchange) => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      if (value.kind !== 'answered') stream.destroy()
      resolve(value)
    }
    const stream: net.Socket =
      secured && caPem !== null
        ? tls.connect({
            socket: tunnel.socket,
            servername: match.host,
            ca: [caPem],
            rejectUnauthorized: true,
            ALPNProtocols: ['http/1.1'],
          })
        : tunnel.socket
    const onAbort = () => finish(refused('aborted', `The request to ${match.host} was cancelled.`))
    signal.addEventListener('abort', onAbort, { once: true })
    // Inside the gate's tunnel, an error before the handshake completed is the handshake refusing the certificate.
    let handshaken = !secured
    stream.once('error', error => {
      const code = errorCode(error)
      finish(
        handshaken
          ? refused(
              'vendor_unreachable',
              `The faked vendor host ${match.host} did not answer (${code}).`,
            )
          : refused(
              'tls_untrusted',
              `${match.host} did not present a lab-CA certificate for its name (${code}).`,
            ),
      )
    })
    const send = (): void => {
      handshaken = true
      const request = http.request({
        createConnection: () => stream,
        method: req.method,
        path: req.url.pathname + req.url.search,
        headers: Object.fromEntries(headers),
      })
      request.once('error', error =>
        finish(
          refused(
            'vendor_unreachable',
            `The faked vendor host ${match.host} did not answer (${errorCode(error)}).`,
          ),
        ),
      )
      request.once('response', res => {
        const rawHeaders = parseRawHeadersNullProto(res.rawHeaders)
        const status = res.statusCode ?? 502
        const brokeOff = (error: unknown) =>
          refused(
            'vendor_unreachable',
            `The faked vendor host ${match.host} broke off (${errorCode(error)}).`,
          )
        readWireBody({
          wire: res,
          exchange: { method: req.method, status },
          headers: rawHeaders,
          cap: BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
          wholeBodyMaxBytes: null,
          label: 'Lab vendor response',
          isDone: () => settled,
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          fail: error => finish(brokeOff(error)),
          settle: (capture, headers) => {
            const body = vendorPageBody(match.host, capture)
            if (body.kind === 'refused') return finish(body)
            const lines: Array<readonly [string, string]> = []
            for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
              const name = res.rawHeaders[i]!
              const lower = name.toLowerCase()
              // `headers` describes the settled body: a decoded one no longer has its coding.
              if (!droppedResponseHeader(lower) && Object.hasOwn(headers, lower))
                lines.push([name, res.rawHeaders[i + 1]!])
            }
            finish({
              kind: 'answered',
              response: { status, headers: toLosslessHeaderList(lines), body: body.bytes },
              setCookies: rawHeaders['set-cookie'] ?? [],
            })
            stream.end()
          },
        })
      })
      if (req.body !== null) request.end(req.body)
      else request.end()
    }
    if (secured) stream.once('secureConnect', send)
    else send()
  })
}

/** The Playwright `Route` surface a vendor hop is answered through (both browsers' `context.route` handlers). */
export interface LabVendorRouteHandle {
  fulfill(options: { status: number; headers: Record<string, string>; body: Buffer }): Promise<void>
  abort(errorCode: string): Promise<void>
}

/**
 * Answer one routed browser request with its vendor host's page through the lab gate, or abort it when the hop was
 * refused (never `continue()`: the browser's own network would resolve the real vendor host).
 */
export async function answerLabVendorHop(
  route: LabVendorRouteHandle,
  session: LabVendorSession,
  match: Extract<LabVendorMatch, { kind: 'vendor' }>,
  req: LabVendorRequest,
  secrets: readonly string[],
  signal: AbortSignal,
): Promise<LabVendorOutcome> {
  const outcome = await session.exchange(match, req, secrets, signal)
  if (outcome.kind === 'answered') {
    const { status, headers, body } = outcome.response
    await route.fulfill({ status, headers: fulfillHeaders(headers), body }).catch(() => undefined)
  } else {
    await route.abort('blockedbyclient').catch(() => undefined)
  }
  return outcome
}

/**
 * The Playwright `fulfill` edge takes one value per header name: repeated lines of a name are joined with `, ` (RFC
 * 9110 §5.3 list syntax; `Set-Cookie`, the one header that cannot be joined, never reaches the page).
 */
function fulfillHeaders(lines: LosslessHeaderList): Record<string, string> {
  const folded = new Map<string, string>()
  for (const [name, value] of lines) {
    const lower = name.toLowerCase()
    const seen = folded.get(lower)
    folded.set(lower, seen === undefined ? value : `${seen}, ${value}`)
  }
  return Object.fromEntries(folded)
}
