/**
 * KOVO-NEXT-P5C per-hop lab fork dial: a host-stamped `forkDial` sends one HTTP or WebSocket hop's socket to the fork's
 * loopback forwarder, without touching admission, scope, jars, audit, or recording.
 *
 * Every layer above the wire keeps seeing the canonical origin. Only the staged wire request of a hop that targets it is
 * re-addressed (URL and pinned address); its `Host` (pinned explicitly, since the transport would default it to the
 * dialed authority), `Origin`, `Referer` and cookies stay canonical, so the fork serves the request exactly as the live
 * target would (CSRF / CORS origin checks, host-bound cookies). An absolute `Location` naming the forwarder is mapped
 * back to the canonical origin before redirect handling reads it.
 *
 * The dial itself is the shared `ForkDialContext` (`egress/wire-target.ts`). The canonical end must also be a literal
 * loopback HTTP origin (`127.0.0.1` / `[::1]`) with an explicit port; anything else fails closed. The forwarder is
 * dial-only: a hop addressing it directly is denied.
 */
import { type ForkDialContext, forkDialContextOf } from '../egress/wire-target.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type PublicAddress,
  type RawHttpResponse,
} from './broker-types.ts'
import { wsRoundCustodyOf } from './broker-ws-prewire.ts'
import type { ExchangeCtx, ExchangeHooks, ExchangeRequest, WireRequest } from './spi.ts'

/** Schemes a fork-dialed hop may carry: the HTTP origin itself and its WebSocket upgrade on the same authority. */
// @syntactic-regex: wire-grammar WHATWG URL schemes (http: | ws:) — closed fork-dialed hop set
const FORK_HOP_SCHEMES: ReadonlySet<string> = new Set(['http:', 'ws:'])

/** One validated fork dial: what its hops address (`canonicalHost`) and where their sockets go. */
export interface BrokerForkDial {
  /** `host:port` authority of the canonical origin. */
  readonly canonicalHost: string
  /** `host:port` authority of the fork's forwarder. */
  readonly forwarderHost: string
  readonly address: PublicAddress
}

/** A literal loopback address only, never a DNS name: `localhost` resolution is not attested. */
const isLiteralLoopback = (hostname: string): boolean =>
  hostname === '127.0.0.1' || hostname === '[::1]'

function assertLiteralLoopbackCanonical({ canonical }: ForkDialContext): void {
  const { protocol, hostname, port } = new URL(canonical.origin)
  if (protocol !== 'http:' || !isLiteralLoopback(hostname) || port === '')
    throw new BrokerDenied(
      'Fork dial refused: the canonical origin must be a literal loopback http: origin with an explicit port.',
    )
}

/**
 * The fork dial of one hop, `null` when the host stamped none. The forwarder serves only the canonical target: another
 * allowed origin's hop would be answered by the fork of the primary target yet recorded as that origin's exchange
 * (misattributed wire evidence), so it is refused, as is a dial that names no loopback forwarder.
 */
export function brokerForkDialOf(
  hop: Pick<BrokerHttpRequest, 'origin' | 'forkDial'>,
): BrokerForkDial | null {
  const { origin, forkDial } = hop
  if (forkDial === undefined) return null
  if (origin !== forkDial.canonicalOrigin)
    throw new BrokerDenied(
      "Fork dial refused: the hop is not on the fork's canonical target origin.",
    )
  const fork = forkDialContextOf(forkDial)
  if (fork === null)
    throw new BrokerDenied('Fork dial refused: the dial names no loopback forwarder.')
  assertLiteralLoopbackCanonical(fork)
  const canonicalHost = new URL(fork.canonical.origin).host
  const forwarderHost = `${fork.physicalHost}:${fork.physicalPort}`
  if (canonicalHost === forwarderHost)
    throw new BrokerDenied('Fork dial refused: the forwarder is the canonical origin itself.')
  return { canonicalHost, forwarderHost, address: { address: fork.physicalHost, family: 4 } }
}

/** {@link brokerForkDialOf} for either protocol: a WebSocket's fork dial rides its host-stamped custody. */
export function requestForkDialOf(request: ExchangeRequest): BrokerForkDial | null {
  if (request.protocol !== 'ws') return brokerForkDialOf(request.http)
  const { origin, custody } = request.websocket
  const { forkDial } = wsRoundCustodyOf(custody)
  return brokerForkDialOf({ origin, ...(forkDial ? { forkDial } : {}) })
}

/** `url` re-addressed from host `from` to host `to`; `null` when it does not target `from`. */
function readdressed(url: URL, from: string, to: string): URL | null {
  if (!FORK_HOP_SCHEMES.has(url.protocol) || url.host !== from) return null
  const out = new URL(url.href)
  out.host = to
  return out
}

/** The outbound headers verbatim, with `Host` pinned to the canonical authority when none is staged. */
function canonicalHeaders(
  headers: Readonly<Record<string, string>>,
  canonicalHost: string,
): Record<string, string> {
  const staged = Object.keys(headers).some(name => name.toLowerCase() === 'host')
  return staged ? { ...headers } : { ...headers, Host: canonicalHost }
}

/**
 * The staged hop as it dials the fork: `null` when it does not target the canonical origin (a redirect that left it is
 * untouched). A hop addressing the forwarder directly is denied (it never becomes logically addressable).
 */
export function forkDialedWire(wire: WireRequest, dial: BrokerForkDial): WireRequest | null {
  const { canonicalHost, forwarderHost, address } = dial
  if (FORK_HOP_SCHEMES.has(wire.url.protocol) && wire.url.host === forwarderHost)
    throw new BrokerDenied('Fork dial refused: the forwarder is not addressable by broker hops.')
  const url = readdressed(wire.url, canonicalHost, forwarderHost)
  if (url === null) return null
  const headers = canonicalHeaders(wire.options.headers ?? {}, canonicalHost)
  // The WebSocket dialer owns the handshake's `Host` and drops a staged one, so the authority rides beside it.
  return wire.protocol === 'h1'
    ? { ...wire, url, address, options: { ...wire.options, headers } }
    : { ...wire, url, address, options: { ...wire.options, headers, logicalHost: canonicalHost } }
}

/** Response of a fork-dialed hop with an absolute `Location` naming the forwarder mapped back to the canonical origin. */
function canonicalResponse(raw: RawHttpResponse, dial: BrokerForkDial): RawHttpResponse {
  const { canonicalHost, forwarderHost } = dial
  const { location } = raw.headers
  if (location === undefined || !URL.canParse(location, `http://${canonicalHost}`)) return raw
  // Relative to the canonical origin, so only a `Location` that itself names the forwarder is ever rewritten.
  const mapped = readdressed(
    new URL(location, `http://${canonicalHost}`),
    forwarderHost,
    canonicalHost,
  )
  return mapped ? { ...raw, headers: { ...raw.headers, location: mapped.href } } : raw
}

/**
 * Exchange hooks of one fork-dialed exchange: `rate-limit-lease` stages the canonical hop, then its wire request is
 * swapped for the dialed one; once the wire returns (`response-capture`) or fails (`onWireError`), the hop's canonical
 * view (wire request, URL, pinned address, dialed origin) is restored and `Location` mapped back before any reader.
 */
export function forkDialExchangeHooks(hooks: ExchangeHooks, dial: BrokerForkDial): ExchangeHooks {
  const lease = hooks.stages['rate-limit-lease']
  const capture = hooks.stages['response-capture']
  if (!lease || !capture)
    throw new Error('fork dial: exchange hooks bind no rate-limit-lease / response-capture stage')
  let canonicalWire: WireRequest | null = null
  const restore = (ctx: ExchangeCtx): boolean => {
    const staged = canonicalWire
    if (!staged) return false
    canonicalWire = null
    const dialed = ctx.hop.wire?.url.origin
    ctx.hop.wire = staged
    ctx.hop.url = staged.url
    ctx.hop.pinnedAddress = staged.address
    const last = ctx.hop.origins.length - 1
    if (last >= 0 && ctx.hop.origins[last] === dialed) ctx.hop.origins[last] = staged.url.origin
    return true
  }
  return {
    ...hooks,
    stages: {
      ...hooks.stages,
      'rate-limit-lease': async ctx => {
        await lease(ctx)
        try {
          const staged = ctx.hop.wire
          const dialed = staged ? forkDialedWire(staged, dial) : null
          if (staged && dialed) {
            canonicalWire = staged
            ctx.hop.wire = dialed
          }
        } catch (err) {
          // The lease stage already holds the hop's slot; the wire stage that would release it never runs.
          const release = ctx.hop.release
          ctx.hop.release = null
          release?.()
          throw err
        }
      },
      'response-capture': ctx => {
        const wasDialed = restore(ctx)
        const response = ctx.response
        if (wasDialed && response && response.protocol !== 'ws') {
          ctx.response = {
            protocol: response.protocol,
            raw: canonicalResponse(response.raw, dial),
          }
        }
        return capture(ctx)
      },
    },
    onWireError: (ctx, err) => {
      restore(ctx)
      hooks.onWireError?.(ctx, err)
    },
  }
}
