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
 * The dial itself is the shared `createLoopbackTargetDial` (`core/ports/universe-dial.ts`): both ends are loopback
 * origins (`127.0.0.1`, `[::1]`, `localhost`) of one scheme, the forwarder on a port of its own, or the
 * canonical one is an installed lab and the fork a copy its gate made; anything else fails closed. The socket goes
 * to the address the host bound the forwarder on, never to a resolution of its name. The forwarder is dial-only: a
 * hop addressing it directly is denied.
 */
import { createLoopbackTargetDial, type ForkTargetDial } from '../../core/ports/universe-dial.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type PublicAddress,
  type RawHttpResponse,
} from './broker-types.ts'
import { wsRoundCustodyOf } from './broker-ws-prewire.ts'
import type { ExchangeCtx, ExchangeHooks, ExchangeRequest, WireRequest } from './spi.ts'

/** Schemes a fork-dialed hop may carry: the target's own and its WebSocket upgrade on the same authority. */
const FORK_HOP_SCHEMES: Readonly<Record<ForkTargetDial['scheme'], readonly string[]>> = {
  http: ['http:', 'ws:'],
  https: ['https:', 'wss:'],
}

/** One validated fork dial: what its hops address (`canonicalHost`) and where their sockets go. */
export interface BrokerForkDial {
  readonly scheme: ForkTargetDial['scheme']
  /** `host:port` authority of the canonical origin. */
  readonly canonicalHost: string
  /** `host:port` authority of the fork's forwarder. */
  readonly forwarderHost: string
  readonly address: PublicAddress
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
  const fork = createLoopbackTargetDial(forkDial)
  if (fork === null)
    throw new BrokerDenied(
      'Fork dial refused: it needs a loopback canonical origin and its own forwarder of the same scheme on an explicit port.',
    )
  const canonicalHost = new URL(fork.canonicalOrigin).host
  const forwarderHost = new URL(fork.forwarderOrigin).host
  const address = fork.physicalHost
  return {
    scheme: fork.scheme,
    canonicalHost,
    forwarderHost,
    address: { address, family: address === '::1' ? 6 : 4 },
  }
}

/** {@link brokerForkDialOf} for either protocol: a WebSocket's fork dial rides its host-stamped custody. */
export function requestForkDialOf(request: ExchangeRequest): BrokerForkDial | null {
  if (request.protocol !== 'ws') return brokerForkDialOf(request.http)
  const { origin, custody } = request.websocket
  const { forkDial } = wsRoundCustodyOf(custody)
  return brokerForkDialOf({ origin, ...(forkDial ? { forkDial } : {}) })
}

/** Whether `url` is a hop of `scheme`'s target on `host`. */
const isHopOn = (url: URL, scheme: BrokerForkDial['scheme'], host: string): boolean =>
  FORK_HOP_SCHEMES[scheme].includes(url.protocol) && url.host === host

/** `url` re-addressed from host `from` to host `to`; `null` when it does not target `from`. */
function readdressed(
  url: URL,
  scheme: BrokerForkDial['scheme'],
  from: string,
  to: string,
): URL | null {
  if (!isHopOn(url, scheme, from)) return null
  const out = new URL(url.href)
  out.port = '' // setting a host without a port (an installed lab on port 80) keeps the old one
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
  const { scheme, canonicalHost, forwarderHost, address } = dial
  if (isHopOn(wire.url, scheme, forwarderHost))
    throw new BrokerDenied('Fork dial refused: the forwarder is not addressable by broker hops.')
  const url = readdressed(wire.url, scheme, canonicalHost, forwarderHost)
  if (url === null) return null
  const headers = canonicalHeaders(wire.options.headers ?? {}, canonicalHost)
  // The WebSocket dialer owns the handshake's `Host` and drops a staged one, so the authority rides beside it.
  return wire.protocol === 'h1'
    ? { ...wire, url, address, options: { ...wire.options, headers } }
    : { ...wire, url, address, options: { ...wire.options, headers, logicalHost: canonicalHost } }
}

/** Response of a fork-dialed hop with an absolute `Location` naming the forwarder mapped back to the canonical origin. */
function canonicalResponse(raw: RawHttpResponse, dial: BrokerForkDial): RawHttpResponse {
  const { scheme, canonicalHost, forwarderHost } = dial
  const canonical = `${scheme}://${canonicalHost}`
  const { location } = raw.headers
  if (location === undefined || !URL.canParse(location, canonical)) return raw
  // Relative to the canonical origin, so only a `Location` that itself names the forwarder is ever rewritten.
  const mapped = readdressed(new URL(location, canonical), scheme, forwarderHost, canonicalHost)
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
        const refusal = await lease(ctx)
        if (refusal !== null) return refusal
        try {
          const staged = ctx.hop.wire
          const dialed = staged ? forkDialedWire(staged, dial) : null
          if (staged && dialed) {
            canonicalWire = staged
            ctx.hop.wire = dialed
          }
          return null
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
