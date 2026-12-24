/**
 * Grant-scoped loopback `OriginRemap` (c58 M6): replay a retest grant whose logical origin is the loopback lab a
 * verification predicate was recorded against (`http://127.0.0.1:<p1>`) onto the restarted lab's new ephemeral
 * loopback port (`http://127.0.0.1:<p2>`), without touching admission, scope, jars, audit, or recording.
 *
 * Every layer above the wire keeps seeing the logical origin. Only the staged wire request of a hop that targets the
 * logical origin is redirected to the physical dial origin (URL, pinned address, and the `Host` / `Origin` /
 * `Referer` request headers, so Origin-checking apps do not refuse the replay), and that hop's absolute `Location`
 * response header is reverse-mapped back to the logical origin before redirect handling reads it.
 *
 * Both ends must be literal loopback HTTP origins (`127.0.0.1` / `[::1]`) with an explicit port; anything else fails
 * closed at construction. The physical origin is dial-only: a hop addressing it directly is denied.
 *
 * KOVO-NEXT-P5C per-hop fork dial (`forkDial` of an HTTP or WebSocket hop, {@link exchangeOriginRemapOf}): the same swap onto
 * a lab fork universe's host loopback forwarder, in `preserve_logical` header mode: the hop keeps its canonical `Host`
 * (pinned explicitly, since the transport would default it to the dialed authority), `Origin`, `Referer` and cookies,
 * so the fork serves the request exactly as the live target would (CSRF / CORS origin checks, host-bound cookies).
 */
import { bindRawWirePath, rawWirePathOf } from '../egress/gateway-http1.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type PublicAddress,
  type RawHttpResponse,
} from './broker-types.ts'
import { wsRoundCustodyOf } from './broker-ws-prewire.ts'
import type { ExchangeCtx, ExchangeHooks, ExchangeRequest, WireRequest } from './spi.ts'

/** Literal loopback hosts (no DNS names: `localhost` resolution is not attested) mapped to their dial address. */
const LOOPBACK_DIAL_ADDRESSES: Readonly<Record<string, PublicAddress>> = Object.freeze({
  '127.0.0.1': Object.freeze({ address: '127.0.0.1', family: 4 }),
  '[::1]': Object.freeze({ address: '::1', family: 6 }),
})

/** Schemes a remapped hop may carry: the HTTP origin itself and its WebSocket upgrade on the same authority. */
// @syntactic-regex: wire-grammar WHATWG URL schemes (http: | ws:) — closed remappable hop set
const REMAPPABLE_HOP_SCHEMES: ReadonlySet<string> = new Set(['http:', 'ws:'])

interface LoopbackEndpoint {
  /** Serialized origin (`http://127.0.0.1:5173`). */
  readonly origin: string
  /** `host:port` authority (`127.0.0.1:5173`, `[::1]:5173`). */
  readonly host: string
  readonly address: PublicAddress
}

function parseLoopbackEndpoint(role: 'logical' | 'physical', raw: string): LoopbackEndpoint {
  if (!URL.canParse(raw)) throw new BrokerDenied(`Origin remap ${role} origin is not a URL.`)
  const url = new URL(raw)
  if (url.protocol !== 'http:')
    throw new BrokerDenied(`Origin remap ${role} origin must use http:.`)
  const address = Object.hasOwn(LOOPBACK_DIAL_ADDRESSES, url.hostname)
    ? LOOPBACK_DIAL_ADDRESSES[url.hostname]
    : undefined
  if (!address)
    throw new BrokerDenied(
      `Origin remap ${role} origin must be literal loopback (127.0.0.1 or [::1]).`,
    )
  if (url.port === '')
    throw new BrokerDenied(`Origin remap ${role} origin needs an explicit non-default port.`)
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new BrokerDenied(`Origin remap ${role} origin must be a bare scheme://host:port origin.`)
  }
  return { origin: url.origin, host: url.host, address }
}

/** Absolute (or scheme-relative) URL `value` re-addressed from `from` to `to`; `null` when it does not target `from`. */
function swapAuthority(value: string, from: LoopbackEndpoint, to: LoopbackEndpoint): URL | null {
  if (
    // @syntactic-regex: rfc RFC 3986 §3.1 scheme / §4.2 scheme-relative prefix
    !/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(value.trim()) ||
    !URL.canParse(value.trim(), from.origin)
  )
    return null
  const url = new URL(value.trim(), from.origin)
  if (!REMAPPABLE_HOP_SCHEMES.has(url.protocol) || url.host !== from.host) return null
  url.host = to.host
  return url
}

/**
 * Grant-scoped loopback origin remap. Constructed only through `createGrantLoopbackOriginRemap` (the private fields
 * make the type nominal, so a hand-built object literal cannot stand in for a validated remap).
 */
export class GrantLoopbackOriginRemap {
  readonly #logical: LoopbackEndpoint
  readonly #physical: LoopbackEndpoint
  readonly #headers: OriginRemapHeaderMode

  private constructor(
    logical: LoopbackEndpoint,
    physical: LoopbackEndpoint,
    headers: OriginRemapHeaderMode,
  ) {
    this.#logical = logical
    this.#physical = physical
    this.#headers = headers
  }

  static create(input: {
    readonly logicalOrigin: string
    readonly physicalOrigin: string
    readonly headers: OriginRemapHeaderMode
  }): GrantLoopbackOriginRemap {
    const logical = parseLoopbackEndpoint('logical', input.logicalOrigin)
    const physical = parseLoopbackEndpoint('physical', input.physicalOrigin)
    if (logical.host === physical.host)
      throw new BrokerDenied('Origin remap logical and physical origins are identical.')
    return new GrantLoopbackOriginRemap(logical, physical, input.headers)
  }

  get logicalOrigin(): string {
    return this.#logical.origin
  }

  get physicalOrigin(): string {
    return this.#physical.origin
  }

  get physicalAddress(): PublicAddress {
    return this.#physical.address
  }

  /**
   * Physical wire request for a staged hop: `null` when the hop does not target the logical origin (left untouched).
   * A hop addressing the physical origin directly is denied (the dial origin never becomes logically addressable).
   */
  remapWire(wire: WireRequest): WireRequest | null {
    if (REMAPPABLE_HOP_SCHEMES.has(wire.url.protocol) && wire.url.host === this.#physical.host) {
      throw new BrokerDenied('Origin remap physical dial origin is not addressable by grant hops.')
    }
    const url = swapAuthority(wire.url.href, this.#logical, this.#physical)
    if (!url) return null
    const rawPath = rawWirePathOf(wire.url)
    if (rawPath !== undefined) bindRawWirePath(url, rawPath)
    const address = this.#physical.address
    switch (wire.protocol) {
      case 'h1':
        return {
          ...wire,
          url,
          address,
          options: { ...wire.options, ...this.#optionalHeaders(wire.options.headers) },
        }
      case 'ws':
        return {
          ...wire,
          url,
          address,
          options: {
            ...wire.options,
            headers: this.#requestHeaders(wire.options.headers),
            // The dialer owns the handshake's `Host` and drops a staged one, so the logical authority rides beside it.
            logicalHost: this.#headers === 'preserve_logical' ? this.#logical.host : null,
          },
        }
    }
  }

  /** Response of a remapped hop with an absolute physical-origin `Location` reverse-mapped to the logical origin. */
  restoreResponse(raw: RawHttpResponse): RawHttpResponse {
    const location = raw.headers.location
    if (location === undefined) return raw
    const logical = swapAuthority(location, this.#physical, this.#logical)
    return logical ? { ...raw, headers: { ...raw.headers, location: logical.href } } : raw
  }

  /**
   * HTTP wire options carry headers optionally: re-address them only when staged. A `preserve_logical` hop always
   * stages them (its canonical `Host` must be explicit, else the transport defaults it to the dialed authority).
   */
  #optionalHeaders(headers: Readonly<Record<string, string>> | undefined): {
    headers?: Record<string, string>
  } {
    if (this.#headers === 'preserve_logical')
      return { headers: this.#requestHeaders(headers ?? {}) }
    return headers ? { headers: this.#requestHeaders(headers) } : {}
  }

  /**
   * Copy of the outbound headers: `readdress` maps logical `Host` / `Origin` / `Referer` values to the dial origin;
   * `preserve_logical` keeps every header verbatim and pins `Host` to the logical authority when none is staged.
   */
  #requestHeaders(headers: Readonly<Record<string, string>>): Record<string, string> {
    if (this.#headers === 'preserve_logical') {
      const staged = Object.keys(headers).some(name => name.toLowerCase() === 'host')
      return staged ? { ...headers } : { ...headers, Host: this.#logical.host }
    }
    const out: Record<string, string> = {}
    for (const [name, value] of Object.entries(headers)) {
      const lower = name.toLowerCase()
      if (lower === 'host')
        out[name] = value.trim().toLowerCase() === this.#logical.host ? this.#physical.host : value
      else if (lower === 'origin')
        out[name] = value.trim() === this.#logical.origin ? this.#physical.origin : value
      else if (lower === 'referer')
        out[name] = swapAuthority(value, this.#logical, this.#physical)?.href ?? value
      else out[name] = value
    }
    return out
  }
}

/**
 * How a remapped hop's `Host` / `Origin` / `Referer` headers travel: `readdress` (a retest replay onto a restarted lab:
 * the app now lives at the physical origin) or `preserve_logical` (a fork dial: the app still answers the logical one).
 */
export type OriginRemapHeaderMode = 'readdress' | 'preserve_logical'

/** Validate and build a grant-scoped loopback origin remap (fails closed on non-loopback / non-HTTP origins). */
export function createGrantLoopbackOriginRemap(input: {
  readonly logicalOrigin: string
  readonly physicalOrigin: string
}): GrantLoopbackOriginRemap {
  return GrantLoopbackOriginRemap.create({ ...input, headers: 'readdress' })
}

/**
 * The origin remap one exchange rides: its grant's (`Grant.originRemap`), or for a host-stamped fork dial hop
 * (`forkDial`) a `preserve_logical` remap of the hop's canonical origin onto the fork's loopback
 * forwarder. Both at once is refused (a retest grant never checks out a fork), as is a non-loopback endpoint or a hop
 * whose origin is not the dial's `canonicalOrigin`.
 */
export function exchangeOriginRemapOf(
  grantRemap: GrantLoopbackOriginRemap | undefined,
  hop: Pick<BrokerHttpRequest, 'origin' | 'forkDial'>,
): GrantLoopbackOriginRemap | undefined {
  const { origin, forkDial: dial } = hop
  if (dial === undefined) return grantRemap
  if (grantRemap !== undefined)
    throw new BrokerDenied('Fork dial refused: the grant already remaps its origin.')
  // The fork forwarder serves only the canonical target: another allowed origin's hop would be answered by the fork of
  // the primary target yet recorded as that origin's exchange (misattributed wire evidence), so it fails closed.
  if (origin !== dial.canonicalOrigin)
    throw new BrokerDenied(
      "Fork dial refused: the hop is not on the fork's canonical target origin.",
    )
  return GrantLoopbackOriginRemap.create({
    logicalOrigin: origin,
    physicalOrigin: dial.loopbackOrigin,
    headers: 'preserve_logical',
  })
}

/** {@link exchangeOriginRemapOf} for either protocol: a WebSocket's fork dial rides its host-stamped custody. */
export function requestOriginRemapOf(
  request: ExchangeRequest,
): GrantLoopbackOriginRemap | undefined {
  const { originRemap } = request.grant
  if (request.protocol !== 'ws') return exchangeOriginRemapOf(originRemap, request.http)
  const { origin, custody } = request.websocket
  const { forkDial } = wsRoundCustodyOf(custody)
  return exchangeOriginRemapOf(originRemap, { origin, ...(forkDial ? { forkDial } : {}) })
}

/**
 * Exchange hooks of one remapped grant: `rate-limit-lease` stages the logical hop, then its wire request is swapped
 * for the physical one; once the wire returns (`response-capture`) or fails (`onWireError`), the hop's logical view
 * (wire request, URL, pinned address, dialed origin) is restored and `Location` reverse-mapped before any reader.
 */
export function remapExchangeHooks(
  hooks: ExchangeHooks,
  remap: GrantLoopbackOriginRemap,
): ExchangeHooks {
  const lease = hooks.stages['rate-limit-lease']
  const capture = hooks.stages['response-capture']
  if (!lease || !capture)
    throw new Error(
      'origin remap: exchange hooks bind no rate-limit-lease / response-capture stage',
    )
  let logicalWire: WireRequest | null = null
  const restore = (ctx: ExchangeCtx): boolean => {
    const staged = logicalWire
    if (!staged) return false
    logicalWire = null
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
          const physical = staged ? remap.remapWire(staged) : null
          if (staged && physical) {
            logicalWire = staged
            ctx.hop.wire = physical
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
        const remapped = restore(ctx)
        const response = ctx.response
        if (remapped && response && response.protocol !== 'ws') {
          ctx.response = { protocol: response.protocol, raw: remap.restoreResponse(response.raw) }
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
