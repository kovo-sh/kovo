/** Answered hops for route-ledger tests, always built through the REAL tap projection (`routeHopOf`: lane + scrub). */
import assert from 'node:assert/strict'
import type {
  ExploreScriptExchange,
  RuntimeHttpRequest,
  RuntimeRoundCaller,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  ANONYMOUS_PERSONA,
  canonicalPersonaId,
} from '../../src/server/core/auth/unauthenticated-persona.ts'
import type { RequestAuthCarrier } from '../../src/server/core/coverage/surface-ledger-types.ts'
import { anonymousCarriersOf } from '../../src/server/engine/coding-swarm/prove-probed-input.ts'
import type { ServedIdParamsOf } from '../../src/server/engine/coding-swarm/served-id-params.ts'
import { type RouteHop, routeHopOf } from '../../src/server/engine/coding-swarm/swarm-hop-tap.ts'

export const rootCaller = (workerId = 'root'): RuntimeRoundCaller => ({
  kind: 'root_agent',
  workerId,
  refusedWrites: { refusedWrite: () => {} },
})

export interface HopSpec {
  readonly url: string
  readonly persona: string
  readonly status: number
  readonly exchangeId: string
  readonly method?: string
  readonly workerId?: string
  /** `0` = explore round. */
  readonly round?: 0 | 1 | 2
  /** The host-stamped route (default: the URL's own pathname, i.e. nothing was substituted). */
  readonly wireRoute?: string | null
  /** The answer's `Location` header (default: none). */
  readonly location?: string
  /** The answer's `Set-Cookie` header (default: none). */
  readonly setCookie?: string
  /** The answer's `Allow` header (default: none). */
  readonly allow?: string
  /** The HTML page it answered with (default: no body). */
  readonly html?: string
  /** The JSON document it answered with (default: no body). */
  readonly json?: unknown
  /** Further answer headers (default: none). */
  readonly answerHeaders?: Readonly<Record<string, string>>
  /** The URL that answered after a followed redirect (default: `url`). */
  readonly landedUrl?: string
  readonly req?: Partial<RuntimeHttpRequest>
  /** `false`: a `broker.send` hop (floor, direct send), not a prove-host one (default: `true`). */
  readonly proveHop?: boolean
  /** The fact log's stamped operation key (default: none recorded). */
  readonly operationKey?: string
  /** The run's served-id parameter reader (default: no parameter carried a served id). */
  readonly servedIdParamsOf?: ServedIdParamsOf
  /** What the broker recorded as signing it in (default: no record). */
  readonly requestAuth?: RequestAuthCarrier
}

/** One prove-host hop as the seam send taps it (`null`: host-internal or unscrubbable). */
export function tapHop(h: HopSpec, bump: (name: string) => void = () => {}): RouteHop | null {
  const wireRoute = h.wireRoute === undefined ? new URL(h.url).pathname : h.wireRoute
  const req: RuntimeHttpRequest = {
    method: h.method ?? 'GET',
    url: h.url,
    round: { kind: 'no_round', reason: 'test' },
    caller: rootCaller(h.workerId),
    routeStamp: { round: h.round ?? 1, wireRoute },
    ...h.req,
  }
  const { persona, status, exchangeId } = h
  return routeHopOf(
    {
      persona,
      req,
      proveHop: h.proveHop ?? true,
      status,
      responseHeaders: {
        ...(h.location === undefined ? {} : { location: h.location }),
        ...(h.setCookie === undefined ? {} : { 'set-cookie': h.setCookie }),
        ...(h.allow === undefined ? {} : { Allow: h.allow }),
        ...(h.html === undefined ? {} : { 'content-type': 'text/html; charset=utf-8' }),
        ...(h.json === undefined ? {} : { 'content-type': 'application/json' }),
        ...h.answerHeaders,
      },
      pageUrl: h.landedUrl ?? h.url,
      responseBody: h.html ?? (h.json === undefined ? '' : JSON.stringify(h.json)),
      exchangeId,
      requestAuth: h.requestAuth ?? 'unattested',
      // As the seam send reads it, off the headers the spec sends (default: none, a bare request).
      anonymousCarriers:
        canonicalPersonaId(persona) === ANONYMOUS_PERSONA
          ? anonymousCarriersOf({ requestHeaders: { ...req.headers } })
          : null,
      operationKeyOf: () => h.operationKey ?? null,
      servedIdParamsOf: h.servedIdParamsOf ?? (() => []),
    },
    bump,
  )
}

/** {@link tapHop} for a hop that must reach the ledger. */
export function tappedHop(h: HopSpec): RouteHop {
  const hop = tapHop(h)
  assert.ok(hop, `${h.url} was not tapped`)
  return hop
}

/**
 * Tap each exchange of an explore round before its fold, as the seam send does: an untapped exchange attests no universe, so
 * no differential rests on it. Returns `exchanges`.
 */
export function tapExchanges<T extends readonly ExploreScriptExchange[]>(
  ledger: { recordHop(hop: RouteHop): void },
  target: string,
  exchanges: T,
): T {
  for (const { exchangeId, persona, method, path, status } of exchanges) {
    const url = new URL(path, target).href
    const hop = tapHop({ url, method, persona, status, exchangeId, round: 0 })
    if (hop !== null) ledger.recordHop(hop)
  }
  return exchanges
}
