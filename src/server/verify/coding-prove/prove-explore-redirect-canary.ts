/**
 * Raw host fact for one explore exchange: its `3xx` response `Location` header, resolved against the request URL,
 * lands on an origin this round itself minted via `kovo.mint("redirectCanary")`. Exact origin equality against the
 * host-minted set only (no URL / domain wordlists), so a worker never misreads a live external-origin redirect. A `2xx`
 * document's script-driven navigation is never read statically: only the isolated Chromium witness observes it.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'

/** The recorded-exchange fields the fact reads (`ExploreRecordedExchange` satisfies it structurally). */
export interface RedirectCanaryExchangeView {
  readonly status: number
  readonly origin?: string
  readonly pathAndQuery: string
  readonly responseHeaders?: HeaderBag
}

/** The origins the round minted as `redirectCanary` (self-substituting mints: plaintext === minted origin). */
export function mintedRedirectCanaryOrigins(
  mints: Iterable<{ readonly kind: string; readonly plaintext: string }>,
): ReadonlySet<string> {
  const origins = new Set<string>()
  for (const m of mints) {
    if (m.kind !== 'redirectCanary') continue
    const url = URL.parse(m.plaintext)
    if (url) origins.add(url.origin)
  }
  return origins
}

/** The minted canary origin a `3xx` `Location` resolves to, else `undefined` (not a redirect / unparseable / other). */
export function redirectCanaryOriginOf(
  ex: RedirectCanaryExchangeView,
  canaryOrigins: ReadonlySet<string>,
): string | undefined {
  if (canaryOrigins.size === 0 || ex.status < 300 || ex.status > 399) return undefined
  const location = headerCI(ex.responseHeaders, 'location')
  if (!location) return undefined
  const base = ex.origin ? `${ex.origin}${ex.pathAndQuery}` : undefined
  const resolved = URL.parse(location, base)
  return resolved && canaryOrigins.has(resolved.origin) ? resolved.origin : undefined
}

/**
 * A `2xx` HTML document (`text/html` / `application/xhtml+xml`): the only response shape a top-level browser renders and
 * runs script in, so the only one whose script-driven redirect the live browser navigation witness can observe
 * (`prove-header-contract-settlement.ts`). Every other response is never rendered in an arm lease.
 */
export function rendersAsBrowserDocument(
  ex: Pick<RedirectCanaryExchangeView, 'status' | 'responseHeaders'>,
): boolean {
  if (ex.status < 200 || ex.status > 299) return false
  return (
    hasMediaType(ex.responseHeaders, 'text/html') ||
    hasMediaType(ex.responseHeaders, 'application/xhtml+xml')
  )
}
