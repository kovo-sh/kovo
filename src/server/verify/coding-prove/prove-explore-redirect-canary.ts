/**
 * Raw host fact for one explore exchange: its `3xx` response `Location` header, resolved against the request URL,
 * lands on an origin this round itself minted via `kovo.mint("redirectCanary")`. Exact origin equality against the
 * host-minted set only (no URL / domain wordlists), so a worker never misreads a live external-origin redirect.
 */

/** The recorded-exchange fields the fact reads (`ExploreRecordedExchange` satisfies it structurally). */
export interface RedirectCanaryExchangeView {
  readonly status: number
  readonly origin?: string
  readonly pathAndQuery: string
  readonly responseHeaders?: Readonly<Record<string, string>>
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

function locationHeaderOf(
  headers: Readonly<Record<string, string>> | undefined,
): string | undefined {
  if (!headers) return undefined
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() === 'location') return value
  }
  return undefined
}

/** The minted canary origin a `3xx` `Location` resolves to, else `undefined` (not a redirect / unparseable / other). */
export function redirectCanaryOriginOf(
  ex: RedirectCanaryExchangeView,
  canaryOrigins: ReadonlySet<string>,
): string | undefined {
  if (canaryOrigins.size === 0 || ex.status < 300 || ex.status > 399) return undefined
  const location = locationHeaderOf(ex.responseHeaders)?.trim()
  if (!location) return undefined
  const base = ex.origin ? `${ex.origin}${ex.pathAndQuery}` : undefined
  const resolved = URL.parse(location, base)
  return resolved && canaryOrigins.has(resolved.origin) ? resolved.origin : undefined
}
