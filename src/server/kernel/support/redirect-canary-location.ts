/**
 * Open-redirect `Location` carrier vs the host-minted canary (pure, sync, fail-closed, import-free leaf of the
 * `header_contract` oracle).
 *
 * A browser acts on the single raw `Location`, so both views must agree: the sealed codec leaf (trimmed) and the raw
 * header value (the URL parser strips only C0 controls and space, unlike `trim()`). Absent, repeated or truncated
 * fails closed.
 *
 * A variant reaches the canary when every view resolves (against the variant URL, like a browser) to the canary origin,
 * OR, for a scheme-relative carrier (`//canary-host/...`), to the canary HOST under the target's inherited scheme AND
 * re-resolving that same text against a base carrying the canary's scheme gives exactly the canary origin. The canary
 * is a host-minted host unrelated to the target, so the browser lands on it either way. An absolute Location naming
 * another scheme (or port) for the canary host, a relative / same-origin path, or another host still never reaches it.
 *
 * A benign control is judged broader: any view landing on the canary host at all (any http(s) scheme) reaches it.
 */

/** A redirect's `Location` views: sealed codec leaves (`null` = truncated seal), raw header values, resolution base. */
export interface LocationCarrier {
  readonly sealed: readonly string[] | null
  readonly raw: readonly string[]
  /** The exchange URL (normalized origin + path) a browser resolves the Location against; `null` = unreadable. */
  readonly base: string | null
}

const isHttpUrl = (u: URL | null): u is URL => u?.protocol === 'http:' || u?.protocol === 'https:'

const originOf = (u: URL | null): string | null => (isHttpUrl(u) ? u.origin.toLowerCase() : null)

function viewReachesCanary(loc: string, base: string, canary: URL): boolean {
  const u = URL.parse(loc, base)
  if (!isHttpUrl(u)) return false
  if (originOf(u) === canary.origin) return true
  if (u.host.toLowerCase() !== canary.host) return false
  const rebased = URL.parse(base)
  if (!isHttpUrl(rebased)) return false
  rebased.protocol = canary.protocol
  return originOf(URL.parse(loc, rebased.href)) === canary.origin
}

/** Every `Location` view of the variant resolves to the canary origin (scheme-relative carriers: see module doc). */
export function redirectReachesCanary(loc: LocationCarrier, canaryOrigin: string): boolean {
  const canary = URL.parse(canaryOrigin),
    sealed = loc.sealed?.length === 1 ? loc.sealed[0]!.trim() : ''
  if (!isHttpUrl(canary) || !loc.base || !sealed || loc.raw.length !== 1) return false
  return [sealed, loc.raw[0]!].every(v => viewReachesCanary(v, loc.base!, canary))
}

/** Any sealed or raw `Location` value of the control lands on the canary host under any http(s) scheme. */
export function redirectLandsOnCanaryHost(loc: LocationCarrier, canaryOrigin: string): boolean {
  const canary = URL.parse(canaryOrigin)
  if (!isHttpUrl(canary) || !loc.base) return true
  return [...(loc.sealed ?? []).map(v => v.trim()), ...loc.raw].some(v => {
    const u = URL.parse(v, loc.base!)
    return isHttpUrl(u) && u.hostname.toLowerCase() === canary.hostname
  })
}
