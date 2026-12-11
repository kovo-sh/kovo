/**
 * CSRF custody layer of the broker session jar: RFC-6265 cookie matching, per-worker CSRF sub-map handles,
 * `(origin, pathPrefix)` keyed token lookup, and the session-pair stamp that binds a synchronizer token to the jar
 * cookies it was harvested under (so a token is never replayed beside a session cookie that rotated after it).
 *
 * Split out of `broker-jar.ts`; `BrokerJarBase` is the only stateful caller.
 */
import { createHash } from 'node:crypto'
import type { JarCookieEntry, SessionJar, StoredCsrfToken } from './broker-jar.ts'

export function cookiePathMatches(requestPath: string, cookiePath: string): boolean {
  if (cookiePath === '/') return true
  if (requestPath === cookiePath) return true
  const prefix = cookiePath.endsWith('/') ? cookiePath : `${cookiePath}/`
  return requestPath.startsWith(prefix)
}

/** RFC-6265 domain-match: host-only cookies require an exact issuing origin; Domain cookies match subdomains. */
export function cookieDomainMatches(entry: JarCookieEntry, url: URL): boolean {
  if (entry.hostOnly) return entry.origin === url.origin
  const host = url.hostname.toLowerCase()
  return host === entry.domain || host.endsWith(`.${entry.domain}`)
}

/**
 * Session half of a CSRF pair: digest of every live jar cookie that domain-matches `url` (path-independent, so a token
 * keyed at `/app` and a submit to `/app/items` compare the same session). Equal stamps = the token was harvested under
 * exactly the cookies the jar would replay now; a rotated session cookie changes the stamp.
 */
export function jarSessionPairStamp(
  cookies: ReadonlyMap<string, JarCookieEntry>,
  url: URL,
  now = Date.now(),
): string {
  const lines: string[] = []
  for (const c of cookies.values()) {
    if (!cookieDomainMatches(c, url)) continue
    if (c.expiresAt !== undefined && c.expiresAt <= now) continue
    lines.push(`${c.key}\0${c.value}`)
  }
  return createHash('sha256').update(lines.sort().join('\n')).digest('hex')
}

/** Origin URL of a CSRF map key (`origin\0pathPrefix[\0form_field]`), or `null` when the key is not origin-shaped. */
export function csrfKeyOriginUrl(mapKey: string): URL | null {
  const origin = mapKey.split('\0', 1)[0] ?? ''
  return URL.canParse(origin) ? new URL(origin) : null
}

/** Stamp `token` with the session pair of `cookies` for its map key's origin (unstamped when the key has no origin). */
export function stampCsrfPair(
  cookies: ReadonlyMap<string, JarCookieEntry>,
  mapKey: string,
  token: StoredCsrfToken,
): void {
  const url = csrfKeyOriginUrl(mapKey)
  if (url) token.pairStamp = jarSessionPairStamp(cookies, url)
  else delete token.pairStamp
}

/**
 * Re-stamp every token `jar`'s own CSRF map gained after `sinceGeneration`: one response capture interleaves Set-Cookie
 * and CSRF writes (a CSRF cookie can land before the session cookie of the same response), so the pair is settled once
 * the whole capture has landed.
 */
export function restampCsrfPairsSince(jar: SessionJar, sinceGeneration: number): void {
  for (const [key, token] of jar.csrfTokens)
    if ((token.generation ?? 0) > sinceGeneration) stampCsrfPair(jar.cookies, key, token)
}

/**
 * One worker's handle on a run-scoped baseline jar: cookies, secret slots and identity are the shared jar's; CSRF
 * writes land in the worker's own sub-map (created on first use) and freshness fields write through to the shared jar.
 */
export function workerCsrfHandle(base: SessionJar, worker: string): SessionJar {
  const workers = base.csrfWorkers
  if (!workers) return base
  const own = workers.get(worker) ?? new Map<string, StoredCsrfToken>()
  workers.set(worker, own)
  const handle: SessionJar = Object.create(base, {
    csrfTokens: { value: own, enumerable: true },
    csrfWorker: { value: worker, enumerable: true },
    lastUsedAt: { get: () => base.lastUsedAt, set: (v: number) => void (base.lastUsedAt = v) },
    scopeRevision: {
      get: () => base.scopeRevision,
      set: (v: number) => void (base.scopeRevision = v),
    },
    vaultRefreshedAt: {
      get: () => base.vaultRefreshedAt,
      set: (v: number) => void (base.vaultRefreshedAt = v),
    },
  })
  return handle
}

/** Secret-slot key of a CSRF map key: per-worker sub-map tokens get worker-scoped slots. */
export function csrfSlotKey(worker: string | null, mapKey: string): string {
  return worker === null ? mapKey : `${worker}\0${mapKey}`
}

/** Every CSRF map of a (shared) jar with its worker: the jar's own map, then each worker sub-map. */
export function csrfMapsOf(jar: SessionJar): Array<[string | null, Map<string, StoredCsrfToken>]> {
  return [[jar.csrfWorker, jar.csrfTokens], ...(jar.csrfWorkers?.entries() ?? [])]
}

/** True when any CSRF map of `jar` (every worker sub-map included) holds a token for `origin`. */
export function jarHoldsOriginCsrf(jar: SessionJar, origin: string): boolean {
  return csrfMapsOf(jar).some(([, map]) => [...map.keys()].some(k => k.startsWith(`${origin}\0`)))
}

/** Path prefixes used to key CSRF tokens by `(origin, pathPrefix)` with origin fallback. */
function csrfPathPrefixes(pathname: string): string[] {
  const out: string[] = []
  let cursor = pathname || '/'
  for (;;) {
    out.push(cursor)
    if (cursor === '/' || cursor === '') break
    const idx = cursor.lastIndexOf('/')
    cursor = idx <= 0 ? '/' : cursor.slice(0, idx)
  }
  return out
}

export const newerCsrf = (a: StoredCsrfToken | undefined, b: StoredCsrfToken): boolean =>
  !a || (b.generation ?? 0) > (a.generation ?? 0)

/**
 * CSRF custody slot of a jar token: `header` carriers (cookie / `<meta>` / response header / JSON) vs the hidden
 * `<input>` `form_field` a urlencoded submit echoes, so a `<meta>` token never shadows the form field's name or value.
 */
export type CsrfCustody = 'header' | 'form_field'
const FORM_FIELD_CUSTODY_SUFFIX = '\0form_field'

/** Map key of an `(origin, pathPrefix)` CSRF key in `custody` (header keys stay the bare `origin\0path`). */
export function csrfCustodyKey(mapKey: string, custody: CsrfCustody): string {
  return custody === 'header' ? mapKey : `${mapKey}${FORM_FIELD_CUSTODY_SUFFIX}`
}

const inCsrfCustody = (key: string, custody: CsrfCustody): boolean =>
  key.endsWith(FORM_FIELD_CUSTODY_SUFFIX) === (custody === 'form_field')

/**
 * Newest accepted `(origin, pathPrefix)` token across `maps` (longest prefix first), else the newest accepted
 * same-origin token.
 */
function newestCsrfToken(
  maps: readonly Map<string, StoredCsrfToken>[],
  url: URL,
  custody: CsrfCustody,
  accept: (token: StoredCsrfToken) => boolean,
): StoredCsrfToken | undefined {
  for (const prefix of csrfPathPrefixes(url.pathname)) {
    let hit: StoredCsrfToken | undefined
    for (const map of maps) {
      const token = map.get(csrfCustodyKey(`${url.origin}\0${prefix}`, custody))
      if (token && accept(token) && newerCsrf(hit, token)) hit = token
    }
    if (hit) return hit
  }
  let latest: StoredCsrfToken | undefined
  for (const map of maps)
    for (const [key, token] of map.entries())
      if (
        key.startsWith(`${url.origin}\0`) &&
        inCsrfCustody(key, custody) &&
        accept(token) &&
        newerCsrf(latest, token)
      )
        latest = token
  return latest
}

/**
 * CSRF token for `url` in `custody`. A token paired with the jar's CURRENT session cookies wins first (own map, then a
 * run-scoped jar's freshest sibling-worker token), so a session cookie rotated by another worker never rides beside
 * this worker's stale token; with no paired token, own-map-first then sibling (Phase-0 harvests serve later workers).
 */
export function lookupCsrfCustody(
  jar: SessionJar,
  url: URL,
  custody: CsrfCustody,
): StoredCsrfToken | undefined {
  const own = [jar.csrfTokens]
  const siblings = jar.csrfWorkers
    ? [...jar.csrfWorkers].filter(([w]) => w !== jar.csrfWorker).map(([, m]) => m)
    : []
  const stamp = jarSessionPairStamp(jar.cookies, url)
  const paired = (t: StoredCsrfToken): boolean => t.pairStamp === stamp
  const any = (): boolean => true
  return (
    newestCsrfToken(own, url, custody, paired) ??
    newestCsrfToken(siblings, url, custody, paired) ??
    newestCsrfToken(own, url, custody, any) ??
    newestCsrfToken(siblings, url, custody, any)
  )
}

/**
 * Per map key, the token a read-only clone of `source` seeds: the newest token paired with `source`'s current cookies
 * (the cookies the clone copies), else the newest token; returned oldest-first so the clone keeps LRU order.
 */
export function cloneSeedCsrfTokens(
  source: SessionJar,
): Array<[string, { worker: string | null; token: StoredCsrfToken }]> {
  const stamps = new Map<string, string | null>()
  const stampOf = (key: string): string | null => {
    if (!stamps.has(key)) {
      const url = csrfKeyOriginUrl(key)
      stamps.set(key, url ? jarSessionPairStamp(source.cookies, url) : null)
    }
    return stamps.get(key) ?? null
  }
  const newest = new Map<string, { worker: string | null; token: StoredCsrfToken }>()
  for (const [worker, map] of csrfMapsOf(source))
    for (const [k, token] of map.entries()) {
      const prev = newest.get(k)?.token
      const paired = token.pairStamp !== undefined && token.pairStamp === stampOf(k)
      const prevPaired = prev?.pairStamp !== undefined && prev.pairStamp === stampOf(k)
      if (paired === prevPaired ? newerCsrf(prev, token) : paired) newest.set(k, { worker, token })
    }
  return [...newest].sort(([, a], [, b]) => (a.token.generation ?? 0) - (b.token.generation ?? 0))
}
