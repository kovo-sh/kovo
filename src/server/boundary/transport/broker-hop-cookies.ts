/**
 * RFC 6265 §5.4 cookie selection of one brokered hop (pure): which session-jar and Persona Vault cookies ride `url`, in
 * longest-path-first order, and which value a name held at several paths presents. A hop sends each name once, with the
 * value a first-wins server reads from a browser's `Cookie` header: the longest path that reaches the request.
 * `broker-session-isolation.ts` re-exports the jar half.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { secureCookieRidesTo } from '../custody/lab-cookie-origin.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import {
  attachedSameSite,
  custodyCookieOfRecord,
  recordedDomainOf,
} from '../custody/session-snapshot-codec.ts'
import { orderCookiesByPathSpecificity, type PersonaCookieRecord } from '../custody/vault-bundle.ts'
import {
  cookieDomainMatchesHost,
  cookiePathMatches,
  recordedCookieAdmitsHost,
} from '../../core/http/cookie-scope.ts'

/** Where one cookie slot lives, its name aside. */
export interface CookieSlotScope {
  readonly path: string
  /** Its recorded spelling (`recordedCookieDomain`); `null`: custody never observed the cookie's own `Set-Cookie`. */
  readonly domain: string | null
}

/** Scope of one credential cookie the vault (or an isolated login) holds. */
export interface VaultCookieScope
  extends CookieSlotScope, Pick<CustodyCookie, 'sameSite' | 'partition'> {
  readonly name: string
  readonly value: string
}

/** A held cookie's scope. A `Cookie` request pair (no attribute was ever recorded) names no `Domain` of its own. */
export function vaultCookieScopeOf(record: PersonaCookieRecord): VaultCookieScope {
  const { name, value, path } = record
  const { sameSite, partition } = custodyCookieOfRecord(record)
  const domain = sameSite.kind === 'unknown' ? null : record.domain
  return { name, value, path, domain, sameSite, partition }
}

/** Every `name=value` pair of a `Cookie` header in wire order, repeated names included. */
export function cookieHeaderPairs(headerValue: string): Array<readonly [string, string]> {
  const out: Array<readonly [string, string]> = []
  for (const part of headerValue.split(';')) {
    const eq = part.indexOf('=')
    const name = eq < 0 ? '' : part.slice(0, eq).trim()
    if (name) out.push([name, part.slice(eq + 1).trim()])
  }
  return out
}

/** The vault cookies riding one hop, and the custody scope of each one whose scope the vault knows. */
export interface VaultHopCookies {
  readonly cookies: Map<string, string>
  readonly scopeByName: ReadonlyMap<string, CookieSlotScope>
}

/**
 * The vault cookies of `cookieHeader` that ride `url`. The header serves every path of the origin, most specific path
 * first, so a pair whose every custody scope path-mismatches `url` is dropped and the first remaining pair of a name
 * wins. A pair no scope holds (a flat cookie credential, a mutated value) has no known path and always rides.
 */
export function selectVaultHopCookies(
  cookieHeader: string | undefined,
  scopes: readonly Omit<VaultCookieScope, 'sameSite' | 'partition'>[],
  url: Pick<URL, 'pathname'>,
): VaultHopCookies {
  const cookies = new Map<string, string>()
  const scopeByName = new Map<string, CookieSlotScope>()
  for (const [name, value] of cookieHeaderPairs(cookieHeader ?? '')) {
    if (cookies.has(name)) continue
    const held = scopes.filter(s => s.name === name && s.value === value)
    const [riding] = orderCookiesByPathSpecificity(
      held.filter(s => cookiePathMatches(url.pathname, s.path)),
    )
    if (held.length > 0 && riding === undefined) continue
    cookies.set(name, value)
    if (riding !== undefined) scopeByName.set(name, { path: riding.path, domain: riding.domain })
  }
  return { cookies, scopeByName }
}

/** Whether cookie path `a` is more specific than `b` (RFC 6265 §5.4 step 2: the longer one, `/app/` over `/app`). */
export function moreSpecificCookiePath(a: string, b: string): boolean {
  return a.length > b.length
}

/** Merge session-jar cookies with Persona Vault cookies, tracking provenance names cleanly for H1 & H2. */
export function mergeJarAndVaultCookieMaps<
  T extends { readonly cookie: { readonly value: string } },
>(params: {
  jarCookieByName: ReadonlyMap<string, T>
  vaultCookies: ReadonlyMap<string, string>
  supersedes: (entry: T, vaultVal: string) => boolean
}): {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
} {
  const mergedCookies = new Map<string, string>()
  const jarCookieNames: string[] = []
  const vaultCookieNames: string[] = []
  for (const [name, entry] of params.jarCookieByName) {
    const vaultVal = params.vaultCookies.get(name)
    if (vaultVal === undefined || params.supersedes(entry, vaultVal)) {
      mergedCookies.set(name, entry.cookie.value)
      jarCookieNames.push(name)
    }
  }
  for (const [k, v] of params.vaultCookies) {
    const jarEntry = params.jarCookieByName.get(k)
    if (jarEntry && params.supersedes(jarEntry, v)) continue
    mergedCookies.set(k, v)
    vaultCookieNames.push(k)
  }
  return { mergedCookies, jarCookieNames, vaultCookieNames }
}

/**
 * `Secure` rule of a jarred cookie: it rides only to a potentially trustworthy origin (`https:` or plain-HTTP loopback)
 * or a plain-HTTP lab origin (`secureCookieRidesTo`, the rule lab sign-in custody follows). The ONE predicate every broker jar reader (hop selection, CSRF token binding,
 * browser mirror) shares with vault replay and browser seeding, so HTTP and browser modes attach the same cookies.
 */
export function jarCookieRidesToOrigin(
  entry: { readonly name: string; readonly secure: boolean },
  url: URL,
): boolean {
  return secureCookieRidesTo(entry, url)
}

/** A jarred cookie and the origin that issued it. */
export interface JarredCookie {
  readonly origin: string
  readonly cookie: CustodyCookie
}

/** Whether a jarred cookie's host scope admits `url`: a host-only one its exact host, on any port (RFC 6265 §8.5). */
export function jarredCookieAdmits({ cookie }: Pick<JarredCookie, 'cookie'>, url: URL): boolean {
  return recordedCookieAdmitsHost(recordedDomainOf(cookie), url.hostname)
}

/**
 * What a purge of `origin` (host `originHost`) drops: a cookie that origin issued, or a Domain cookie whose scope covers
 * the host. Issuer-scoped on purpose: a host-only cookie another port issued stays, though it rides to `origin` too.
 */
export function jarReaches(
  { origin: issuer, cookie: { scope } }: JarredCookie,
  origin: CanonicalOrigin,
  originHost: string,
): boolean {
  return (
    issuer === origin ||
    (scope.kind === 'domain' && cookieDomainMatchesHost(scope.domain, originHost))
  )
}

export const cookieExpired = ({ lifetime }: Pick<CustodyCookie, 'lifetime'>, nowMs: number) =>
  lifetime.kind === 'until' && lifetime.at <= nowMs

/**
 * Session-jar cookies eligible for `url` under the shared host/path scope (`cookie-scope.ts`) plus the
 * secure/expiry/SameSite rules, longest path first. A name held at several paths rides with its longest-path entry; at
 * equal length (host-only beside `Domain`) the jar's last write wins, since the jar keeps no creation time.
 */
export function selectEligibleJarCookies<T extends JarredCookie>(params: {
  cookies: Iterable<T> | undefined
  url: URL
  /** The hop is cross-site, or an earlier hop of its redirect chain was (a latch: a return hop stays cross-site). */
  isCrossSiteHop: boolean
  activeMethod: string
}): Map<string, T> {
  const byName = new Map<string, T>()
  const now = Date.now()
  const safeMethod = params.activeMethod === 'GET' || params.activeMethod === 'HEAD'
  for (const entry of params.cookies ?? []) {
    const { cookie } = entry
    if (!jarredCookieAdmits(entry, params.url)) continue
    if (cookieExpired(cookie, now)) continue
    if (!jarCookieRidesToOrigin(cookie, params.url)) continue
    if (!cookiePathMatches(params.url.pathname, cookie.path)) continue
    const sameSite = attachedSameSite(cookie)
    if (params.isCrossSiteHop && sameSite === 'Strict') continue
    if (params.isCrossSiteHop && sameSite === 'Lax' && !safeMethod) continue
    const held = byName.get(cookie.name)
    if (held && moreSpecificCookiePath(held.cookie.path, cookie.path)) continue
    byName.set(cookie.name, entry)
  }
  const ordered = orderCookiesByPathSpecificity(
    [...byName].map(([name, entry]) => ({ name, entry, path: entry.cookie.path })),
  )
  return new Map(ordered.map(({ name, entry }) => [name, entry]))
}
