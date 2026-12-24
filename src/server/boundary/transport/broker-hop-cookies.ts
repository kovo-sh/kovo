/**
 * RFC 6265 §5.4 cookie selection of one brokered hop (pure): which session-jar and Persona Vault cookies ride `url`, in
 * longest-path-first order, and which value a name held at several paths presents. A hop sends each name once, with the
 * value a first-wins server reads from a browser's `Cookie` header: the longest path that reaches the request.
 * `broker-session-isolation.ts` re-exports the jar half.
 */
import { secureCookieRidesTo } from '../custody/lab-cookie-origin.ts'
import { orderCookiesByPathSpecificity } from '../custody/vault-bundle.ts'
import {
  cookiePathMatches,
  type StoredCookieHostScope,
  storedCookieHostAdmits,
} from '../../core/http/cookie-scope.ts'

/** Path scope of one credential cookie the vault (or an isolated login) holds. */
export interface VaultCookieScope {
  readonly name: string
  readonly value: string
  readonly path: string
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

/** The vault cookies riding one hop, and the custody path of each one whose path the vault knows. */
export interface VaultHopCookies {
  readonly cookies: Map<string, string>
  readonly pathByName: ReadonlyMap<string, string>
}

/**
 * The vault cookies of `cookieHeader` that ride `url`. The header serves every path of the origin, most specific path
 * first, so a pair whose every custody scope path-mismatches `url` is dropped and the first remaining pair of a name
 * wins. A pair no scope holds (a flat cookie credential, a mutated value) has no known path and always rides.
 */
export function selectVaultHopCookies(
  cookieHeader: string | undefined,
  scopes: readonly VaultCookieScope[],
  url: URL,
): VaultHopCookies {
  const cookies = new Map<string, string>()
  const pathByName = new Map<string, string>()
  for (const [name, value] of cookieHeaderPairs(cookieHeader ?? '')) {
    if (cookies.has(name)) continue
    const held = scopes.filter(s => s.name === name && s.value === value)
    const [riding] = orderCookiesByPathSpecificity(
      held.filter(s => cookiePathMatches(url.pathname, s.path)),
    )
    if (held.length > 0 && riding === undefined) continue
    cookies.set(name, value)
    if (riding !== undefined) pathByName.set(name, riding.path)
  }
  return { cookies, pathByName }
}

/** Whether cookie path `a` is more specific than `b` (a trailing `/` adds no specificity). */
export function moreSpecificCookiePath(a: string, b: string): boolean {
  const length = (path: string) => (path.endsWith('/') ? path.length - 1 : path.length)
  return length(a) > length(b)
}

/** Merge session-jar cookies with Persona Vault cookies, tracking provenance names cleanly for H1 & H2. */
export function mergeJarAndVaultCookieMaps<T extends { value: string }>(params: {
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
      mergedCookies.set(name, entry.value)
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

/**
 * Session-jar cookies eligible for `url` under the shared host/path scope (`cookie-scope.ts`) plus the
 * secure/expiry/SameSite rules, longest path first. A name held at several paths rides with its longest-path entry; at
 * equal length (host-only beside `Domain`) the jar's last write wins, since the jar keeps no creation time.
 */
export function selectEligibleJarCookies<
  T extends StoredCookieHostScope & {
    name: string
    expiresAt?: number
    secure: boolean
    path: string
    sameSite?: string | null
  },
>(params: {
  cookies: Iterable<T> | undefined
  url: URL
  isCrossOriginHop: boolean
  activeMethod: string
}): Map<string, T> {
  const byName = new Map<string, T>()
  const now = Date.now()
  const safeMethod = params.activeMethod === 'GET' || params.activeMethod === 'HEAD'
  for (const entry of params.cookies ?? []) {
    if (!storedCookieHostAdmits(entry, params.url)) continue
    if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
    if (!jarCookieRidesToOrigin(entry, params.url)) continue
    if (!cookiePathMatches(params.url.pathname, entry.path)) continue
    const sameSite = entry.sameSite?.toLowerCase()
    if (params.isCrossOriginHop && sameSite === 'strict') continue
    if (params.isCrossOriginHop && sameSite === 'lax' && !safeMethod) continue
    const held = byName.get(entry.name)
    if (held && moreSpecificCookiePath(held.path, entry.path)) continue
    byName.set(entry.name, entry)
  }
  return new Map(orderCookiesByPathSpecificity([...byName.values()]).map(e => [e.name, e]))
}
