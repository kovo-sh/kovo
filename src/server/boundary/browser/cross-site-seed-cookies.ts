/**
 * Mode 2 cookie seeding (`layer: boundary`): which of a persona's OWN issued cookies a cross-site page of
 * `cross-site-browser-session.ts` starts with, and under which attributes.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { schemefulSite } from '../../public-suffix.ts'
import { custodyCookieOfRecord } from '../custody/session-snapshot-codec.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { parseCookieHeaderPairs } from '../transport/broker-jar.ts'
import { filterCookiesForOrigin, pageCookieOf } from './browser-session-hydration.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'

export type CrossSiteCookieDropReason = 'samesite_none_without_secure' | 'partitioned' | 'expired'

/** A Mode 2 seed: unpartitioned, or in the partition Chromium uses while the target itself is the top-level document. */
type CrossSiteSeed = BrowserSeedCookie & {
  /**
   * Playwright's spelling of the CHIPS key's ancestor bit. Always set beside `partitionKey`: Playwright defaults it to
   * `true`, a partition no top-level request to the target ever reads.
   */
  readonly _crHasCrossSiteAncestor?: false
}

export interface CrossSiteCookieSeed {
  readonly seeds: readonly CrossSiteSeed[]
  readonly dropped: readonly { readonly name: string; readonly reason: CrossSiteCookieDropReason }[]
}

/**
 * Strict Mode 2 seeding of the persona's cookies for `target`: domain / path scope only (whether a `Secure` /
 * `SameSite` cookie rides a cross-site request is Chromium's own send-time decision); `HttpOnly` preserved; an omitted
 * `SameSite` becomes explicit `Lax` (Chromium's default, never `None`); an invalid `SameSite=None` without `Secure` is
 * dropped (fail closed).
 *
 * A `Partitioned` (CHIPS) cookie is seeded under the target's OWN top-level site, so Chromium attaches it to a cross-site
 * navigation or form POST that lands on the target, never to a subresource or frame of the cross-site page. One a browser
 * reported keyed to another site, or one without `Secure` (Chromium refuses it), is dropped.
 */
export function crossSiteSeedCookies(
  cookies: readonly BrowserSeedCookie[],
  target: URL,
): CrossSiteCookieSeed {
  const seeds: CrossSiteSeed[] = []
  const site = schemefulSite(target)
  const targetOrigin = requireCanonicalOrigin(target.origin)
  const dropped: { name: string; reason: CrossSiteCookieDropReason }[] = []
  for (const cookie of filterCookiesForOrigin(cookies, `https://${target.host}`)) {
    const { partition } = custodyCookieOfRecord(cookie)
    const foreign = partition.kind === 'keyed' && partition.topLevelSite !== site
    if (foreign || (partition.kind !== 'none' && cookie.secure !== true)) {
      dropped.push({ name: cookie.name, reason: 'partitioned' })
      continue
    }
    if (cookie.sameSite === 'None' && cookie.secure !== true) {
      dropped.push({ name: cookie.name, reason: 'samesite_none_without_secure' })
      continue
    }
    const seed = pageCookieOf(custodyCookieOfRecord(cookie), targetOrigin)
    if (seed === null) dropped.push({ name: cookie.name, reason: 'expired' })
    else if (partition.kind === 'none') seeds.push(seed)
    else seeds.push({ ...seed, partitionKey: site, _crHasCrossSiteAncestor: false })
  }
  return { seeds, dropped }
}

type PersonaCredential = Pick<
  ResolvedPersona,
  'session' | 'authKind' | 'secret' | 'originAllowlist'
>

/**
 * The browser cookies `persona` holds for `target`: its issued session-bundle cookies (recorded attributes kept), else,
 * for a static cookie-file persona whose `originAllowlist` admits the target origin (the broker's own gate), its
 * operator `Cookie` pairs as host-only cookies on the target host (no attribute is invented).
 */
export function personaCrossSiteCookies(
  persona: PersonaCredential | undefined,
  target: URL,
): readonly BrowserSeedCookie[] {
  if (!persona) return []
  const issued = persona.session?.bundle?.cookies ?? []
  if (issued.length > 0 || persona.authKind !== 'cookie') return issued
  if (!persona.originAllowlist.includes(target.origin)) return []
  return [...parseCookieHeaderPairs(persona.secret)].map(([name, value]) => ({
    name,
    value,
    domain: target.hostname,
    path: '/',
  }))
}

/** `unavailable` reason when strict seeding left nothing (cookie names are not secret; values never leave). */
export function nothingSeedable(prefix: string, dropped: CrossSiteCookieSeed['dropped']): string {
  return dropped.length === 0
    ? prefix
    : `${prefix}: ${dropped.map(d => `${d.name}(${d.reason})`).join(', ')}`
}
