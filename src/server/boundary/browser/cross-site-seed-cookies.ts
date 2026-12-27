/**
 * Mode 2 cookie seeding (`layer: boundary`): which of a persona's OWN issued cookies a cross-site page of
 * `cross-site-browser-session.ts` starts with, and under which attributes.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { schemefulSite } from '../../public-suffix.ts'
import { assertNever } from '../../run-status.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import { attachedSameSite } from '../custody/session-snapshot-codec.ts'
import type { Grant, RequestBroker } from '../transport/broker.ts'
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
  cookies: readonly CustodyCookie[],
  target: URL,
): CrossSiteCookieSeed {
  const seeds: CrossSiteSeed[] = []
  const site = schemefulSite(target)
  const targetOrigin = requireCanonicalOrigin(target.origin)
  const dropped: { name: string; reason: CrossSiteCookieDropReason }[] = []
  for (const cookie of filterCookiesForOrigin(cookies, `https://${target.host}`)) {
    const { partition } = cookie
    const foreign = partition.kind === 'keyed' && partition.topLevelSite !== site
    if (foreign || (partition.kind !== 'none' && !cookie.secure)) {
      dropped.push({ name: cookie.name, reason: 'partitioned' })
      continue
    }
    if (attachedSameSite(cookie) === 'None' && !cookie.secure) {
      dropped.push({ name: cookie.name, reason: 'samesite_none_without_secure' })
      continue
    }
    const seed = pageCookieOf(cookie, targetOrigin)
    if (seed === null) dropped.push({ name: cookie.name, reason: 'expired' })
    else if (partition.kind === 'none') seeds.push(seed)
    else seeds.push({ ...seed, partitionKey: site, _crHasCrossSiteAncestor: false })
  }
  return { seeds, dropped }
}

/**
 * The session jar whose rotations and clears a cross-site page's cookies carry: the round's own (keyed under the broker
 * assignment its hops ride), or, for a round with no broker custody, the persona's run-scoped baseline jar.
 */
export type CrossSiteCookieSource =
  | { readonly kind: 'round_jar'; readonly session: string; readonly assignmentId: string }
  | { readonly kind: 'persona_baseline' }

/** The broker custody every cross-site page reads its cookies from. */
export type CrossSiteCookieBroker = Pick<RequestBroker, 'effectiveCrossSiteCookies'>

/** The cookies `persona` holds for `target` right now, on the copy of the target its page reaches. */
export function personaCrossSiteCookies(
  broker: CrossSiteCookieBroker,
  page: {
    readonly persona: string
    readonly source: CrossSiteCookieSource
    readonly universe: LoginUniverse
  },
  target: URL,
  grant: Grant,
): readonly CustodyCookie[] {
  const { persona, source, universe } = page
  const dial = universe.kind === 'fork' ? { forkDial: universe.dial } : {}
  switch (source.kind) {
    case 'round_jar': {
      const { session, assignmentId } = source
      const scope = { persona, session, assignmentId, ...dial }
      return broker.effectiveCrossSiteCookies(scope, target, grant)
    }
    case 'persona_baseline':
      return broker.effectiveCrossSiteCookies({ persona, ...dial }, target, grant)
    default:
      return assertNever(source, 'CrossSiteCookieSource')
  }
}

/** `unavailable` reason when strict seeding left nothing (cookie names are not secret; values never leave). */
export function nothingSeedable(prefix: string, dropped: CrossSiteCookieSeed['dropped']): string {
  return dropped.length === 0
    ? prefix
    : `${prefix}: ${dropped.map(d => `${d.name}(${d.reason})`).join(', ')}`
}
