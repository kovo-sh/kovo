/**
 * Where the host looks for the cookies an app gives somebody without an account (`layer: verify`), for the guest read of
 * `public-page-twins.ts`. Each page comes from the wire: the start page, the page the probe names as its `Referer`, every
 * page that handed this run a cookie while signed out, and what the run's sign-ins passed before they were sent.
 */
import {
  type GuestEntryPage,
  reachesHost,
  staticPageUrlOf,
  type StoredCookie,
  storedCookiesOf,
} from '../../../core/http/guest-entry-page.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import { isUnauthenticatedPersonaId } from '../../../core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import { registrableDomain } from '../../../public-suffix.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { factHostPersonaOf } from '../prove-host-persona-attribution.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'

/** One page to open signed out, and whether a cookie of it is known to reach the probed host. */
export interface GuestEntry {
  readonly url: string
  readonly isKnownToReach: boolean
  /**
   * The cookies its refusals gave, when it was only ever seen to refuse: a visitor who holds them all learns nothing by
   * being refused once more. Null: it served a visitor, or nobody has seen it.
   */
  readonly refusalCookies: readonly string[] | null
}

/** A page seen on this run's wire, and the cookies it gave beside a refusal (null: it served the visitor). */
interface SeenPage extends GuestEntryPage {
  readonly refusalCookies?: readonly string[] | null
}

const isSignedIn = (fact: Readonly<HostExchangeFact>): boolean =>
  !isUnauthenticatedPersonaId(fact.actor) ||
  factHostPersonaOf(fact) !== null ||
  (fact.wireAuthCustody?.hostPersonaBinding.kind ?? 'unbound') !== 'unbound'

/**
 * The static pages that gave this run a cookie while it was signed out: the request carried nothing but cookies that
 * earlier signed-out answers had handed it, and its answer shows no secret. A cookie that later rode a signed-in request
 * is no guest's: the page that hands it out is a sign-in of its own. The probed page counts at any address, since the host
 * asks for it signed out anyway: an app may refuse a first visit and open to the cookie it gave there.
 */
function seenGuestPages(core: ProveHostCore, probe: RecordedProveExchange): SeenPage[] {
  const facts = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
  const rodeSignedIn = (fact: Readonly<HostExchangeFact>): boolean =>
    fact.exchangeId === probe.exchangeId || isSignedIn(fact)
  const signedInValues = new Set(
    facts
      .filter(rodeSignedIn)
      .flatMap(fact => fact.wireAuthCustody?.wireCredentialAtoms ?? [])
      .map(atom => atom.valueHmac),
  )
  const guestValues = new Set<string>()
  const pages: SeenPage[] = []
  for (const fact of facts) {
    const custody = fact.wireAuthCustody
    if (custody === undefined || rodeSignedIn(fact)) continue
    if (!custody.wireCredentialAtoms.every(atom => guestValues.has(atom.valueHmac))) continue
    const given = custody.setCookieTransitions.flatMap(t =>
      t.kind === 'minted' && !signedInValues.has(t.valueHmac) ? [t.valueHmac] : [],
    )
    for (const value of given) guestValues.add(value)
    const url = URL.parse(fact.pathAndQuery, fact.origin)
    if (given.length === 0 || url === null) continue
    const isProbed = fact.origin === probe.origin && fact.pathAndQuery === probe.pathAndQuery
    const page = isProbed ? url.href : url.search === '' ? staticPageUrlOf(url) : null
    if (page === null || fact.method.toUpperCase() !== 'GET') continue
    if ((fact.secretMatches ?? []).length > 0) continue
    // A line cut short may have lost its `Domain`: how far that cookie reaches is not known.
    const isCut = fact.responseSetCookieHeaderTruncated === true
    const answeredAt = fact.endedAt ?? fact.timestampMs ?? 0
    const stored: readonly StoredCookie[] = storedCookiesOf(fact.responseHeaders, url, answeredAt)
    pages.push({
      url: page,
      cookieDomains: isCut ? null : stored.map(c => c.domain),
      refusalCookies: isCut || (fact.status ?? 0) < 400 ? null : stored.map(c => c.name),
    })
  }
  return pages
}

/** Whether some cookie of `from` could be sent to `to`: one host, or two under one registrable domain. */
function couldShareCookies(from: string, to: string): boolean {
  const site = registrableDomain(from)
  return from === to || (site !== null && site === registrableDomain(to))
}

/** The pages to open signed out before `probe`'s page is asked for, the start page first, each one once. */
export function guestEntriesOf(
  core: ProveHostCore,
  probe: RecordedProveExchange,
): readonly GuestEntry[] {
  const { hostname } = new URL(probe.origin)
  const referer = URL.parse(headerCI(probe.requestHeaders, 'referer'), probe.origin)
  const refererPage = referer === null ? null : staticPageUrlOf(referer)
  const pages: readonly SeenPage[] = [
    { url: `${probe.origin}/`, cookieDomains: null },
    ...(refererPage === null ? [] : [{ url: refererPage, cookieDomains: null }]),
    ...seenGuestPages(core, probe),
    ...core.guestEntryPages(),
  ]
  const entries = new Map<string, GuestEntry>()
  for (const { url, cookieDomains, refusalCookies = null } of pages) {
    const at = new URL(url)
    if (!core.allowedOrigins.has(at.origin)) continue
    const isKnownToReach =
      at.origin === probe.origin || (cookieDomains !== null && reachesHost(cookieDomains, hostname))
    if (!isKnownToReach && (cookieDomains !== null || !couldShareCookies(at.hostname, hostname)))
      continue
    // A later sighting may tell what an earlier one left open.
    const earlier = entries.get(url)
    const known = isKnownToReach || earlier?.isKnownToReach === true
    const gave = earlier === undefined ? [] : earlier.refusalCookies
    entries.set(url, {
      ...{ url, isKnownToReach: known },
      refusalCookies:
        gave === null || refusalCookies === null ? null : [...gave, ...refusalCookies],
    })
  }
  return [...entries.values()]
}
