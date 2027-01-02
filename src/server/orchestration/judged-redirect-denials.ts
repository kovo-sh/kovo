/**
 * The `302`s of a run that withheld an object from one persona while the identical request served it to another
 * (`redirectRefusalOf`), for the Tier 2 Judged case file. A row's status alone tells no refusal from any other redirect,
 * so the candidates are picked off the decoded rows and only their few exchanges are read back whole.
 *
 * Dropped, fail closed: a request the redirected persona was itself served at any point (a passing answer, or a lapsed
 * session), a row whose persona's authority over the route flipped, and a redirect to where an anonymous caller of the
 * same route is sent too (then it says "signed out", whatever that page is called) or, when one of the route's anonymous
 * redirects cannot be read, may be sent.
 */
import type { PublicPersona } from '../../domain/persona.ts'
import { headerCI } from '../core/http/header-read.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { RunWireSummary } from '../verify/leads/run-wire-rows.ts'
import {
  rowStateUniverseOf,
  sameUniverse,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import {
  isRefusingRedirectStatus,
  redirectRefusalOf,
} from '../verify/policy-corroboration/redirect-refusal.ts'
import type {
  ObservedExchangeFact,
  RedirectDenialFact,
} from '../verify/policy-corroboration/sibling-facts.ts'
import type { RunAuthority } from '../verify/policy-corroboration/state-pollution.ts'
import type { KisFact } from '../verify/replay/kernel-input-snapshot.ts'
import {
  declaredRouteReaderOf,
  flippedReaderOf,
  originOf,
  ownOperationOf,
} from './judged-wire-join.ts'

interface RedirectDenialIndexInput {
  /** The close's decoded rows, in broker record order. */
  readonly rows: readonly RunWireSummary[]
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly personas: ReadonlyMap<string, Pick<PublicPersona, 'tenantRef'>>
  readonly flips: RunAuthority['flips']
  /** One recorded exchange with its bodies, or `null` when it cannot be read. */
  readonly readExchange: (id: string) => KisFact | null
}

type PersonaRow = RunWireSummary & { readonly personaHandle: string }

/** One route's reads: what each request answered every persona, and the redirects anonymous callers got. */
interface RouteReads {
  readonly routeTemplate: string
  readonly requests: Map<
    string,
    { readonly redirected: PersonaRow[]; readonly served: PersonaRow[] }
  >
  readonly anonymous: RunWireSummary[]
}

/** Where a route sends anonymous callers; `unreadable`: one of those redirects cannot be read, so any target may be it. */
type SignedOutTargets =
  | { readonly kind: 'known'; readonly targets: ReadonlySet<string | null> }
  | { readonly kind: 'unreadable' }

/** The returned reader reads one origin's candidates back on its first lead. */
export function redirectDenialIndexOf({
  rows,
  routes,
  personas,
  flips,
  readExchange,
}: RedirectDenialIndexInput): (
  lead: Pick<StoredVerificationLead, 'origin' | 'method' | 'pathTemplate'>,
) => readonly RedirectDenialFact[] {
  const isFlipped = flippedReaderOf(flips)
  const declaredRouteOf = declaredRouteReaderOf(routes)
  const byOrigin = new Map<string, Map<string, RouteReads>>()
  for (const row of rows) {
    const { personaHandle, pathAndQuery, status, reading } = row
    if (row.method.toUpperCase() !== 'GET' || row.opId !== '' || !row.isReadOperation) continue
    const isRedirect = isRefusingRedirectStatus(status)
    // `redirectRefusalOf` judges the served answer itself, a cut one included.
    if (!isRedirect && reading !== 'served' && reading !== 'served_unread') continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin !== null && originOf(row.finalOrigin) !== origin) continue
    const route = declaredRouteOf(origin, 'GET', pathAndQuery, '')
    if (route.kind !== 'unique') continue
    const reads = byOrigin.get(origin) ?? new Map<string, RouteReads>()
    byOrigin.set(origin, reads)
    const group: RouteReads = reads.get(route.identity) ?? {
      routeTemplate: route.template,
      requests: new Map(),
      anonymous: [],
    }
    reads.set(route.identity, group)
    if (row.isAnonymous || personaHandle === null) {
      if (isRedirect) group.anonymous.push(row)
      continue
    }
    if (isFlipped(personaHandle, row)) continue
    const request = group.requests.get(pathAndQuery) ?? { redirected: [], served: [] }
    group.requests.set(pathAndQuery, request)
    request[isRedirect ? 'redirected' : 'served'].push({ ...row, personaHandle })
  }

  const observed = (row: PersonaRow): ObservedExchangeFact => ({
    persona: {
      handle: row.personaHandle,
      tenantRef: personas.get(row.personaHandle)?.tenantRef ?? null,
    },
    path: row.pathAndQuery,
    status: row.status,
    universe: rowStateUniverseOf(row.forkId),
  })
  const targetOf = (fact: KisFact): string | null =>
    URL.parse(headerCI(fact.responseHeaders, 'location') ?? '', `${fact.origin}${fact.path}`)
      ?.href ?? null
  const signedOutTargetsOf = (anonymous: RouteReads['anonymous']): SignedOutTargets => {
    const targets = new Set<string | null>()
    for (const { id } of anonymous) {
      const bounce = readExchange(id)
      if (bounce === null) return { kind: 'unreadable' }
      targets.add(targetOf(bounce))
    }
    return { kind: 'known', targets }
  }
  const denialsOf = ({ routeTemplate, requests, anonymous }: RouteReads): RedirectDenialFact[] => {
    /** Where the route sends an anonymous caller, read only once a refusal is at stake. */
    let signedOut: SignedOutTargets | null = null
    const mayBeSignedOutTarget = (fact: KisFact): boolean => {
      signedOut ??= signedOutTargetsOf(anonymous)
      return signedOut.kind === 'unreadable' || signedOut.targets.has(targetOf(fact))
    }
    return [...requests.values()].flatMap(({ redirected, served }) =>
      redirected.flatMap((row, i): RedirectDenialFact[] => {
        const { personaHandle: handle } = row
        // The first redirect of a request speaks for the persona; a serve to the persona itself speaks against it.
        if (redirected.findIndex(r => r.personaHandle === handle) !== i) return []
        if (served.length === 0 || served.some(s => s.personaHandle === handle)) return []
        const [refused, universe] = [observed(row), rowStateUniverseOf(row.forkId)]
        const peer =
          served.find(s => sameUniverse(rowStateUniverseOf(s.forkId), universe)) ?? served[0]!
        const [redirect, answer] = [readExchange(row.id), readExchange(peer.id)]
        if (redirect === null || answer === null) return []
        const refusal = redirectRefusalOf(routeTemplate, redirect, answer)
        if (refusal === null || mayBeSignedOutTarget(redirect)) return []
        const at = { method: 'GET', routeTemplate, refused, served: observed(peer) }
        return [{ kind: 'redirect_denial', ...at, ...refusal }]
      }),
    )
  }
  const read = new Map<string, readonly RedirectDenialFact[]>()
  return lead => {
    const origin = originOf(lead.origin)
    if (origin === null) return []
    let facts = read.get(origin)
    if (facts === undefined) {
      facts = [...(byOrigin.get(origin)?.values() ?? [])].flatMap(denialsOf)
      read.set(origin, facts)
    }
    const isOwn = ownOperationOf(lead)
    return facts.filter(
      ({ method, routeTemplate, refused }) =>
        !isOwn({ method, routeTemplate, opId: '', pathAndQuery: refused.path }),
    )
  }
}
