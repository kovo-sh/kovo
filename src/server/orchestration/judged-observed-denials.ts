/**
 * Host-attested observed denials for the Tier 2 Judged case file: raw broker wire facts, never a model claim.
 *
 * From the run's recorded `broker_exchanges` (`listRunBrokerOriginRows`), every host-credentialed exchange is joined to
 * exactly one of the run's routes (`session.routes`, same origin + method, `matchesTemplate`; among several matching
 * templates the one with the most literal segments wins, as in any router; a path matching none, or tied between
 * equally literal DIFFERENT routes, is dropped, fail closed; two spellings of one route, `{param}` and `:id`, are one
 * route: `routeIdentityOf`). Per `(origin, method, routeTemplate)` and per refused persona,
 * EVERY distinct 401/403/404 exchange is kept (lossless: the full recorded `pathAndQuery`, so an RPC-over-GET call keeps
 * its operation input, and an early refusal of an unrelated object id never hides a later refusal of the probed
 * object), each paired with the first 2xx a DIFFERENT persona received for the SAME object on that route template (row
 * order = broker record order, `isSameObjectDenial`); a refusal of an object nobody was served is no denial (the object
 * may not exist). A 404 is kept as the raw `not_found` fact it is (`denialOutcomeOf`), never credited as an authorization
 * refusal. The case file picks, per route and persona, the refusal
 * naming the probed object. An exchange the broker followed to another origin never
 * witnesses its request origin, and a row without a host-injected persona is never an identity (skipped).
 *
 * A lead reads only the denials on its own origin, minus its own operation (the case timeline already carries it);
 * the case file then keeps only the probe actor's refusals and blinds every party (`case-file.ts`).
 */
import type { PublicPersona } from '../../domain/persona.ts'
import type { BrokerExchangeOriginLike } from '../core/dedup/origin-policy.ts'
import { erasedRoute, matchesTemplate } from '../core/url/route-shape.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { splitOperationSuffix, withOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type {
  ObservedDenialFact,
  ObservedExchangeFact,
} from '../verify/policy-corroboration/case-file.ts'
import {
  denialOutcomeOf,
  isSameObjectDenial,
} from '../verify/policy-corroboration/denial-object-binding.ts'
import type { KisPersona } from '../verify/replay/kernel-input-snapshot.ts'

/**
 * The provisioned persona facts a denial party carries: the typed `privilege` tier + tenant (never a credential, and
 * never the free-text operator `roleLabel`): `KisPersona.role` is the typed privilege or `null` on every path.
 */
type ProvisionedPersonaFacts = Pick<PublicPersona, 'privilege' | 'tenantRef'>

interface ObservedDenialIndexInput {
  readonly rows: readonly BrokerExchangeOriginLike[]
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly personas: ReadonlyMap<string, ProvisionedPersonaFacts>
}

type ObservedDenialLead = Pick<StoredVerificationLead, 'origin' | 'method' | 'pathTemplate'>

const isServed = (status: number): boolean => status >= 200 && status < 300

const originOf = (raw: string | null | undefined): string | null =>
  typeof raw === 'string' && URL.canParse(raw) ? new URL(raw).origin : null

/** One declared spelling of a route. */
interface DeclaredRoute {
  readonly template: string
  /** `routeIdentityOf(template)`: equal for every spelling of the same route. */
  readonly identity: string
  /** Literal (non-placeholder) segments: the router precedence rank. */
  readonly rank: number
}

/**
 * The route a template names, whatever its placeholder spelling (`/items/{itemId}` is `/items/:id`). A dispatch query
 * and a protocol opId (`/graphql#gql:query:me`) stay part of it: operations sharing one URL are different routes, and a
 * recorded row carries no body to tell them apart.
 */
function routeIdentityOf(template: string): string {
  const { path, opId } = splitOperationSuffix(template)
  const query = path.indexOf('?')
  return withOperationSuffix(`${erasedRoute(path)}${query === -1 ? '' : path.slice(query)}`, opId)
}

const declaredRouteOf = (template: string): DeclaredRoute => ({
  template,
  identity: routeIdentityOf(template),
  rank: erasedRoute(template)
    .split('/')
    .filter(seg => seg !== '' && seg !== '{id}').length,
})

/** The single most literal matching route, or `null` (no match, or two routes tie: ambiguous, fail closed). */
function routeOf(routes: readonly DeclaredRoute[], path: string): DeclaredRoute | null {
  let best: DeclaredRoute | null = null
  let tied = false
  for (const r of routes) {
    if (!matchesTemplate(r.template, path)) continue
    if (best === null || r.rank > best.rank) [best, tied] = [r, false]
    else if (r.rank === best.rank && r.identity !== best.identity) tied = true
  }
  return tied ? null : best
}

/** The path alone: route-template matching only (the recorded fact keeps the full `pathAndQuery`). */
const pathOf = (pathAndQuery: string): string => {
  const cut = pathAndQuery.search(/[?#]/)
  return cut === -1 ? pathAndQuery : pathAndQuery.slice(0, cut)
}

interface RouteGroup {
  readonly origin: string
  readonly method: string
  /** The declared spelling the group's first row matched. */
  readonly routeTemplate: string
  /** Every distinct refused exchange per persona handle (`pathAndQuery` + status; broker record order). */
  readonly refused: Map<string, Map<string, ObservedExchangeFact>>
  /** Every distinct served exchange, keyed by persona handle + path (insertion = broker record order). */
  readonly served: Map<string, ObservedExchangeFact>
}

interface OriginDenial {
  readonly origin: string
  readonly fact: ObservedDenialFact
}

/** Build the run's denial index once; the returned reader selects one lead's sibling denials (pure). */
export function observedDenialIndexOf(
  input: ObservedDenialIndexInput,
): (lead: ObservedDenialLead) => readonly ObservedDenialFact[] {
  const routesByOp = new Map<string, DeclaredRoute[]>()
  for (const r of input.routes) {
    const origin = originOf(r.origin)
    if (origin === null) continue
    const key = `${origin} ${r.method.toUpperCase()}`
    const declared = routesByOp.get(key) ?? []
    declared.push(declaredRouteOf(r.pathTemplate))
    routesByOp.set(key, declared)
  }
  const personaOf = (handle: string): KisPersona => {
    const p = input.personas.get(handle)
    return { handle, role: p?.privilege ?? null, tenantRef: p?.tenantRef ?? null }
  }
  const groups = new Map<string, RouteGroup>()
  for (const row of input.rows) {
    const handle = row.personaHandle ?? null
    const status = row.status
    if (handle === null || status === null) continue
    const refused = denialOutcomeOf(status) !== null
    if (!refused && !isServed(status)) continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin != null && originOf(row.finalOrigin) !== origin) continue
    const method = row.method.toUpperCase()
    const path = row.pathAndQuery
    const route = routeOf(routesByOp.get(`${origin} ${method}`) ?? [], pathOf(path))
    if (route === null) continue
    const key = `${origin} ${method} ${route.identity}`
    let group = groups.get(key)
    if (group === undefined) {
      group = {
        origin,
        method,
        routeTemplate: route.template,
        refused: new Map(),
        served: new Map(),
      }
      groups.set(key, group)
    }
    const fact: ObservedExchangeFact = { persona: personaOf(handle), path, status }
    if (refused) {
      const mine = group.refused.get(handle) ?? new Map<string, ObservedExchangeFact>()
      const exchangeKey = `${status} ${path}`
      if (!mine.has(exchangeKey)) mine.set(exchangeKey, fact)
      group.refused.set(handle, mine)
    } else {
      const servedKey = JSON.stringify([handle, path])
      if (!group.served.has(servedKey)) group.served.set(servedKey, fact)
    }
  }
  const denials: OriginDenial[] = []
  for (const g of groups.values())
    for (const [handle, refusals] of g.refused)
      for (const refused of refusals.values()) {
        const served = [...g.served.values()].find(
          s => s.persona.handle !== handle && isSameObjectDenial(g.routeTemplate, refused, s),
        )
        if (served === undefined) continue
        denials.push({
          origin: g.origin,
          fact: { method: g.method, routeTemplate: g.routeTemplate, refused, served },
        })
      }
  return lead => {
    const origin = originOf(lead.origin)
    const method = lead.method.toUpperCase()
    const own = erasedRoute(lead.pathTemplate)
    return denials
      .filter(
        d =>
          d.origin === origin &&
          !(d.fact.method === method && erasedRoute(d.fact.routeTemplate) === own),
      )
      .map(d => d.fact)
  }
}
