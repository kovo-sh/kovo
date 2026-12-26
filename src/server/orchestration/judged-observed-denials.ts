/**
 * Host-attested observed denials for the Tier 2 Judged case file: raw broker wire facts, never a model claim.
 *
 * From the run's recorded `broker_exchanges` (decoded once, `run-evidence.ts`), every host-credentialed exchange is joined to
 * exactly one of the run's routes (`session.routes`, same origin + method, `routeOf`: a decoded protocol call never ties
 * with another call of its endpoint; among several
 * matching templates the one with the most literal segments wins, as in any router; a path matching none, or tied between
 * equally literal DIFFERENT routes, is dropped, fail closed; two spellings of one route, `{param}` and `:id`, are one
 * route). Per `(origin, method, routeTemplate)` and per refused persona,
 * EVERY distinct 401/403/404 exchange is kept (lossless: the full recorded `pathAndQuery`, so an RPC-over-GET call keeps
 * its operation input, and an early refusal of an unrelated object id never hides a later refusal of the probed
 * object), each paired with the first 2xx a DIFFERENT persona received for the SAME object on that route template (row
 * order = broker record order, `isSameObjectDenial`) in the same state universe (`row.forkId`: a lab fork's refusal is never
 * paired with a live serve); a refusal of an object nobody was served is no denial (the object may not exist). A 404 is kept as the raw `not_found` fact it is (`denialOutcomeOf`), never credited as an authorization
 * refusal. The case file picks, per route and persona, the refusal
 * naming the probed object. An exchange the broker followed to another origin never
 * witnesses its request origin, and a row without a host-injected persona is never an identity (skipped).
 *
 * A lead reads only the denials on its own origin, minus its own operation (the case timeline already carries it);
 * the case file then keeps only the probe actor's refusals and blinds every party (`case-file.ts`).
 */
import type { PublicPersona } from '../../domain/persona.ts'
import { routeOf } from '../core/url/lead-operation-key.ts'
import { erasedRoute } from '../core/url/route-shape.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { readWireOf, type RunWireSummary, type WireRow } from '../verify/leads/run-wire-rows.ts'
import type {
  ObservedDenialFact,
  ObservedExchangeFact,
} from '../verify/policy-corroboration/case-file.ts'
import {
  denialOutcomeOf,
  isSameObjectDenial,
} from '../verify/policy-corroboration/denial-object-binding.ts'
import { rowStateUniverseOf } from '../verify/policy-corroboration/fork-universe-scope.ts'
import type { ReviewerPersona } from '../verify/policy-corroboration/blindness.ts'

/** The provisioned persona fact a denial party carries: its tenant (never a credential, a role or an operator label). */
type ProvisionedPersonaFacts = Pick<PublicPersona, 'tenantRef'>

interface ObservedDenialIndexInput {
  /** Read once, in broker record order. */
  readonly rows: Iterable<
    | (WireRow & { readonly finalOrigin?: string | null; readonly forkId: string | null })
    | RunWireSummary
  >
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly personas: ReadonlyMap<string, ProvisionedPersonaFacts>
}

type ObservedDenialLead = Pick<StoredVerificationLead, 'origin' | 'method' | 'pathTemplate'>

const originOf = (raw: string | null | undefined): string | null =>
  typeof raw === 'string' && URL.canParse(raw) ? new URL(raw).origin : null

interface RouteGroup {
  readonly origin: string
  readonly method: string
  /** The declared spelling the group's first row matched. */
  readonly routeTemplate: string
  readonly opId: string
  /** Every distinct refused exchange per persona handle (object + `pathAndQuery` + status + universe; broker record order). */
  readonly refused: Map<string, Map<string, IndexedExchange>>
  /** Every distinct served exchange, keyed by persona handle + object + path + universe (insertion = broker record order). */
  readonly served: Map<string, IndexedExchange>
}

/** `objectKey`: the object a protocol call names in its body, which its path cannot tell (`RunWireSummary.target`). */
interface IndexedExchange {
  readonly objectKey: string
  readonly fact: ObservedExchangeFact
}

interface OriginDenial {
  readonly origin: string
  /** The decoded protocol call both sides made (`''`: REST). */
  readonly opId: string
  readonly fact: ObservedDenialFact
}

/** Build the run's denial index once; the returned reader selects one lead's sibling denials (pure). */
export function observedDenialIndexOf(
  input: ObservedDenialIndexInput,
): (lead: ObservedDenialLead) => readonly ObservedDenialFact[] {
  const routesByOp = new Map<string, string[]>()
  for (const r of input.routes) {
    const origin = originOf(r.origin)
    if (origin === null) continue
    const key = `${origin} ${r.method.toUpperCase()}`
    const declared = routesByOp.get(key) ?? []
    declared.push(r.pathTemplate)
    routesByOp.set(key, declared)
  }
  const personaOf = (handle: string): ReviewerPersona => ({
    handle,
    tenantRef: input.personas.get(handle)?.tenantRef ?? null,
  })
  const groups = new Map<string, RouteGroup>()
  for (const row of input.rows) {
    const handle = row.personaHandle ?? null
    const wire = handle === null ? null : readWireOf(row)
    if (handle === null || wire === null) continue
    const { status, opId } = wire
    const refused = denialOutcomeOf(status) !== null
    // A protocol `200` that refused or errored in its envelope served nobody.
    if (!refused && wire.reading !== 'served') continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin != null && originOf(row.finalOrigin) !== origin) continue
    const method = row.method.toUpperCase()
    const path = row.pathAndQuery
    const route = routeOf(routesByOp.get(`${origin} ${method}`) ?? [], path, opId)
    if (route.kind !== 'unique') continue
    const key = JSON.stringify([origin, method, route.identity, opId])
    let group = groups.get(key)
    if (group === undefined) {
      group = {
        origin,
        method,
        routeTemplate: route.template,
        opId,
        refused: new Map(),
        served: new Map(),
      }
      groups.set(key, group)
    }
    const { objectKey } = wire.target
    const universe = rowStateUniverseOf(row.forkId)
    const seen: IndexedExchange = {
      objectKey,
      fact: { persona: personaOf(handle), path, status, universe },
    }
    if (refused) {
      const mine = group.refused.get(handle) ?? new Map<string, IndexedExchange>()
      const exchangeKey = JSON.stringify([status, path, objectKey, row.forkId])
      if (!mine.has(exchangeKey)) mine.set(exchangeKey, seen)
      group.refused.set(handle, mine)
    } else {
      const servedKey = JSON.stringify([handle, path, objectKey, row.forkId])
      if (!group.served.has(servedKey)) group.served.set(servedKey, seen)
    }
  }
  const denials: OriginDenial[] = []
  for (const g of groups.values())
    for (const [handle, refusals] of g.refused)
      for (const refused of refusals.values()) {
        const served = [...g.served.values()].find(
          s =>
            s.fact.persona.handle !== handle &&
            (g.opId === '' || s.objectKey === refused.objectKey) &&
            isSameObjectDenial(g.routeTemplate, refused.fact, s.fact),
        )
        if (served === undefined) continue
        denials.push({
          origin: g.origin,
          opId: g.opId,
          fact: {
            method: g.method,
            routeTemplate: g.routeTemplate,
            refused: refused.fact,
            served: served.fact,
          },
        })
      }
  return lead => {
    const origin = originOf(lead.origin)
    const method = lead.method.toUpperCase()
    const own = erasedRoute(lead.pathTemplate)
    const { opId } = splitOperationSuffix(lead.pathTemplate)
    // A side naming no protocol call may be any call of the endpoint, so it counts as the lead's own (fail closed).
    const isOwnCall = (d: OriginDenial): boolean => opId === '' || d.opId === '' || d.opId === opId
    return denials
      .filter(
        d =>
          d.origin === origin &&
          !(d.fact.method === method && erasedRoute(d.fact.routeTemplate) === own && isOwnCall(d)),
      )
      .map(d => d.fact)
  }
}
