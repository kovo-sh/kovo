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
 * order = broker record order, `isSameObjectDenial`), one for the very same request and in the same state universe first
 * (`row.forkId`). Lab forks copy the live target, so a baseline refusal on one pairs with a serve on another; what a run
 * itself changed must not, so a row whose persona's authority over that route flipped anywhere in the run
 * (`RunAuthority.flips`) takes no part, refused or served. A refusal of an object nobody was served is no denial (the object may not exist); a
 * REST read naming no object has no such doubt, so its lone 403 is kept unpaired (`UnpairedDenialFact`), unless the same
 * persona was also served that read. A 404 is kept as the raw `not_found` fact it is (`denialOutcomeOf`), never credited as an authorization
 * refusal. The case file picks, per route and persona, the refusal
 * naming the probed object. An exchange the broker followed to another origin never
 * witnesses its request origin, and a row without a host-injected persona is never an identity (skipped).
 *
 * A lead reads only the denials on its own origin, minus its own operation (the case timeline already carries it);
 * the case file then keeps only the refusals that bear on the probe (`sibling-facts.ts`) and blinds every party
 * (`case-file.ts`).
 *
 * Beside the denials ride the whole served reads that name no object, of every persona (`identityReadIndexOf`): the rows
 * are picked off the same decoded stream, and only those few have their bodies read.
 */
import type { PublicPersona } from '../../domain/persona.ts'
import { routeOf } from '../core/url/lead-operation-key.ts'
import { erasedRoute } from '../core/url/route-shape.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import { foldStatus } from '../protocol/wire-outcome.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import {
  readWireOf,
  type DecodedWire,
  type RunWireSummary,
  type WireRow,
} from '../verify/leads/run-wire-rows.ts'
import type {
  IdentityReadFact,
  ObservedDenialFact,
  ObservedExchangeFact,
  RouteDenialFact,
  SiblingDenialFact,
} from '../verify/policy-corroboration/sibling-facts.ts'
import {
  denialOutcomeOf,
  isSameObjectDenial,
  requestObjectOf,
} from '../verify/policy-corroboration/denial-object-binding.ts'
import {
  rowStateUniverseOf,
  sameUniverse,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import type { RunAuthority } from '../verify/policy-corroboration/state-pollution.ts'
import type { KisFact } from '../verify/replay/kernel-input-snapshot.ts'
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
  /** The run's authority flips (`NO_RUN_AUTHORITY.flips`: no run is recorded). */
  readonly flips: RunAuthority['flips']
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
  readonly names: RouteDenialFact['kind']
  readonly isReadOperation: boolean
}

interface OriginDenial {
  readonly origin: string
  /** The decoded protocol call both sides made (`''`: REST). */
  readonly opId: string
  readonly fact: SiblingDenialFact
}

type RowRequest = Pick<WireRow, 'origin' | 'method' | 'pathAndQuery'>

/**
 * Whether `handle`'s authority over the row's route flipped anywhere in the run, asked once per target. The question names
 * no recorded exchange, so the reader answers for every universe at once (fail closed).
 */
function flippedReaderOf(
  flips: RunAuthority['flips'],
): (handle: string, row: RowRequest) => boolean {
  const known = new Map<string, boolean>()
  return (handle, { origin, method, pathAndQuery }) => {
    const path = pathAndQuery.split('?', 1)[0]!
    const key = JSON.stringify([handle, origin, path])
    let isFlipped = known.get(key)
    if (isFlipped === undefined) {
      const actor = { actorPersona: handle, actorTenant: null }
      const at: KisFact = { exchangeId: '', seq: null, origin, method, path, status: 0, ...actor }
      isFlipped = flips([at]).kind !== 'none'
      known.set(key, isFlipped)
    }
    return isFlipped
  }
}

/** What a request on `template` names: a path id or a decoded argument is an object, unless it is a plain read's query. */
function requestKindOf(template: string, path: string, wire: DecodedWire): RouteDenialFact['kind'] {
  const { bindings, innermost } = requestObjectOf(template, path)
  if (bindings.size === 0) return wire.namesNoObject ? 'route_denial' : 'object_denial'
  return innermost === null && wire.opId === '' && wire.isReadOperation
    ? 'query_denial'
    : 'object_denial'
}

/**
 * A `403` on a REST read naming no object, which never served the refused persona either (that would be a passing refusal,
 * no line). A `401` is a lapsed session, and a refused write may lack its anti-forgery token.
 */
const isLoneRefusal = (
  g: RouteGroup,
  handle: string,
  { fact, ...asked }: IndexedExchange,
): boolean =>
  g.opId === '' &&
  asked.names === 'route_denial' &&
  asked.isReadOperation &&
  foldStatus(fact.status).kind === 'forbidden' &&
  ![...g.served.values()].some(
    s => s.fact.persona.handle === handle && isSameObjectDenial(g.routeTemplate, fact, s.fact),
  )

/** Build the run's denial index once; the returned reader selects one lead's sibling denials (pure). */
export function observedDenialIndexOf(
  input: ObservedDenialIndexInput,
): (lead: ObservedDenialLead) => readonly SiblingDenialFact[] {
  const isFlipped = flippedReaderOf(input.flips)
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
    if (route.kind !== 'unique' || isFlipped(handle, row)) continue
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
      names: requestKindOf(route.template, path, wire),
      isReadOperation: wire.isReadOperation,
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
        const pairs = [...g.served.values()].filter(
          s =>
            s.fact.persona.handle !== handle &&
            (g.opId === '' || s.objectKey === refused.objectKey) &&
            isSameObjectDenial(g.routeTemplate, refused.fact, s.fact),
        )
        const sameRequest = pairs.filter(s => s.fact.path === refused.fact.path)
        const closest = sameRequest.length > 0 ? sameRequest : pairs
        const served =
          closest.find(s => sameUniverse(s.fact.universe, refused.fact.universe)) ?? closest[0]
        if (served === undefined) {
          if (isLoneRefusal(g, handle, refused))
            denials.push({
              origin: g.origin,
              opId: g.opId,
              fact: {
                kind: 'unpaired_denial',
                method: g.method,
                routeTemplate: g.routeTemplate,
                refused: refused.fact,
              },
            })
          continue
        }
        denials.push({
          origin: g.origin,
          opId: g.opId,
          fact: {
            kind: refused.names,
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

interface IdentityReadIndexInput extends Pick<ObservedDenialIndexInput, 'flips'> {
  /** The close's decoded rows, in broker record order. */
  readonly rows: readonly RunWireSummary[]
  /** One recorded exchange with its bodies and universe, or `null` when it cannot be read (`RunEvidence.readExchange`). */
  readonly readExchange: (id: string) => KisFact | null
}

/**
 * The run's whole served reads that name no object, by any persona whose authority there never flipped: the earliest per
 * request, persona and universe. The returned reader hydrates one origin's on its first lead.
 */
function identityReadIndexOf({
  rows,
  flips,
  readExchange,
}: IdentityReadIndexInput): (
  lead: Pick<ObservedDenialLead, 'origin'>,
) => readonly IdentityReadFact[] {
  const isFlipped = flippedReaderOf(flips)
  const byOrigin = new Map<string, Map<string, RunWireSummary>>()
  for (const row of rows) {
    const { personaHandle: handle, method, pathAndQuery, forkId, target } = row
    if (handle === null || row.reading !== 'served') continue
    if (!row.isReadOperation || !row.namesNoObject) continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin !== null && originOf(row.finalOrigin) !== origin) continue
    if (isFlipped(handle, row)) continue
    const reads = byOrigin.get(origin) ?? new Map<string, RunWireSummary>()
    const request = [method.toUpperCase(), pathAndQuery, target.calls, target.document]
    const key = JSON.stringify([handle, forkId, request])
    if (!reads.has(key)) reads.set(key, row)
    byOrigin.set(origin, reads)
  }
  const hydrated = new Map<string, readonly IdentityReadFact[]>()
  return lead => {
    const origin = originOf(lead.origin)
    if (origin === null) return []
    let facts = hydrated.get(origin)
    if (facts === undefined) {
      facts = [...(byOrigin.get(origin)?.values() ?? [])].flatMap(({ id }) => {
        const read = readExchange(id)
        return read === null ? [] : [{ kind: 'identity_read' as const, read }]
      })
      hydrated.set(origin, facts)
    }
    return facts
  }
}

/** Everything the run recorded beside a lead that its case file may show. */
export function siblingFactIndexOf(
  input: Omit<ObservedDenialIndexInput, 'rows'> & IdentityReadIndexInput,
): (lead: ObservedDenialLead) => readonly ObservedDenialFact[] {
  const denialsOf = observedDenialIndexOf(input)
  const identityReadsOf = identityReadIndexOf(input)
  return lead => [...denialsOf(lead), ...identityReadsOf(lead)]
}
