/**
 * Host-attested observed denials for the Tier 2 Judged case file: raw broker wire facts, never a model claim.
 *
 * From the run's recorded `broker_exchanges` (decoded once, `run-evidence.ts`), every host-credentialed exchange is joined to
 * exactly one of the run's routes (`session.routes`, same origin + method, `routeOf`: a decoded protocol call never ties
 * with another call of its endpoint; among several
 * matching templates the one with the most literal segments wins, as in any router; a path matching none, or tied between
 * equally literal DIFFERENT routes, is dropped, fail closed; two spellings of one route, `{param}` and `:id`, are one
 * route). Per `(origin, method, routeTemplate)` and per refused persona,
 * EVERY distinct 401/403/404 exchange, and every `2xx` that is a clean typed refusal (`refused_document`), is kept (lossless: the full recorded `pathAndQuery`, so an RPC-over-GET call keeps
 * its operation input, and an early refusal of an unrelated object id never hides a later refusal of the probed
 * object), each paired with the first 2xx a DIFFERENT persona received for the SAME object on that route template (row
 * order = broker record order, `sameObjectDenialOn`), one for the very same request and in the same state universe first
 * (`row.forkId`). Lab forks copy the live target, so a baseline refusal on one pairs with a serve on another; what a run
 * itself changed must not, so a row whose persona's authority over that route flipped anywhere in the run
 * (`RunAuthority.flips`) is no side of a pair, refused or served. A refusal of an object nobody was served is no denial (the object may not exist); a
 * REST read naming no object has no such doubt, so its lone 403 is kept unpaired (`UnpairedDenialFact`), unless the same
 * persona was also served that read, and so is a typed refusal of a protocol read naming no object, a serve after its authority flipped included. A 404 is kept as the raw `not_found` fact it is (`denialOutcomeOf`), never credited as an authorization
 * refusal. The case file picks, per route and persona, the refusal
 * naming the probed object. An exchange the broker followed to another origin never
 * witnesses its request origin, and a row without a host-injected persona is never an identity (skipped).
 *
 * A lead reads only the denials on its own origin, minus its own operation (the case timeline already carries it);
 * the case file then keeps only the refusals that bear on the probe (`sibling-facts.ts`) and blinds every party
 * (`case-file.ts`).
 *
 * A `302` that withheld an object is read apart, off the whole exchange (`judged-redirect-denials.ts`).
 *
 * Beside the denials ride the whole served reads that may answer their own caller, of every persona
 * and the answers that may have signed one in (`identityReadIndexOf`): the rows are picked off the same decoded stream, and only those have their bodies read.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { PublicPersona } from '../../domain/persona.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { redirectDenialIndexOf } from './judged-redirect-denials.ts'
import {
  declaredRouteReaderOf,
  flippedReaderOf,
  originOf,
  ownOperationOf,
} from './judged-wire-join.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import {
  readWireOf,
  type DecodedWire,
  type RunWireSummary,
  type WireRow,
} from '../verify/leads/run-wire-rows.ts'
import type {
  IdentityReadFact,
  ObservedCallFact,
  ObservedDenialFact,
  ObservedExchangeFact,
  RouteDenialFact,
  SiblingDenialFact,
} from '../verify/policy-corroboration/sibling-facts.ts'
import type { ProberIdentitiesByPersona } from '../verify/fact-log-prober-identity.ts'
import { soleArgumentIdOf } from '../verify/policy-corroboration/protocol-call.ts'
import { candidateIdsOf, selfAddressOf } from '../verify/policy-corroboration/prober-recipient.ts'
import {
  callOf,
  denialOutcomeOf,
  isForbiddenAnswer,
  recordedObjectOf,
  sameObjectDenialOn,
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
    | (WireRow & Pick<RunWireSummary, 'id' | 'forkId'> & { readonly finalOrigin?: string | null })
    | RunWireSummary
  >
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly personas: ReadonlyMap<string, ProvisionedPersonaFacts>
  /** The run's authority flips (`NO_RUN_AUTHORITY.flips`: no run is recorded). */
  readonly flips: RunAuthority['flips']
}

type ObservedDenialLead = Pick<StoredVerificationLead, 'origin' | 'method' | 'pathTemplate'>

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
  /** The serves a flip of their own persona bears on, keyed alike: they only show a refusal was lifted, never pair with one. */
  readonly servedAfterFlip: Map<string, IndexedExchange>
}

/** `objectKey`: the object a protocol call names in its body, which its path cannot tell (`RunWireSummary.target`). */
interface IndexedExchange {
  readonly objectKey: string
  /** The document it asked (`WireTarget.document`). */
  readonly document: string | null
  readonly fact: ObservedExchangeFact | ObservedCallFact
  readonly names: RouteDenialFact['kind']
  readonly isReadOperation: boolean
}

interface OriginDenial {
  readonly origin: string
  /** The decoded protocol call both sides made (`''`: REST). */
  readonly opId: string
  readonly fact: SiblingDenialFact
}

/** What a request on `template` names: a path id or a decoded argument is an object, unless it is a plain read's query. */
function requestKindOf(
  template: string,
  fact: ObservedExchangeFact | ObservedCallFact,
  wire: DecodedWire,
): RouteDenialFact['kind'] {
  const { bindings, innermost } = recordedObjectOf(template, fact)
  if (bindings.size === 0) return wire.namesNoObject ? 'route_denial' : 'object_denial'
  return innermost === null && wire.opId === '' && wire.isReadOperation
    ? 'query_denial'
    : 'object_denial'
}

const isTypedRefusal = (fact: ObservedExchangeFact | ObservedCallFact): boolean =>
  callOf(fact)?.isTypedRefusal === true

/** The outline is for case-file joins. The recorded row still carries its whole-request reading. */
const forCaseFile = <T extends DecodedWire>(wire: T): T =>
  wire.graphqlJoin === null ? wire : { ...wire, ...wire.graphqlJoin }

/**
 * The row may be the served side of a denial. A cut answer may: its status served what the request names. Not where
 * only the roots of an oversized document are known (`graphqlJoin`): there each root has to be seen answered.
 */
function isServedSide({ reading, graphqlJoin }: DecodedWire): boolean {
  switch (reading) {
    case 'served':
      return true
    case 'served_unread':
      return graphqlJoin === null
    case 'unanswered':
    case 'refused':
    case 'refused_document':
    case 'login':
    case 'other':
      return false
    default:
      return assertNever(reading, 'WireReading')
  }
}

/**
 * The answer may show who its caller is. That is read off its body, so a cut write never stands in for a later whole one of
 * the same request.
 */
const mayShowItsCaller = (row: DecodedWire): boolean =>
  isServedSide(row) &&
  (row.isReadOperation || (row.reading !== 'served_unread' && row.issuesCredential))

/**
 * A `403` on a REST read naming no object, or only a query (the case file shows that one only when it filters by an id the
 * probed record held), which never served the refused persona either, before or after a role grant (that
 * would be a passing refusal, no line). On a protocol call only a typed refusal inside a `2xx` counts, of a read naming no
 * object: the operation itself answered it. A `401` is a lapsed session, and a refused write may lack its anti-forgery token.
 */
const isLoneRefusal = (
  g: RouteGroup,
  handle: string,
  { fact, ...asked }: IndexedExchange,
  isSameObject: ReturnType<typeof sameObjectDenialOn>,
): boolean =>
  (g.opId === '' || isTypedRefusal(fact)) &&
  asked.names !== 'object_denial' &&
  asked.isReadOperation &&
  isForbiddenAnswer(fact) &&
  ![...g.served.values(), ...g.servedAfterFlip.values()].some(
    s => s.fact.persona.handle === handle && isSameObject(fact, s.fact),
  )

/** Build the run's denial index once; the returned reader selects one lead's sibling denials (pure). */
export function observedDenialIndexOf(
  input: ObservedDenialIndexInput,
): (lead: ObservedDenialLead) => readonly SiblingDenialFact[] {
  const isFlipped = flippedReaderOf(input.flips)
  const declaredRouteOf = declaredRouteReaderOf(input.routes)
  const personaOf = (handle: string): ReviewerPersona => ({
    handle,
    tenantRef: input.personas.get(handle)?.tenantRef ?? null,
  })
  const groups = new Map<string, RouteGroup>()
  for (const row of input.rows) {
    const handle = row.personaHandle ?? null
    const recorded = handle === null ? null : readWireOf(row)
    if (handle === null || recorded === null) continue
    const wire = forCaseFile(recorded)
    const { status, opId } = wire
    const typed = wire.reading === 'refused_document' && wire.call !== null
    const refused = typed || denialOutcomeOf(status) !== null
    // A protocol `200` that errored in its envelope without a clean typed refusal served and refused nobody.
    if (!refused && !isServedSide(wire)) continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin != null && originOf(row.finalOrigin) !== origin) continue
    const method = row.method.toUpperCase()
    const path = row.pathAndQuery
    const route = declaredRouteOf(origin, method, path, opId)
    if (route.kind !== 'unique') continue
    const flipped = isFlipped(handle, row)
    if (flipped && refused) continue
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
        servedAfterFlip: new Map(),
      }
      groups.set(key, group)
    }
    const { objectKey, document } = wire.target
    const universe = rowStateUniverseOf(row.forkId)
    const answered = { persona: personaOf(handle), path, status, universe }
    const fact =
      wire.call === null ? answered : { ...answered, call: { ...wire.call, isTypedRefusal: typed } }
    const seen: IndexedExchange = {
      objectKey,
      document,
      fact,
      names: requestKindOf(route.template, fact, wire),
      isReadOperation: wire.isReadOperation,
    }
    if (refused) {
      const mine = group.refused.get(handle) ?? new Map<string, IndexedExchange>()
      const exchangeKey = JSON.stringify([status, typed, path, objectKey, document, row.forkId])
      if (!mine.has(exchangeKey)) mine.set(exchangeKey, seen)
      group.refused.set(handle, mine)
    } else {
      const servedKey = JSON.stringify([handle, path, objectKey, document, row.forkId])
      const serves = flipped ? group.servedAfterFlip : group.served
      if (!serves.has(servedKey)) serves.set(servedKey, seen)
    }
  }
  const denials: OriginDenial[] = []
  for (const g of groups.values()) {
    const isSameObject = sameObjectDenialOn(g.routeTemplate)
    const servedOnRoute = [...g.served.values()]
    for (const [handle, refusals] of g.refused)
      for (const refused of refusals.values()) {
        const pairs = servedOnRoute.filter(
          s =>
            s.fact.persona.handle !== handle &&
            (g.opId === '' || s.objectKey === refused.objectKey) &&
            // A typed refusal speaks for the document it answered alone: another one may ask fewer fields.
            (!isTypedRefusal(refused.fact) || s.document === refused.document) &&
            isSameObject(refused.fact, s.fact),
        )
        const sameRequest = pairs.filter(s => s.fact.path === refused.fact.path)
        const closest = sameRequest.length > 0 ? sameRequest : pairs
        const served =
          closest.find(s => sameUniverse(s.fact.universe, refused.fact.universe)) ?? closest[0]
        if (served === undefined) {
          if (isLoneRefusal(g, handle, refused, isSameObject))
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
  }
  return lead => {
    const origin = originOf(lead.origin)
    const isOwn = ownOperationOf(lead)
    return denials
      .filter(({ origin: at, opId, fact: { method, routeTemplate, refused } }) => {
        const recorded = { method, routeTemplate, opId, pathAndQuery: refused.path }
        return at === origin && !isOwn(recorded)
      })
      .map(d => d.fact)
  }
}

interface IdentityReadIndexInput extends Pick<ObservedDenialIndexInput, 'flips'> {
  /** The close's decoded rows, in broker record order. */
  readonly rows: readonly RunWireSummary[]
  /** One recorded exchange with its bodies and universe, or `null` when it cannot be read (`RunEvidence.readExchange`). */
  readonly readExchange: (id: string) => KisFact | null
  /** The identities the host attests per persona handle (`deriveVaultProberIdentities`). */
  readonly identities: ProberIdentitiesByPersona
}

/** A read worth its bodies: of no object or a query alone, or (`ownId`) of the id its path or its only argument names. */
interface IdentityRow {
  readonly row: RunWireSummary & { readonly personaHandle: string }
  readonly ownId: string | null
}

/** `null`: the read names an object that is not its caller's by the request alone. */
function identityRowOf(row: IdentityRow['row']): IdentityRow | null {
  // An answer that issued a credential may be a sign-in, whatever arguments its request sent.
  if (row.namesNoObject || !row.isReadOperation) return { row, ownId: null }
  if (row.opId !== '') {
    const ownId = row.call === null ? null : soleArgumentIdOf(row.call)
    return ownId === null ? null : { row, ownId }
  }
  const { origin, method, pathAndQuery } = row
  const decoded = decodeProtocolRequest({ origin, method, path: pathAndQuery })
  const { searchParams } = new URL(pathAndQuery, origin)
  const address = selfAddressOf(decoded, row.target.path, [...searchParams.values()])
  if (address === null) return null
  return { row, ownId: address.by === 'path' ? address.id : null }
}

/**
 * The run's whole served reads that may answer their own caller, by any persona whose authority there never flipped: the
 * earliest per request, persona and universe. They name no object, or a query alone, or an id of the persona itself: one
 * the host attests, or one its other reads here state. A served write that issued a credential rides along: it may be the
 * persona's own sign-in, whose answer often alone states its role, office or tenant. Which of them show who it is, the case decides on their bodies
 * (`actor-identity-reads.ts`). The returned reader hydrates one origin's on its first lead.
 */
function identityReadIndexOf({
  rows,
  flips,
  readExchange,
  identities,
}: IdentityReadIndexInput): (
  lead: Pick<ObservedDenialLead, 'origin'>,
) => readonly IdentityReadFact[] {
  const isFlipped = flippedReaderOf(flips)
  const byOrigin = new Map<string, Map<string, IdentityRow>>()
  for (const recorded of rows) {
    const row = forCaseFile(recorded)
    const { personaHandle: handle, method, pathAndQuery, forkId, target } = row
    if (handle === null || !mayShowItsCaller(row)) continue
    const origin = originOf(row.origin)
    if (origin === null) continue
    if (row.finalOrigin !== null && originOf(row.finalOrigin) !== origin) continue
    if (isFlipped(handle, row)) continue
    const candidate = identityRowOf({ ...row, personaHandle: handle })
    if (candidate === null) continue
    const reads = byOrigin.get(origin) ?? new Map<string, IdentityRow>()
    const request = [
      ...[method.toUpperCase(), pathAndQuery, target.objectKey],
      ...[target.calls, target.document],
    ]
    const key = JSON.stringify([handle, forkId, request])
    if (!reads.has(key)) reads.set(key, candidate)
    byOrigin.set(origin, reads)
  }
  const hydratedReadsOf = (rows: readonly IdentityRow[]): readonly IdentityReadFact[] => {
    const found: { readonly wireSeq: number; readonly read: KisFact }[] = []
    const hydrate = ({ id, wireSeq }: RunWireSummary): void => {
      const read = readExchange(id)
      if (read !== null) found.push({ wireSeq, read })
    }
    for (const { row, ownId } of rows) if (ownId === null) hydrate(row)
    const unaddressed = found.map(({ read }) => read)
    const own = new Map<string, ReadonlySet<string>>()
    for (const { row, ownId } of rows) {
      if (ownId === null) continue
      const { personaHandle: handle } = row
      const ids =
        own.get(handle) ?? candidateIdsOf(handle, identities.get(handle) ?? [], unaddressed)
      own.set(handle, ids)
      if (ids.has(ownId)) hydrate(row)
    }
    return found
      .toSorted((a, b) => a.wireSeq - b.wireSeq)
      .map(({ read }) => ({ kind: 'identity_read', read }))
  }
  const hydrated = new Map<string, readonly IdentityReadFact[]>()
  return lead => {
    const origin = originOf(lead.origin)
    if (origin === null) return []
    let facts = hydrated.get(origin)
    if (facts === undefined) {
      facts = hydratedReadsOf([...(byOrigin.get(origin)?.values() ?? [])])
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
  const redirectsOf = redirectDenialIndexOf(input)
  const identityReadsOf = identityReadIndexOf(input)
  return lead => [...denialsOf(lead), ...redirectsOf(lead), ...identityReadsOf(lead)]
}
