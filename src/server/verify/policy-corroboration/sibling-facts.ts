/**
 * What the rest of the run recorded beside one probe, and which of it a case file shows: refusals on sibling routes, and
 * the reads the application answered for the probe's own actor, for a persona the probed record's own references name and
 * for a counterparty the capsule attests, or with neither for the other recorded accounts (`actor-identity-reads.ts`). Host side only: a selected fact
 * still names its persona and its universe, and `case-file.ts` blinds every one before a reader sees it.
 *
 * A denial is shown under exactly one structural class (`DenialScope`), never a conclusion:
 *   - `same_object`: the refused request names the probed object;
 *   - `parent_object`: it names an outer path / query binding of the probe, or an id the probe's own response states under
 *     a key naming that collection (`{"projectId":7}` beside `/projects/7`);
 *   - `collection_or_role`: a `401` / `403` (never a `404`) of a request naming no object at all, or only a query, while
 *     another persona was served the very same request; or a `403` of a read naming no object which nobody else was
 *     recorded being served (`UnpairedDenialFact`). Neither depends on which collection was refused: one credential refused
 *     elsewhere is a raw fact about that credential, and the reader decides whether it bears on the probe;
 *   - `owner_query`: a `403` of a read of that collection filtered by an id the probed record itself held before the probe
 *     (`?user=1` beside a record of user 1, `pre-write-owner.ts`), whether or not another persona was served it.
 * All but the first are kept for the actor itself alone: a peer's refusal counts only on the probed object. A `302` that
 * sent a reader elsewhere (`redirect-refusal.ts`) counts only on the probed object too. A refusal of any other object says
 * nothing about the probe and reaches no reader.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { withOperationSuffix } from '../../protocol/operation-key.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisLosslessPathOf, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { capsuleShieldedCanariesOf } from '../replay/kis-wire-fidelity.ts'
import {
  actorIdentityReadsOf,
  ownerIdentityFactsOf,
  type OwnerIdentityFact,
} from './actor-identity-reads.ts'
import {
  actorOwnerRelationOf,
  actorWireRankOf,
  type ActorOwnerRelation,
  type ActorWireRank,
} from './actor-standing.ts'
import type { ReviewerPersona } from './blindness.ts'
import {
  callOf,
  isForbiddenAnswer,
  isSameObjectDenial,
  namesSameObject,
  recordedObjectOf,
  requestObjectOf,
  requestsAgree,
  sharesResourceSegment,
  withheldOutcomeOf,
  type AnsweredCall,
  type RequestObject,
  type WithheldOutcome,
} from './denial-object-binding.ts'
import { exactJsonLeavesOf } from './exact-id.ts'
import { stateUniverseOf, type StateUniverse } from './fork-universe-scope.ts'
import {
  preWriteRecordOf,
  referenceQueriedBy,
  targetObjectOf,
  type OwnerReference,
  type PreWriteRecord,
} from './pre-write-owner.ts'
import { counterpartiesOf } from './probed-object-owner.ts'
import { calledResourceOf, protocolCallOf, referentOfArgument } from './protocol-call.ts'
import { foldedName, referentOf } from './referent-names.ts'
import { recordedPrincipalIdsOf } from './prober-recipient.ts'
import type { RedirectRefusal } from './redirect-refusal.ts'
import { decodedRequestOf, isAnonymousKisFact } from './wire-facts.ts'

/** One recorded broker exchange of an observed denial, before blinding. */
export interface ObservedExchangeFact {
  readonly persona: ReviewerPersona
  readonly path: string
  readonly status: number
  /** Where the broker recorded it; a reader is shown its neutral label alone (`case-fork-label.ts`). */
  readonly universe: StateUniverse
}

/** A recorded protocol call: its path names neither the operation nor its object, and a `2xx` may have refused it. */
export interface ObservedCallFact extends ObservedExchangeFact {
  /** Host side only: no reader is shown the arguments. */
  readonly call: AnsweredCall
}

/**
 * A host-recorded same-origin denial on one route template (raw broker facts, before blinding): `refused` is a
 * 401/403, a typed refusal inside a protocol `2xx` (or a 404, `withheldOutcomeOf`) to one persona, `served` a 2xx to a different persona for the same object on
 * the same `(method, routeTemplate)` (`isSameObjectDenial`, re-checked by every reader here).
 */
export interface RouteDenialFact {
  /** What the refused request named: nothing, only a read's query, or anything else (an object). */
  readonly kind: 'route_denial' | 'query_denial' | 'object_denial'
  readonly method: string
  readonly routeTemplate: string
  readonly refused: ObservedExchangeFact | ObservedCallFact
  readonly served: ObservedExchangeFact | ObservedCallFact
}

/** A `302` that withheld from one persona the object the identical request served another (`redirectRefusalOf`). */
export interface RedirectDenialFact extends RedirectRefusal {
  readonly kind: 'redirect_denial'
  readonly method: string
  readonly routeTemplate: string
  readonly refused: ObservedExchangeFact
  readonly served: ObservedExchangeFact
}

/**
 * A `403` to one persona on a REST read naming no object, or only a query, or a typed refusal inside a `2xx` of a protocol
 * read naming no object, which the run never recorded served to anyone.
 * Without an object no existence question arises, and no anti-forgery token on a read; what a query names may not exist, so
 * one counts only as an `owner_query`.
 */
export interface UnpairedDenialFact {
  readonly kind: 'unpaired_denial'
  readonly method: string
  readonly routeTemplate: string
  readonly refused: ObservedExchangeFact | ObservedCallFact
}

/** One recorded refusal, with or without another persona's answer beside it. */
export type SiblingDenialFact = RouteDenialFact | RedirectDenialFact | UnpairedDenialFact

/** A whole served read that may answer its own caller, of any persona (`actor-identity-reads.ts` picks which are shown). */
export interface IdentityReadFact {
  readonly kind: 'identity_read'
  readonly read: KisFact
}

/** One fact the run recorded beside a lead's own exchanges, as the review intake carries it. */
export type ObservedDenialFact = SiblingDenialFact | IdentityReadFact

export interface CaseLead {
  readonly method: string
  readonly pathTemplate: string
}

/**
 * A lead whose probe names exactly one declared route: its object binds under that route's own placeholders, so a
 * slug (`/files/{slug}`), which no id shape folds in the lead's recorded template, is an object id too.
 */
export interface RoutedCaseLead extends CaseLead {
  readonly declaredTemplate: string
}

/** `self`: the actor itself was refused; `peer`: another persona of its tenant was, which shows nothing about the actor. */
export type RefusedParty = 'self' | 'peer'

/** What the refused request names relative to the probe. */
export type DenialScope = 'same_object' | 'parent_object' | 'owner_query' | 'collection_or_role'

export interface SelectedDenial {
  /** The restriction this denial shows: a later refusal under the same key adds nothing to the case file. */
  readonly key: string
  readonly d: SiblingDenialFact
  readonly outcome: WithheldOutcome
  readonly refusedParty: RefusedParty
  readonly scope: DenialScope
}

/** Everything the run recorded elsewhere that one case shows. */
export interface ShownSiblings {
  readonly denials: readonly SelectedDenial[]
  readonly identityReads: readonly KisFact[]
  /** What the application answered the other side of the probed record, or else the other accounts, about itself. */
  readonly ownerIdentity: readonly OwnerIdentityFact[]
  /** Whose record a write probe changed, as recorded before it; `null`: a read, or nothing certain was recorded. */
  readonly preWrite: OwnedPreWriteRecord | null
  /** The recorded personas the application ranks above and below the actor. */
  readonly rank: ActorWireRank
}

/** The record a write changed, and whether it was the write's own actor's. */
export interface OwnedPreWriteRecord extends PreWriteRecord {
  readonly actor: ActorOwnerRelation
}

/** What a case's sibling facts are selected from. */
export interface SiblingContext {
  readonly lead: CaseLead | RoutedCaseLead
  readonly snapshot: KernelInputSnapshotV1
  readonly observedDenials: readonly ObservedDenialFact[]
}

const templateOf = (lead: CaseLead | RoutedCaseLead): string =>
  'declaredTemplate' in lead ? lead.declaredTemplate : lead.pathTemplate

const probedObjectOfLead = (lead: CaseLead | RoutedCaseLead, probe: KisFact): RequestObject =>
  requestObjectOf(templateOf(lead), kisLosslessPathOf(probe), probe.query, protocolCallOf(probe))

/** The capsule's probe when a persona sent it (an anonymous broker row is not an identity). */
export function personaProbeOf(
  snapshot: KernelInputSnapshotV1,
): (KisFact & { actorPersona: string }) | null {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || isAnonymousKisFact(snapshot, probe)) return null
  const { actorPersona } = probe
  return actorPersona === null ? null : { ...probe, actorPersona }
}

/** The redirect names the probed object, and neither its target nor its body shows a value the host planted. */
function redirectWithholds(
  d: RedirectDenialFact,
  probed: RequestObject,
  snapshot: KernelInputSnapshotV1,
): boolean {
  const shown = `${d.location}\n${d.answer}`.toLowerCase()
  return (
    namesSameObject(probed, requestObjectOf(d.routeTemplate, d.refused.path)) &&
    !capsuleShieldedCanariesOf(snapshot).some(canary => shown.includes(canary.toLowerCase()))
  )
}

/**
 * A host-recorded sibling denial names the capsule's probed object: the probe actor ITSELF was refused (401/403, or a
 * redirect elsewhere) a request naming the probe's own object, which another persona was served on that route.
 * Pure over recorded wire facts (the Judged pass ranks a lead's distinct-object witnesses by it, `$0`).
 */
export function probeObjectSiblingDenied(
  observedDenials: readonly ObservedDenialFact[],
  snapshot: KernelInputSnapshotV1,
  lead: CaseLead | RoutedCaseLead,
): boolean {
  const probe = personaProbeOf(snapshot)
  if (probe === null) return false
  const probed = probedObjectOfLead(lead, probe)
  return observedDenials.some(
    d =>
      d.kind !== 'identity_read' &&
      d.kind !== 'unpaired_denial' &&
      d.refused.persona.handle === probe.actorPersona &&
      (d.kind === 'redirect_denial'
        ? redirectWithholds(d, probed, snapshot)
        : withheldOutcomeOf(d.refused) === 'refused' &&
          isSameObjectDenial(d.routeTemplate, d.refused, d.served) &&
          namesSameObject(probed, recordedObjectOf(d.routeTemplate, d.refused))),
  )
}

/** The values the probe's own whole JSON answer states as ids, by what each refers to. */
function answeredReferencesOf(
  probe: KisFact,
): readonly (readonly [referent: string, id: string])[] {
  const parsed = probe.responseJson === undefined ? parseJsonSafe(probe.responseBody) : null
  const root: unknown = parsed?.ok === true ? parsed.value : probe.responseJson
  return [...exactJsonLeavesOf(root)].flatMap(([path, id]) => {
    const referent = referentOf(path)
    return referent === null ? [] : [[referent, id] as const]
  })
}

/** Where one refusal stands relative to the probe; an `owner_query` names the reference it filtered by. */
type DenialPlace =
  | { readonly scope: Exclude<DenialScope, 'owner_query'> }
  | { readonly scope: 'owner_query'; readonly by: OwnerReference }

const placed = (scope: Exclude<DenialScope, 'owner_query'>): DenialPlace => ({ scope })

/** Places one refusal relative to `probe`; `null`: it says nothing about it. */
function placeReaderOf(
  { lead, snapshot }: SiblingContext,
  probe: KisFact,
  before: PreWriteRecord | null,
): (d: SiblingDenialFact, outcome: WithheldOutcome, party: RefusedParty) => DenialPlace | null {
  const probed = probedObjectOfLead(lead, probe)
  const references = answeredReferencesOf(probe)
  const target = targetObjectOf(probed)
  const isAnsweredParent = (refused: RequestObject): boolean => {
    const parent = targetObjectOf(refused)
    if (parent === null) return false
    switch (parent.kind) {
      case 'rest_path': {
        const collection = foldedName(parent.collection)
        return references.some(
          ([referent, id]) => id === parent.id && collection.startsWith(referent),
        )
      }
      case 'protocol_arg': {
        const named = referentOfArgument(parent)
        return references.some(([referent, id]) => id === parent.id && referent === named)
      }
      default:
        return assertNever(parent, 'TargetObject')
    }
  }
  /**
   * The refused read is of a collection the probe names too: an `owner_query` is a listing of the probed entity, and it
   * alone obliges an acquittal to answer it. Every call of a multiplexed endpoint shares its path, so there
   * the call itself must be named after what the probe's argument refers to (`records` beside `recordId`).
   */
  const isOfProbedCollection = (d: RouteDenialFact | UnpairedDenialFact): boolean => {
    const call = callOf(d.refused)
    if (call === null) return sharesResourceSegment(templateOf(lead), d.routeTemplate)
    const named = target?.kind === 'protocol_arg' ? referentOfArgument(target) : null
    return named !== null && calledResourceOf(call.opId).startsWith(named)
  }
  /** The actor's own `403` of a read of the probed collection, filtered by an id the probed record held. */
  const ownerQueryOf = (
    d: RouteDenialFact | UnpairedDenialFact,
    refused: RequestObject,
  ): DenialPlace | null => {
    if (!isForbiddenAnswer(d.refused) || !isOfProbedCollection(d)) return null
    const by = referenceQueriedBy(before?.references ?? [], refused)
    return by === null ? null : { scope: 'owner_query', by }
  }
  return (d, outcome, party) => {
    const refused = recordedObjectOf(d.routeTemplate, d.refused)
    switch (d.kind) {
      case 'redirect_denial':
        return redirectWithholds(d, probed, snapshot) ? placed('same_object') : null
      case 'unpaired_denial':
        if (party !== 'self') return null
        if (refused.bindings.size > 0) return ownerQueryOf(d, refused)
        return isForbiddenAnswer(d.refused) ? placed('collection_or_role') : null
      case 'route_denial':
      case 'query_denial':
      case 'object_denial':
        break
      default:
        return assertNever(d, 'SiblingDenialFact')
    }
    if (!isSameObjectDenial(d.routeTemplate, d.refused, d.served)) return null
    if (namesSameObject(probed, refused)) return placed('same_object')
    if (party === 'peer') return null
    // The other way round: the probe names the refused request's own object on its way to its own.
    if (namesSameObject(refused, probed)) return placed('parent_object')
    if (isAnsweredParent(refused) && requestsAgree(probed, refused)) return placed('parent_object')
    const ownerQuery = d.kind === 'query_denial' ? ownerQueryOf(d, refused) : null
    if (ownerQuery !== null) return ownerQuery
    // A `404` of a listing or an admin page is a route or a record that is not there, never a role line.
    if (outcome !== 'refused' || d.refused.path !== d.served.path) return null
    switch (d.kind) {
      case 'route_denial':
        return placed('collection_or_role')
      case 'query_denial':
        return requestsAgree(probed, refused) ? placed('collection_or_role') : null
      case 'object_denial':
        return null
      default:
        return assertNever(d, 'RouteDenialFact')
    }
  }
}

/**
 * The denials the case file shows for a persona probe, one per `(method, routeTemplate, refused persona, outcome, scope)`
 * and, for an `owner_query`, the id it filtered by: a refusal of another user's rows never hides that of the record's own
 * owner. The earliest in broker record order is kept (a 404 never hides a 401/403). A tenantless party is only ever itself, and another
 * tenant's refusal is never this actor's.
 */
function selectDenials(
  context: SiblingContext,
  probe: KisFact & { readonly actorPersona: string },
  before: PreWriteRecord | null,
): SelectedDenial[] {
  const { snapshot, observedDenials } = context
  const tenantOf = new Map(snapshot.personas.map(p => [p.handle, p.tenantRef]))
  const actor = probe.actorPersona
  const actorTenant = probe.actorTenant ?? tenantOf.get(actor) ?? null
  const partyOf = ({ handle, tenantRef }: ReviewerPersona): RefusedParty | null => {
    if (handle === actor) return 'self'
    const tenant = tenantRef ?? tenantOf.get(handle) ?? null
    return actorTenant !== null && tenant === actorTenant ? 'peer' : null
  }
  const placeOf = placeReaderOf(context, probe, before)
  const picked = new Map<string, SelectedDenial>()
  for (const d of observedDenials) {
    if (d.kind === 'identity_read') continue
    const outcome = d.kind === 'redirect_denial' ? 'redirected' : withheldOutcomeOf(d.refused)
    const refusedParty = partyOf(d.refused.persona)
    if (outcome === null || refusedParty === null) continue
    const place = placeOf(d, outcome, refusedParty)
    if (place === null) continue
    const { scope } = place
    const by = place.scope === 'owner_query' ? ` ${place.by.name}=${place.by.value}` : ''
    const { handle } = d.refused.persona
    const route = withOperationSuffix(d.routeTemplate, callOf(d.refused)?.opId)
    const key = `${d.method.toUpperCase()} ${route} ${handle} ${outcome} ${scope}${by}`
    if (!picked.has(key)) picked.set(key, { key, d, outcome, refusedParty, scope })
  }
  return [...picked.values()]
}

/** The sibling facts a case shows. */
export function shownSiblingsOf(context: SiblingContext): ShownSiblings {
  const { lead, snapshot, observedDenials } = context
  const probe = personaProbeOf(snapshot)
  if (probe === null)
    return {
      ...{ denials: [], identityReads: [], ownerIdentity: [], preWrite: null },
      rank: { above: [], below: [] },
    }
  const reads = observedDenials.flatMap(d => (d.kind === 'identity_read' ? [d.read] : []))
  const principalIds = recordedPrincipalIdsOf(snapshot, reads)
  const everyId = new Set([...principalIds.values()].flatMap(ids => [...ids]))
  const probed = probedObjectOfLead(lead, probe)
  const before = preWriteRecordOf(snapshot, probe, probed, everyId)
  const references = before?.references ?? []
  return {
    denials: selectDenials(context, probe, before),
    identityReads: actorIdentityReadsOf(snapshot, probe, principalIds, reads),
    ownerIdentity: ownerIdentityFactsOf(
      ...([snapshot, probe, references, principalIds, reads] as const),
      counterpartiesOf(snapshot, probe, probed),
    ),
    preWrite:
      before === null || decodedRequestOf(probe).isReadOperation
        ? null
        : {
            ...before,
            actor: actorOwnerRelationOf(snapshot, probe, before, probed, principalIds),
          },
    rank: actorWireRankOf(snapshot, probe, observedDenials),
  }
}

/** An identity read's evidence: the request and the answer, so a changed answer is a changed key. */
function identityKeyOf(read: KisFact): string {
  const { requestBody, responseBody, responseJson } = read
  const shown = createHash('sha256')
    .update(JSON.stringify([requestBody ?? null, responseBody ?? responseJson ?? null]))
    .digest('hex')
  const query = new URLSearchParams(kisQueryPairsOf(read).map(([k, v]) => [k, v])).toString()
  const target = query === '' ? read.path : `${read.path}?${query}`
  return `${read.method.toUpperCase()} ${target} identity ${shown}`
}

/** What made an owner's identity reads shown. */
function shownForOf({ relation, references }: OwnerIdentityFact): string {
  switch (relation) {
    case 'referenced':
      return references.map(({ name, value }) => `${name}=${value}`).join(' ')
    case 'attested_counterparty':
      return 'attested counterparty'
    case 'none_recorded':
      return 'another recorded account'
    default:
      return assertNever(relation, 'OwnerIdentityRelation')
  }
}

/** The key of every identity read a case shows, and of what made an owner's shown. */
const identityKeysOf = (
  { identityReads, ownerIdentity }: Pick<ShownSiblings, 'identityReads' | 'ownerIdentity'>,
  keyOf: (read: KisFact) => string,
): readonly string[] => [
  ...identityReads.map(keyOf),
  ...ownerIdentity.flatMap(fact => fact.reads.map(read => `${keyOf(read)} of ${shownForOf(fact)}`)),
]

/**
 * What a conviction rests on about who its parties are, one key per identity read and the universe it ran in: the same
 * answer recorded on the probe's own database weighs more than one from an isolated copy (host only, never projected).
 */
export const shownIdentityKeysOf = (shown: ShownSiblings): readonly string[] =>
  identityKeysOf(shown, r => `${identityKeyOf(r)} in ${JSON.stringify(stateUniverseOf(r))}`)

/**
 * The draw-independent keys of every sibling fact `defenseCaseDocOf` shows for the same input, denials and identity reads
 * (host only, never projected).
 */
export function shownDenialKeysOf(
  context: SiblingContext,
  shown: ShownSiblings = shownSiblingsOf(context),
): readonly string[] {
  const { denials, rank } = shown
  return [
    // Who ranks above the actor shows in its own refusals, which are keyed below.
    ...rank.below.map(handle => `rank below ${handle}`),
    ...denials.map(({ key }) => key),
    ...identityKeysOf(shown, identityKeyOf),
  ]
}
