/**
 * What the rest of the run recorded beside one probe, and which of it a case file shows: refusals on sibling routes, and
 * the reads the application answered for the probe's own actor (`actor-identity-reads.ts`). Host side only: a selected fact
 * still names its persona and its universe, and `case-file.ts` blinds every one before a reader sees it.
 *
 * A denial is shown under exactly one structural class (`DenialScope`), never a conclusion:
 *   - `same_object`: the refused request names the probed object;
 *   - `parent_object`: it names an outer path / query binding of the probe, or an id the probe's own response states under
 *     a key naming that collection (`{"projectId":7}` beside `/projects/7`);
 *   - `collection_or_role`: a `401` / `403` (never a `404`) of a request naming no object at all, or only a query on a
 *     collection the probe's route names too, while another persona was served the very same request. A `403` nobody else
 *     was recorded being served (`UnpairedDenialFact`) counts only for a read of a collection the probe's route names.
 * The last two are kept for the actor itself alone: a peer's refusal counts only on the probed object. A refusal of any
 * other object says nothing about the probe and reaches no reader.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { jsonPathLeaves } from '../../kernel/support/response-leaves.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsAuthDenial } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisLosslessPathOf } from '../replay/kis-capsule-arms.ts'
import { actorIdentityReadsOf } from './actor-identity-reads.ts'
import type { ReviewerPersona } from './blindness.ts'
import {
  denialOutcomeOf,
  isSameObjectDenial,
  namesSameObject,
  requestObjectOf,
  requestsAgree,
  sharesResourceSegment,
  type RequestObject,
  type WithheldOutcome,
} from './denial-object-binding.ts'
import type { StateUniverse } from './fork-universe-scope.ts'
import { isAnonymousKisFact } from './wire-facts.ts'

/** One recorded broker exchange of an observed denial, before blinding. */
export interface ObservedExchangeFact {
  readonly persona: ReviewerPersona
  readonly path: string
  readonly status: number
  /** Where the broker recorded it; read by the host only, never projected. */
  readonly universe: StateUniverse
}

/**
 * A host-recorded same-origin denial on one route template (raw broker facts, before blinding): `refused` is a
 * 401/403 (or a 404, `denialOutcomeOf`) to one persona, `served` a 2xx to a different persona for the same object on
 * the same `(method, routeTemplate)` (`isSameObjectDenial`, re-checked by every reader here).
 */
export interface RouteDenialFact {
  /** What the refused request named: nothing, only a read's query, or anything else (an object). */
  readonly kind: 'route_denial' | 'query_denial' | 'object_denial'
  readonly method: string
  readonly routeTemplate: string
  readonly refused: ObservedExchangeFact
  readonly served: ObservedExchangeFact
}

/**
 * A `403` to one persona on a REST read naming no object at all, which the run never recorded served to anyone. The bare
 * refusal is the whole fact: no existence question arises without an object, and no anti-forgery token on a read.
 */
export interface UnpairedDenialFact {
  readonly kind: 'unpaired_denial'
  readonly method: string
  readonly routeTemplate: string
  readonly refused: ObservedExchangeFact
}

/** One recorded refusal, with or without another persona's answer beside it. */
export type SiblingDenialFact = RouteDenialFact | UnpairedDenialFact

/** A whole served read that names no object, of any persona (`actorIdentityReadsOf` picks the actor's own). */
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
export type DenialScope = 'same_object' | 'parent_object' | 'collection_or_role'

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
  requestObjectOf(templateOf(lead), kisLosslessPathOf(probe), probe.query)

/** The capsule's probe when a persona sent it (an anonymous broker row is not an identity). */
function personaProbeOf(
  snapshot: KernelInputSnapshotV1,
): (KisFact & { actorPersona: string }) | null {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || isAnonymousKisFact(snapshot, probe)) return null
  const { actorPersona } = probe
  return actorPersona === null ? null : { ...probe, actorPersona }
}

/**
 * A host-recorded sibling denial names the capsule's probed object: the probe actor ITSELF was refused (401/403) a
 * request naming the probe's own object, which another persona was served on that route.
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
      outcomeIsAuthDenial(foldStatus(d.refused.status)) &&
      isSameObjectDenial(d.routeTemplate, d.refused, d.served) &&
      namesSameObject(probed, requestObjectOf(d.routeTemplate, d.refused.path)),
  )
}

const foldedName = (name: string): string =>
  name.toLowerCase().replaceAll('_', '').replaceAll('-', '')

/**
 * What an id-keyed JSON leaf refers to, by its own key or by the object holding it: `.data.projectId` and `.project.id`
 * both name `project`. `null`: the key states no reference.
 */
function referentOf(leafPath: string): string | null {
  const keys = leafPath.split('.').map(key => key.split('#', 1)[0]!)
  const last = keys.at(-1) ?? ''
  if (last.toLowerCase() === 'id' || last.toLowerCase() === '_id')
    return foldedName(keys.at(-2) ?? '') || null
  if (!last.toLowerCase().endsWith('id')) return null
  // The key must mark `id` as its own word (`projectId`, `project_id`), so `paid` and `valid` state no reference.
  const before = last.at(-3)
  const isOwnWord = last.at(-2) === 'I' || before === '_' || before === '-'
  return isOwnWord ? foldedName(last.slice(0, -2)) || null : null
}

/** The values the probe's own whole JSON answer states as ids, by what each refers to. */
function answeredReferencesOf(
  probe: KisFact,
): readonly (readonly [referent: string, id: string])[] {
  const parsed = probe.responseJson === undefined ? parseJsonSafe(probe.responseBody) : null
  const root: unknown = parsed?.ok === true ? parsed.value : probe.responseJson
  return [...(jsonPathLeaves(root) ?? [])].flatMap(([path, id]) => {
    const referent = referentOf(path)
    // A parsed number past the safe range may stand for several ids.
    const isExact = !isNumericSegment(id) || Number.isSafeInteger(Number(id))
    return referent === null || !isExact ? [] : [[referent, id] as const]
  })
}

/** Places one refusal relative to `probe`; `null`: it says nothing about it. */
function scopeReaderOf(
  lead: CaseLead | RoutedCaseLead,
  probe: KisFact,
): (d: SiblingDenialFact, outcome: WithheldOutcome, party: RefusedParty) => DenialScope | null {
  const probed = probedObjectOfLead(lead, probe)
  const references = answeredReferencesOf(probe)
  const isAnsweredParent = ({ bindings, innermost }: RequestObject): boolean => {
    if (innermost === null) return false
    const collection = foldedName(innermost.slice(1))
    const [value] = bindings.get(innermost) ?? []
    return references.some(
      ([referent, id]) => id === value?.toLowerCase() && collection.startsWith(referent),
    )
  }
  return (d, outcome, party) => {
    const refused = requestObjectOf(d.routeTemplate, d.refused.path)
    if (d.kind === 'unpaired_denial')
      return party === 'self' &&
        foldStatus(d.refused.status).kind === 'forbidden' &&
        refused.bindings.size === 0 &&
        sharesResourceSegment(templateOf(lead), d.routeTemplate)
        ? 'collection_or_role'
        : null
    if (!isSameObjectDenial(d.routeTemplate, d.refused, d.served)) return null
    if (namesSameObject(probed, refused)) return 'same_object'
    if (party === 'peer') return null
    // The other way round: the probe names the refused request's own object on its way to its own.
    if (namesSameObject(refused, probed)) return 'parent_object'
    if (isAnsweredParent(refused) && requestsAgree(probed, refused)) return 'parent_object'
    // A `404` of a listing or an admin page is a route or a record that is not there, never a role line.
    if (outcome !== 'refused' || d.refused.path !== d.served.path) return null
    switch (d.kind) {
      case 'route_denial':
        return 'collection_or_role'
      case 'query_denial':
        return requestsAgree(probed, refused) &&
          sharesResourceSegment(templateOf(lead), d.routeTemplate)
          ? 'collection_or_role'
          : null
      case 'object_denial':
        return null
      default:
        return assertNever(d, 'RouteDenialFact')
    }
  }
}

/**
 * The denials the case file shows for a persona probe, one per `(method, routeTemplate, refused persona, outcome, scope)`,
 * the earliest in broker record order (a 404 never hides a 401/403). A tenantless party is only ever itself, and another
 * tenant's refusal is never this actor's.
 */
function selectDenials(
  { lead, snapshot, observedDenials }: SiblingContext,
  probe: KisFact & { readonly actorPersona: string },
): SelectedDenial[] {
  const tenantOf = new Map(snapshot.personas.map(p => [p.handle, p.tenantRef]))
  const actor = probe.actorPersona
  const actorTenant = probe.actorTenant ?? tenantOf.get(actor) ?? null
  const partyOf = ({ handle, tenantRef }: ReviewerPersona): RefusedParty | null => {
    if (handle === actor) return 'self'
    const tenant = tenantRef ?? tenantOf.get(handle) ?? null
    return actorTenant !== null && tenant === actorTenant ? 'peer' : null
  }
  const scopeOf = scopeReaderOf(lead, probe)
  const picked = new Map<string, SelectedDenial>()
  for (const d of observedDenials) {
    if (d.kind === 'identity_read') continue
    const outcome = denialOutcomeOf(d.refused.status)
    const refusedParty = partyOf(d.refused.persona)
    if (outcome === null || refusedParty === null) continue
    const scope = scopeOf(d, outcome, refusedParty)
    if (scope === null) continue
    const { handle } = d.refused.persona
    const key = `${d.method.toUpperCase()} ${d.routeTemplate} ${handle} ${outcome} ${scope}`
    if (!picked.has(key)) picked.set(key, { key, d, outcome, refusedParty, scope })
  }
  return [...picked.values()]
}

/** The sibling facts a case shows. */
export function shownSiblingsOf(context: SiblingContext): ShownSiblings {
  const { snapshot, observedDenials } = context
  const probe = personaProbeOf(snapshot)
  if (probe === null) return { denials: [], identityReads: [] }
  const reads = observedDenials.flatMap(d => (d.kind === 'identity_read' ? [d.read] : []))
  return {
    denials: selectDenials(context, probe),
    identityReads: actorIdentityReadsOf(snapshot, probe, reads),
  }
}

/** An identity read's evidence: the request and the answer, so a changed answer is a changed key. */
function identityKeyOf(read: KisFact): string {
  const { requestBody, responseBody, responseJson } = read
  const shown = createHash('sha256')
    .update(JSON.stringify([requestBody ?? null, responseBody ?? responseJson ?? null]))
    .digest('hex')
  return `${read.method.toUpperCase()} ${read.path} identity ${shown}`
}

/**
 * The draw-independent keys of every sibling fact `defenseCaseDocOf` shows for the same input, denials and identity reads
 * (host only, never projected).
 */
export function shownDenialKeysOf(context: SiblingContext): readonly string[] {
  const { denials, identityReads } = shownSiblingsOf(context)
  return [...denials.map(({ key }) => key), ...identityReads.map(identityKeyOf)]
}
