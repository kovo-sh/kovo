/**
 * Phase-1-close explore intake: live authenticated 2xx explore hits no prove round sealed -> open `verification_leads`
 * rows. Sibling of the wire selector (`lead-admission.ts`), which imports the
 * operation identity defined here (this module takes only types from it: no
 * runtime cycle). Every row is read as its decoded wire (`run-wire-rows.ts`).
 * Pure, synchronous, zero I/O over the run's recorded broker rows.
 */
import { mintVerificationLead, type UnprovedExploreLead } from '../../../lead.ts'
import { leadOperationKeyCovers } from '../../core/url/lead-operation-key.ts'
import type { ConfirmedLeadOperation, LeadOperation } from './lead-admission.ts'
import { decodedWireOf, namesObjectOf, type WireRow, type WireTarget } from './run-wire-rows.ts'

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

/** Same origin, and either operation key covers the other (template-aware both ways, opId-aware). */
export const sameLeadOperation = (a: LeadOperation, b: LeadOperation): boolean =>
  a.origin === b.origin &&
  (leadOperationKeyCovers(a.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, a.operationKey))

/**
 * One recorded `broker_exchanges` row with its wire planes. `personaHandle` is the host-injected
 * persona (`null`: no host credential); `finalOrigin` the origin that answered. The recorded wire planes read as on a
 * sealed fact: an absent request body names no protocol operation, an absent response body counts as served data.
 */
export interface ExploreExchangeRow extends WireRow {
  readonly id: string
  readonly finalOrigin: string | null
  readonly personaHandle: string | null
}
export interface UnprovedExploreSelectionInput {
  /** Read once, in record order: the caller may hydrate each row's bodies lazily (none is retained). */
  readonly rows: Iterable<ExploreExchangeRow>
  /** Operations a sealed prove attempt already settled (`WireLeadAccumulator.attemptedOperations`). */
  readonly attempted: readonly LeadOperation[]
  readonly confirmed: readonly ConfirmedLeadOperation[]
}
/** Why a served explore operation did not become a lead (finite, secret-free). */
export type ExploreLeadDrop =
  | 'operation_anon_2xx'
  | 'no_denial_witness'
  | 'operation_already_confirmed'
  | 'operation_prove_attempted'
export interface UnprovedExploreSelection {
  readonly leads: readonly UnprovedExploreLead[]
  readonly drops: ReadonlyMap<ExploreLeadDrop, number>
}

/** A persona's first explore exchange of one kind (served / refused) on a concrete object of an operation. */
interface ExploreHit {
  readonly id: string
  readonly target: WireTarget
  /**
   * What a refusal speaks for: the operation, or (a typed envelope inside a `2xx`) only the document it answered, since
   * one forbidden field refuses the whole GraphQL document. A served hit is always `operation`.
   */
  readonly scope: 'operation' | 'document'
}
/** A login redirect answered to a persona: a refusal only once its session is proven live afterwards. */
interface LoginChallenge {
  readonly operation: ExploreOperation
  readonly persona: string
  readonly hit: ExploreHit
  readonly at: number
}
/** A persona's last serve of one exact object; `place` is its endpoint and concrete path. */
interface PersonaServe {
  readonly principal: string
  readonly place: string
  readonly target: WireTarget
  readonly at: number
}
/** Per-operation explore wire facts (first exchange per persona and concrete object, broker record order). */
interface ExploreOperation extends LeadOperation {
  readonly served: Map<string, ExploreHit[]>
  /** Every refused exchange per persona on a distinct concrete object (the judged gate credits only the probed one). */
  readonly refused: Map<string, ExploreHit[]>
  /** Anonymous serves on the operation's method and template, whichever protocol operation each one named. */
  readonly anonServed: WireTarget[]
}

const originOrNull = (raw: string | null): string | null =>
  raw !== null && URL.canParse(raw) ? leadOrigin(new URL(raw).origin) : null

/**
 * The anonymous serve may have read the hit's object. Two requests on one path are different only when they share no
 * call, or when each names an argument value the other does not: one object spelled as an inline literal, a variable or
 * under an alias stays one object, and a request the host cannot decode stands for the whole path (fail closed).
 */
function mayServeSameObject(anon: WireTarget, hit: WireTarget): boolean {
  if (anon.path !== hit.path) return false
  if (anon.calls.length > 0 && hit.calls.length > 0 && !anon.calls.some(c => hit.calls.includes(c)))
    return false
  const [a, h] = [anon.values, hit.values]
  if (a === null || h === null) return true
  return [...a].every(v => h.has(v)) || [...h].every(v => a.has(v))
}

/** The refusal speaks about what `served` asked. */
const refusesAskOf = (refusal: ExploreHit, served: ExploreHit): boolean =>
  refusal.scope === 'operation' || refusal.target.document === served.target.document

/** Record the persona's exchange unless one of the same kind is already kept for that concrete object and document. */
function keepHit(hits: Map<string, ExploreHit[]>, persona: string, hit: ExploreHit): void {
  const kept = hits.get(persona)
  if (kept === undefined) hits.set(persona, [hit])
  else if (
    !kept.some(
      h =>
        h.scope === hit.scope &&
        h.target.objectKey === hit.target.objectKey &&
        h.target.document === hit.target.document,
    )
  )
    kept.push(hit)
}

function exploreOperationsOf(rows: Iterable<ExploreExchangeRow>): ExploreOperation[] {
  const ops = new Map<string, ExploreOperation>()
  const anonServedOn = new Map<string, WireTarget[]>()
  const challenges: LoginChallenge[] = []
  // Per endpoint and concrete path: each request an anonymous sender was refused, by its exact object.
  const anonRefused = new Map<string, Map<string, WireTarget>>()
  // When each persona was last served each exact object.
  const lastServed = new Map<string, PersonaServe>()
  let at = 0
  for (const row of rows) {
    at += 1
    const origin = originOrNull(row.origin)
    if (origin === null) continue
    if (row.finalOrigin !== null && originOrNull(row.finalOrigin) !== origin) continue
    const wire = decodedWireOf(row)
    if (wire === null) continue
    const { reading, target, endpointKey, operationKey } = wire
    if (reading === 'other' || reading === 'unanswered') continue
    const served = reading === 'served'
    const endpoint = `${origin} ${endpointKey}`
    const anonServed = anonServedOn.get(endpoint) ?? []
    anonServedOn.set(endpoint, anonServed)
    const place = JSON.stringify([endpoint, target.path])
    // An anonymous refusal proves authentication only, never per-principal authorization: no witness.
    if (row.personaHandle === null || wire.isAnonymous) {
      if (!served) {
        const refusedThere = anonRefused.get(place) ?? new Map<string, WireTarget>()
        anonRefused.set(place, refusedThere.set(target.objectKey, target))
      } else if (wire.servesAnonymously) anonServed.push(target)
      continue
    }
    // A refused document the host cannot name refuses nothing it could compare.
    if (reading === 'refused_document' && target.calls.length === 0) continue
    const op = `${origin} ${operationKey}`
    const o = ops.get(op) ?? {
      origin,
      operationKey,
      served: new Map(),
      refused: new Map(),
      anonServed,
    }
    ops.set(op, o)
    const persona = row.personaHandle
    const scope = reading === 'refused_document' ? 'document' : 'operation'
    const hit: ExploreHit = { id: row.id, target, scope }
    if (reading === 'login') challenges.push({ operation: o, persona, hit, at })
    else keepHit(served ? o.served : o.refused, persona, hit)
    const principal = JSON.stringify([origin, persona])
    if (served)
      lastServed.set(JSON.stringify([principal, place, target.objectKey]), {
        principal,
        place,
        target,
        at,
      })
  }
  // An expired session is bounced to the login page everywhere, so a bounce alone refuses no one. It is the persona's own
  // refusal once the persona is served, later, an object an anonymous request was refused: its session was live. Whether
  // both name one object is the judged gate's rule (`namesObjectOf`), never key equality: a view argument is no object.
  const liveUntil = new Map<string, number>()
  for (const s of lastServed.values())
    if ([...(anonRefused.get(s.place)?.values() ?? [])].some(r => namesObjectOf(r, s.target)))
      liveUntil.set(s.principal, Math.max(s.at, liveUntil.get(s.principal) ?? 0))
  for (const c of challenges)
    if ((liveUntil.get(JSON.stringify([c.operation.origin, c.persona])) ?? 0) > c.at)
      keepHit(c.operation.refused, c.persona, c.hit)
  return [...ops.values()]
}

/**
 * The persona was refused on ANOTHER operation of `o`'s origin where a different persona was served 2xx (the app
 * differentiates principals there). It only qualifies the lead: the refusal itself is of another operation, so it is
 * never cited beside the probe; the case file reads it through the run's denial index with its object relation.
 */
function isRefusedOnSibling(
  all: readonly ExploreOperation[],
  o: ExploreOperation,
  persona: string,
): boolean {
  return all.some(
    s =>
      s !== o &&
      s.origin === o.origin &&
      (s.refused.get(persona) ?? []).some(refusal =>
        [...s.served].some(
          ([p, hits]) => p !== persona && hits.some(hit => refusesAskOf(refusal, hit)),
        ),
      ),
  )
}

/**
 * Phase-1-close intake of live authenticated 2xx explore hits no prove round sealed (a worker that skipped `--prove`).
 * An operation is keyed by its decoded protocol call (`operationKeyOf`), so the calls of one `/graphql` endpoint are
 * siblings, never one operation. It admits iff a host-credentialed persona was served 2xx on a concrete object no
 * anonymous exchange may have been served (`mayServeSameObject`; a template-erased sibling object never vetoes), and both
 * principal-differentiating witnesses hold: ANOTHER authenticated persona was refused on the same operation (the
 * app enforces per-principal authorization there), and the served persona itself was refused on a sibling operation
 * another persona was served (it is a restricted principal). An anonymous refusal alone proves authentication, never
 * authorization (an auth-gated self route served to every persona is no lead). A refusal is a 401/403, a clean typed
 * `forbidden` envelope of the same document, or a login redirect of a session proven live (`WireReading`). Operations a judged attempt or a Tier 1
 * confirmation already covers drop (template-aware). One lead per operation, probing the first qualifying hit whose own
 * concrete object another persona was refused (the object the judged gate credits), else the first qualifying hit;
 * every qualifying operation persists.
 * Pure, zero I/O; never a finding (the lead carries no snapshot, so it stays Tier 3 Suspected).
 */
export function selectUnprovedExploreLeads(
  input: UnprovedExploreSelectionInput,
): UnprovedExploreSelection {
  const drops = new Map<ExploreLeadDrop, number>()
  const count = (reason: ExploreLeadDrop): void =>
    void drops.set(reason, (drops.get(reason) ?? 0) + 1)
  const all = exploreOperationsOf(input.rows)
  const leads: UnprovedExploreLead[] = []
  for (const o of all) {
    if (o.served.size === 0) continue
    const nonPublic = [...o.served].flatMap(([persona, hits]) =>
      hits
        .filter(hit => !o.anonServed.some(anon => mayServeSameObject(anon, hit.target)))
        .map(hit => ({ persona, hit })),
    )
    if (nonPublic.length === 0) {
      count('operation_anon_2xx')
      continue
    }
    const qualifying = nonPublic.flatMap(({ persona, hit }) => {
      const refusals = [...o.refused].flatMap(([other, hits]) =>
        other === persona ? [] : hits.filter(refusal => refusesAskOf(refusal, hit)),
      )
      if (refusals.length === 0 || !isRefusedOnSibling(all, o, persona)) return []
      const sameObject = refusals.some(r => namesObjectOf(r.target, hit.target))
      return [{ probe: hit.id, denials: refusals.map(r => r.id), sameObject }]
    })
    const witnessed = qualifying.find(q => q.sameObject) ?? qualifying[0]
    if (witnessed === undefined) count('no_denial_witness')
    else if (input.confirmed.some(c => sameLeadOperation(c, o)))
      count('operation_already_confirmed')
    else if (input.attempted.some(a => sameLeadOperation(a, o))) count('operation_prove_attempted')
    else
      leads.push(
        mintVerificationLead({
          admitClass: 'explore_unproved',
          origin: o.origin,
          operationKey: o.operationKey,
          family: 'explore_unproved',
          oracle: 'explore_unproved',
          reasonCode: null,
          probeExchangeId: witnessed.probe,
          witnesses: [
            { kind: 'explore_served_2xx', exchangeIds: [witnessed.probe, ...witnessed.denials] },
          ],
          kisSnapshotId: null,
          missingFact: null,
        }),
      )
  }
  return { leads, drops }
}
