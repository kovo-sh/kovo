/**
 * Phase-1-close explore intake: live authenticated 2xx explore hits no prove round sealed -> open `verification_leads`
 * rows. Sibling of the wire selector (`lead-admission.ts`), which imports the
 * operation identity and status predicates defined here (this module takes only types from it: no runtime cycle).
 * Pure, synchronous, zero I/O over the run's recorded broker rows.
 */
import { mintVerificationLead, type UnprovedExploreLead } from '../../../lead.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../../core/url/lead-operation-key.ts'
import type { ConfirmedLeadOperation, LeadOperation } from './lead-admission.ts'

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

export const is2xx = (s: number): boolean => s >= 200 && s <= 299
export const isDenied = (s: number): boolean => s === 401 || s === 403
/** Same origin, and either operation key covers the other (template-aware both ways, opId-aware). */
export const sameLeadOperation = (a: LeadOperation, b: LeadOperation): boolean =>
  a.origin === b.origin &&
  (leadOperationKeyCovers(a.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, a.operationKey))

/** RFC 9110 `204 No Content` / `205 Reset Content`: a 2xx that by definition serves no representation. */
const isNoContent = (s: number): boolean => s === 204 || s === 205

/**
 * One recorded `broker_exchanges` row the explore intake reads (record order). `personaHandle` is the host-injected
 * persona (`null`: no host credential); `finalOrigin` the origin that answered.
 */
export interface ExploreExchangeRow {
  readonly id: string
  readonly origin: string
  readonly finalOrigin: string | null
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle: string | null
  readonly status: number | null
}
export interface UnprovedExploreSelectionInput {
  readonly rows: readonly ExploreExchangeRow[]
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

/** A persona's first explore exchange of one kind (served / refused) on a concrete pathname of an operation. */
interface ExploreHit {
  readonly id: string
  readonly path: string
}
/** Per-operation explore wire facts (first exchange per persona and concrete path, broker record order). */
interface ExploreOperation extends LeadOperation {
  readonly op: string
  readonly served: Map<string, ExploreHit[]>
  /** Every refused exchange per persona on a distinct concrete path (the judged gate credits only the probed object). */
  readonly refused: Map<string, ExploreHit[]>
  /** Concrete pathnames an anonymous caller was served a representation on (never a `204`/`205`). */
  readonly anonServedPaths: Set<string>
}

const originOrNull = (raw: string | null): string | null =>
  raw !== null && URL.canParse(raw) ? leadOrigin(new URL(raw).origin) : null

/** Record the persona's exchange unless one of the same kind is already kept for that concrete path. */
function keepHit(hits: Map<string, ExploreHit[]>, persona: string, hit: ExploreHit): void {
  const kept = hits.get(persona)
  if (kept === undefined) hits.set(persona, [hit])
  else if (!kept.some(h => h.path === hit.path)) kept.push(hit)
}

function exploreOperationsOf(rows: readonly ExploreExchangeRow[]): ExploreOperation[] {
  const ops = new Map<string, ExploreOperation>()
  for (const row of rows) {
    const origin = originOrNull(row.origin)
    const status = row.status
    if (origin === null || status === null) continue
    if (row.finalOrigin !== null && originOrNull(row.finalOrigin) !== origin) continue
    const served = is2xx(status)
    if (!served && !isDenied(status)) continue
    const cut = row.pathAndQuery.search(/[?#]/)
    const path = cut === -1 ? row.pathAndQuery : row.pathAndQuery.slice(0, cut)
    const operationKey = canonicalLeadOperationKey(row.method, path)
    const op = `${origin} ${operationKey}`
    let o = ops.get(op)
    if (o === undefined) {
      o = {
        op,
        origin,
        operationKey,
        served: new Map(),
        refused: new Map(),
        anonServedPaths: new Set(),
      }
      ops.set(op, o)
    }
    const persona = row.personaHandle
    if (persona === null) {
      // An anonymous 401/403 proves authentication only, never per-principal authorization: no witness.
      if (served && !isNoContent(status)) o.anonServedPaths.add(path)
      continue
    }
    keepHit(served ? o.served : o.refused, persona, { id: row.id, path })
  }
  return [...ops.values()]
}

/**
 * The persona received a 401/403 on ANOTHER operation of `o`'s origin where a different persona was served 2xx (the app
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
      s.refused.has(persona) &&
      [...s.served.keys()].some(p => p !== persona),
  )
}

/**
 * Phase-1-close intake of live authenticated 2xx explore hits no prove round sealed (a worker that skipped `--prove`).
 * An operation admits iff a host-credentialed persona was served 2xx on a concrete path no anonymous exchange was served
 * a representation on (a public object; a template-erased sibling object never vetoes), and both principal-differentiating witnesses hold: ANOTHER authenticated persona was refused 401/403 on
 * the same operation (the app enforces per-principal authorization there), and the served persona itself was refused
 * on a sibling operation another persona was served (it is a restricted principal). An anonymous refusal alone proves
 * authentication, never authorization (an auth-gated self route served to every persona is no lead). Operations a
 * judged attempt or a Tier 1 confirmation
 * already covers drop (template-aware). One lead per operation, probing the first qualifying hit whose own concrete path
 * another persona was refused (the object the judged gate credits), else the first qualifying hit; every qualifying
 * operation persists.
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
      hits.filter(hit => !o.anonServedPaths.has(hit.path)).map(hit => ({ persona, hit })),
    )
    if (nonPublic.length === 0) {
      count('operation_anon_2xx')
      continue
    }
    const qualifying = nonPublic.flatMap(({ persona, hit }) => {
      const refusals = [...o.refused].flatMap(([other, hits]) => (other !== persona ? hits : []))
      if (refusals.length === 0 || !isRefusedOnSibling(all, o, persona)) return []
      const sameObject = refusals.some(r => r.path === hit.path)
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
