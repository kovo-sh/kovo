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
import { isObservedOperation } from '../../kernel/support/observed-operation.ts'
import { inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  decodedRequestOf,
  emptyJsonRootOf,
  isAnonymousKisFact,
  operationKeyOf,
  probedObjectOf,
  servesAnonymously,
} from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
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

/**
 * One recorded `broker_exchanges` row the explore intake reads (record order). `personaHandle` is the host-injected
 * persona (`null`: no host credential); `finalOrigin` the origin that answered. The recorded wire planes read as on a
 * sealed fact: an absent request body names no protocol operation, an absent response body counts as served data.
 */
export interface ExploreExchangeRow extends Pick<
  KisFact,
  'requestHeaders' | 'requestBody' | 'responseHeaders' | 'responseBody'
> {
  readonly id: string
  readonly origin: string
  readonly finalOrigin: string | null
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle: string | null
  readonly status: number | null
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

/** What one recorded request names: its concrete path and, on a multiplexed endpoint, its calls and their object. */
interface ExploreTarget {
  readonly path: string
  /** The protocol calls the request carries; empty: REST, or a request naming no observed operation (the whole path). */
  readonly calls: readonly string[]
  /** The object identity on the operation: the path plus `probedObjectOf`. */
  readonly objectKey: string
  /** Every scalar the decoded arguments name; `null`: no narrower object than the path. */
  readonly values: ReadonlySet<string> | null
}
/** A persona's first explore exchange of one kind (served / refused) on a concrete object of an operation. */
interface ExploreHit {
  readonly id: string
  readonly target: ExploreTarget
}
/** Per-operation explore wire facts (first exchange per persona and concrete object, broker record order). */
interface ExploreOperation extends LeadOperation {
  readonly served: Map<string, ExploreHit[]>
  /** Every refused exchange per persona on a distinct concrete object (the judged gate credits only the probed one). */
  readonly refused: Map<string, ExploreHit[]>
  /** Anonymous serves on the operation's method and template, whichever protocol operation each one named. */
  readonly anonServed: ExploreTarget[]
}

const originOrNull = (raw: string | null): string | null =>
  raw !== null && URL.canParse(raw) ? leadOrigin(new URL(raw).origin) : null

/** Broker rows belong to no capsule: the shared wire facts read them beside no claim and no host mint. */
const NO_CAPSULE: KernelInputSnapshotV1 = {
  schemaVersion: 1,
  oracle: 'explore_unproved',
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  failedStage: null,
  facts: [],
  personas: [],
  claims: { probe: '', anonControls: [], controls: [], transcript: null },
  canaries: [],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'explore_unproved' },
}

function factOf(row: ExploreExchangeRow, origin: string, status: number): KisFact {
  const [target = ''] = row.pathAndQuery.split('#', 1)
  const cut = target.indexOf('?')
  return {
    exchangeId: row.id,
    seq: null,
    origin,
    method: row.method,
    path: cut === -1 ? target : target.slice(0, cut),
    ...(cut === -1 ? {} : { query: Object.fromEntries(new URLSearchParams(target.slice(cut))) }),
    ...(row.requestHeaders ? { requestHeaders: row.requestHeaders } : {}),
    requestBody: row.requestBody,
    status,
    ...(row.responseHeaders ? { responseHeaders: row.responseHeaders } : {}),
    ...(row.responseBody === undefined ? {} : { responseBody: row.responseBody }),
    actorPersona: row.personaHandle,
    actorTenant: null,
  }
}

/** The protocol calls of a request (GraphQL root fields, batch entries); empty when it names no observed operation. */
function callsOf(f: KisFact): readonly string[] {
  const decoded = decodedRequestOf(f)
  if (protocolOpIdOf(decoded.opId) === '' || !isObservedOperation(decoded)) return []
  const slots = inspectGraphqlRequestSlots({
    origin: f.origin,
    method: f.method,
    path: f.path,
    ...(f.query ? { query: f.query } : {}),
    ...(f.requestHeaders ? { headers: f.requestHeaders } : {}),
    body: f.requestBody,
  })
  if (slots === null) return decoded.subOperations ?? [decoded.opId]
  if (slots.some(s => s.truncated)) return []
  return slots.flatMap(s =>
    s.rootSelections.length === 0 ? [s.opId] : s.rootSelections.map(r => `${s.type}:${r.field}`),
  )
}

function targetOf(f: KisFact): ExploreTarget {
  const calls = callsOf(f)
  const object = calls.length === 0 ? { kind: 'path' as const } : probedObjectOf(NO_CAPSULE, f)
  const objectKey = JSON.stringify([f.path, object])
  if (object.kind === 'path') return { path: f.path, calls, objectKey, values: null }
  const values = new Set<string>()
  JSON.parse(object.key, (_key, v: unknown) => {
    if (v === null || typeof v !== 'object') values.add(String(v))
    return v
  })
  return { path: f.path, calls, objectKey, values }
}

/**
 * The anonymous serve may have read the hit's object. Two requests on one path are different only when they share no
 * call, or when each names an argument value the other does not: one object spelled as an inline literal, a variable or
 * under an alias stays one object, and a request the host cannot decode stands for the whole path (fail closed).
 */
function mayServeSameObject(anon: ExploreTarget, hit: ExploreTarget): boolean {
  if (anon.path !== hit.path) return false
  if (anon.calls.length > 0 && hit.calls.length > 0 && !anon.calls.some(c => hit.calls.includes(c)))
    return false
  const [a, h] = [anon.values, hit.values]
  if (a === null || h === null) return true
  return [...a].every(v => h.has(v)) || [...h].every(v => a.has(v))
}

/**
 * A 2xx that answered the persona. On a protocol call a `200` may carry the refusal in its envelope (GraphQL
 * `errors[]`): that is no serve. An empty collection is an answer.
 */
const answersPersona = (f: KisFact, { calls }: ExploreTarget): boolean =>
  calls.length === 0 || servesAnonymously(f) || emptyJsonRootOf(f) !== null

/** Record the persona's exchange unless one of the same kind is already kept for that concrete object. */
function keepHit(hits: Map<string, ExploreHit[]>, persona: string, hit: ExploreHit): void {
  const kept = hits.get(persona)
  if (kept === undefined) hits.set(persona, [hit])
  else if (!kept.some(h => h.target.objectKey === hit.target.objectKey)) kept.push(hit)
}

function exploreOperationsOf(rows: Iterable<ExploreExchangeRow>): ExploreOperation[] {
  const ops = new Map<string, ExploreOperation>()
  const anonServedOn = new Map<string, ExploreTarget[]>()
  for (const row of rows) {
    const origin = originOrNull(row.origin)
    const status = row.status
    if (origin === null || status === null) continue
    if (row.finalOrigin !== null && originOrNull(row.finalOrigin) !== origin) continue
    const served = is2xx(status)
    if (!served && !isDenied(status)) continue
    const fact = factOf(row, origin, status)
    const target = targetOf(fact)
    const endpointKey = canonicalLeadOperationKey(fact.method, fact.path)
    const endpoint = `${origin} ${endpointKey}`
    const anonServed = anonServedOn.get(endpoint) ?? []
    anonServedOn.set(endpoint, anonServed)
    // An anonymous 401/403 proves authentication only, never per-principal authorization: no witness.
    if (row.personaHandle === null || isAnonymousKisFact(NO_CAPSULE, fact)) {
      if (servesAnonymously(fact)) anonServed.push(target)
      continue
    }
    if (served && !answersPersona(fact, target)) continue
    const operationKey = target.calls.length === 0 ? endpointKey : operationKeyOf(fact, null)
    const op = `${origin} ${operationKey}`
    const o = ops.get(op) ?? {
      origin,
      operationKey,
      served: new Map(),
      refused: new Map(),
      anonServed,
    }
    ops.set(op, o)
    keepHit(served ? o.served : o.refused, row.personaHandle, { id: row.id, target })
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
 * An operation is keyed by its decoded protocol call (`operationKeyOf`), so the calls of one `/graphql` endpoint are
 * siblings, never one operation. It admits iff a host-credentialed persona was served 2xx on a concrete object no
 * anonymous exchange may have been served (`mayServeSameObject`; a template-erased sibling object never vetoes), and both
 * principal-differentiating witnesses hold: ANOTHER authenticated persona was refused 401/403 on the same operation (the
 * app enforces per-principal authorization there), and the served persona itself was refused on a sibling operation
 * another persona was served (it is a restricted principal). An anonymous refusal alone proves authentication, never
 * authorization (an auth-gated self route served to every persona is no lead). Operations a judged attempt or a Tier 1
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
      const refusals = [...o.refused].flatMap(([other, hits]) => (other !== persona ? hits : []))
      if (refusals.length === 0 || !isRefusedOnSibling(all, o, persona)) return []
      const sameObject = refusals.some(r => r.target.objectKey === hit.target.objectKey)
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
