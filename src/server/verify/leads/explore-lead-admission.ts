/**
 * Phase-1-close explore intake: live authenticated 2xx explore hits no prove round sealed -> open `verification_leads`
 * rows. Sibling of the wire selector (`lead-admission.ts`), which imports the
 * operation identity and the fact -> wire-outcome adapter defined here (this module takes only types from it: no
 * runtime cycle). Every status is read through the canonical fold (`protocol/wire-outcome.ts`).
 * Pure, synchronous, zero I/O over the run's recorded broker rows.
 */
import { mintVerificationLead, type UnprovedExploreLead } from '../../../lead.ts'
import { canonicalRouteKeyOf, leadOperationKeyCovers } from '../../core/url/lead-operation-key.ts'
import { isObservedOperation } from '../../kernel/support/observed-operation.ts'
import { inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import {
  authDenialOf,
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  type OutcomeExchange,
} from '../../protocol/wire-outcome.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  decodedRequestOf,
  emptyJsonRootOf,
  isAnonymousKisFact,
  isTypedForbiddenFact,
  operationKeyOf,
  probedObjectOf,
  servesAnonymously,
} from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { ConfirmedLeadOperation, LeadOperation } from './lead-admission.ts'

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

/** The recorded request target of a fact. */
export function pathAndQueryOf(f: KisFact): string {
  const query = new URLSearchParams(f.query ?? {}).toString()
  return query ? `${f.path}?${query}` : f.path
}

/** A recorded fact as the raw exchange the canonical wire fold reads. */
export const outcomeExchangeOf = (f: KisFact): OutcomeExchange => ({
  status: f.status,
  origin: f.origin,
  method: f.method,
  pathAndQuery: pathAndQueryOf(f),
  requestHeaders: f.requestHeaders,
  requestBody: typeof f.requestBody === 'string' ? f.requestBody : undefined,
  requestJson: typeof f.requestBody === 'string' ? undefined : f.requestBody,
  responseHeaders: f.responseHeaders,
  responseBody: f.responseBody,
  responseJson: f.responseJson,
})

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
  /** The GraphQL document(s) the request asked, token-exact; `null` on any other transport. */
  readonly document: string | null
}
/** A persona's first explore exchange of one kind (served / refused) on a concrete object of an operation. */
interface ExploreHit {
  readonly id: string
  readonly target: ExploreTarget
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

/** The protocol calls of a request (GraphQL root fields, batch entries); none when it names no observed operation. */
function callsOf(f: KisFact): Pick<ExploreTarget, 'calls' | 'document'> {
  const none = { calls: [], document: null }
  const decoded = decodedRequestOf(f)
  if (protocolOpIdOf(decoded.opId) === '' || !isObservedOperation(decoded)) return none
  const slots = inspectGraphqlRequestSlots({
    origin: f.origin,
    method: f.method,
    path: f.path,
    ...(f.query ? { query: f.query } : {}),
    ...(f.requestHeaders ? { headers: f.requestHeaders } : {}),
    body: f.requestBody,
  })
  if (slots === null) return { calls: decoded.subOperations ?? [decoded.opId], document: null }
  if (slots.some(s => s.truncated)) return none
  return {
    calls: slots.flatMap(s =>
      s.rootSelections.length === 0 ? [s.opId] : s.rootSelections.map(r => `${s.type}:${r.field}`),
    ),
    document: JSON.stringify(slots.map(s => s.canonicalSignature)),
  }
}

function targetOf(f: KisFact): ExploreTarget {
  const { calls, document } = callsOf(f)
  const object = calls.length === 0 ? { kind: 'path' as const } : probedObjectOf(NO_CAPSULE, f)
  const objectKey = JSON.stringify([f.path, object])
  if (object.kind === 'path') return { path: f.path, calls, objectKey, values: null, document }
  const values = new Set<string>()
  JSON.parse(object.key, (_key, v: unknown) => {
    if (v === null || typeof v !== 'object') values.add(String(v))
    return v
  })
  return { path: f.path, calls, objectKey, values, document }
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

/** What the recorded wire answered: `login`, a redirect to a login / SSO sink; `other`, nothing this intake reads. */
type ExploreReading = 'served' | 'refused' | 'refused_document' | 'login' | 'other'
function readingOf(f: KisFact): ExploreReading {
  const denial = authDenialOf(foldOutcome(outcomeExchangeOf(f)))
  if (denial.kind === 'denied')
    switch (denial.basis) {
      case 'wire_status':
        return 'refused'
      case 'auth_redirect':
        return 'login'
      case 'envelope':
        // Only a clean typed code refuses: a denial read out of an untyped body stays the 2xx it was sent as.
        if (isTypedForbiddenFact(f)) return 'refused_document'
        break
      default:
        return assertNever(denial.basis, 'DenialBasis')
    }
  return outcomeIsOk(foldStatus(f.status)) ? 'served' : 'other'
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
  const anonServedOn = new Map<string, ExploreTarget[]>()
  const challenges: LoginChallenge[] = []
  // Per concrete object: whether an anonymous request was refused there, and when each persona was last served there.
  const anonRefused = new Set<string>()
  const lastServed = new Map<string, { principal: string; object: string; at: number }>()
  let at = 0
  for (const row of rows) {
    at += 1
    const origin = originOrNull(row.origin)
    const status = row.status
    if (origin === null || status === null) continue
    if (row.finalOrigin !== null && originOrNull(row.finalOrigin) !== origin) continue
    const fact = factOf(row, origin, status)
    const reading = readingOf(fact)
    if (reading === 'other') continue
    const served = reading === 'served'
    const target = targetOf(fact)
    const endpointKey = canonicalRouteKeyOf(fact.method, fact.path, { kind: 'rest' })
    const endpoint = `${origin} ${endpointKey}`
    const anonServed = anonServedOn.get(endpoint) ?? []
    anonServedOn.set(endpoint, anonServed)
    const object = JSON.stringify([endpoint, target.objectKey])
    // An anonymous refusal proves authentication only, never per-principal authorization: no witness.
    if (row.personaHandle === null || isAnonymousKisFact(NO_CAPSULE, fact)) {
      if (!served) anonRefused.add(object)
      else if (servesAnonymously(fact)) anonServed.push(target)
      continue
    }
    if (served && !answersPersona(fact, target)) continue
    // A refused document the host cannot name refuses nothing it could compare.
    if (reading === 'refused_document' && target.calls.length === 0) continue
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
    const persona = row.personaHandle
    const scope = reading === 'refused_document' ? 'document' : 'operation'
    const hit: ExploreHit = { id: row.id, target, scope }
    if (reading === 'login') challenges.push({ operation: o, persona, hit, at })
    else keepHit(served ? o.served : o.refused, persona, hit)
    const principal = JSON.stringify([origin, persona])
    if (served) lastServed.set(JSON.stringify([principal, object]), { principal, object, at })
  }
  // An expired session is bounced to the login page everywhere, so a bounce alone refuses no one. It is the persona's own
  // refusal once the persona is served, later, an object an anonymous request was refused: its session was live.
  const liveUntil = new Map<string, number>()
  for (const s of lastServed.values())
    if (anonRefused.has(s.object))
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
 * `forbidden` envelope of the same document, or a login redirect of a session proven live (`readingOf`). Operations a judged attempt or a Tier 1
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
