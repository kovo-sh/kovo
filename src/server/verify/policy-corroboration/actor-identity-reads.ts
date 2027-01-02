/**
 * Which recorded reads show who the application says a persona is (the probe's actor, the persona a reference of the
 * probed record names, a counterparty the capsule attests, or, with neither, any other recorded account): a profile, a session bootstrap, a settings document. Selected by structure and value alone, never by a route or a field name: a whole served read that names no
 * object (`isSelectorlessRead`) answering one document (a JSON record, a JSON listing of records, or any other text, e.g.
 * a server-rendered page), where either
 *   - it states one of the persona's attested identities (JSON: in a standalone record, or a distinctive one in every record
 *     it lists: a directory of several users names them all, so it names nobody) and no other persona read it, or
 *   - another persona was answered a different document for the same request.
 * A read addressed by a query alone, or by the persona's own id, counts when its root record states the persona's own
 * identity (`selfReadAddressOf`); one a query addressed must also have been answered so to nobody else.
 * So does the answer that signed the persona in (`sign-in-answer.ts`), shown without the request that carried its secret.
 * Another handle of the same attested account (`sharesAccount`) is no other persona: the two are answered alike.
 * One read per request. A fork's state may have moved since it was copied, so the probe's own universe is preferred, then
 * the live target, then any other fork; within one, broker record order.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { boundedContains } from '../../kernel/support/bounded-contains.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { isPlainObj, parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { isJsonText } from '../replay/kis-wire-fidelity.ts'
import { sameUniverse, stateUniverseOf } from './fork-universe-scope.ts'
import { perFact } from './per-fact-memo.ts'
import type { OwnerReference } from './pre-write-owner.ts'
import {
  isSelectorlessRead,
  namingIdentitiesOf,
  selfReadAddressOf,
  standaloneRecordsOf,
} from './prober-recipient.ts'
import { accountHandlesOf, sharesAccount } from './shared-account.ts'
import { isSignInAnswer } from './sign-in-answer.ts'
import { isAnonymousKisFact } from './wire-facts.ts'

/** The whole request, its query in name order: one endpoint may multiplex many calls told apart by their body. */
const requestKeyOf = (f: KisFact): string => {
  // A stable sort: the copies of a repeated name keep their wire order.
  const query = kisQueryPairsOf(f).toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return JSON.stringify([f.method.toUpperCase(), f.path, query, f.requestBody ?? null])
}

const answerOf = (f: KisFact): string => f.responseBody ?? JSON.stringify(f.responseJson)

/** The whole answer as text when it is no JSON at all; `null` for JSON, an empty body and binary bytes. */
const plainTextOf = ({ responseBody, responseJson, responseBinary }: KisFact): string | null => {
  if (responseJson !== undefined || responseBinary !== undefined) return null
  if (responseBody === undefined || responseBody.trim() === '') return null
  // `parseJsonSafe` gives up on a document past its ceiling, which `isJsonText` still tells from plain text.
  const isJson = parseJsonSafe(responseBody).ok || isJsonText(responseBody)
  return isJson ? null : responseBody
}

type JsonRecord = Readonly<Record<string, unknown>>

const recordsIn = (node: unknown): readonly JsonRecord[] | null =>
  Array.isArray(node) && node.every(isPlainObj) ? node : null

/**
 * The records a JSON answer lists: a top-level array's, or those of every array directly in its root record. `null` when it
 * is neither a record nor an array of records alone. An empty array is a listing too: it says the persona holds none.
 */
const listingRecordsOf = perFact((f): readonly JsonRecord[] | null => {
  const parsed = f.responseJson === undefined ? parseJsonSafe(f.responseBody) : null
  const root: unknown = parsed?.ok === true ? parsed.value : f.responseJson
  return isPlainObj(root)
    ? Object.values(root).flatMap(value => recordsIn(value) ?? [])
    : recordsIn(root)
})

const universeRankOf = (probe: KisFact, read: KisFact): number => {
  const universe = stateUniverseOf(read)
  if (sameUniverse(stateUniverseOf(probe), universe)) return 0
  return universe.kind === 'canonical' ? 1 : 2
}

type PersonaProbe = KisFact & { readonly actorPersona: string }

/** The reads among `reads` (any persona's, in broker record order) that show `persona` to itself. */
function identityReadsOf(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  persona: string,
  ownIds: ReadonlySet<string>,
  reads: readonly KisFact[],
): readonly KisFact[] {
  const origin = normalizeOrigin(probe.origin)
  const probed = requestKeyOf(probe)
  const elsewhere = reads.filter(
    f => normalizeOrigin(f.origin) === origin && requestKeyOf(f) !== probed,
  )
  const documents = elsewhere.filter(
    f => isSelectorlessRead(f) && (listingRecordsOf(f) !== null || plainTextOf(f) !== null),
  )
  const attested = namingIdentitiesOf(snapshot, persona)
  // In running text or a listing a bare number is a count or a price as much as an id: only a distinctive identity names.
  const distinctive = [...attested].filter(identity => !isNumericSegment(identity))
  const isOther = ({ actorPersona }: KisFact): boolean =>
    actorPersona === null || !sharesAccount(snapshot, persona, actorPersona)
  const namesPersona = (f: KisFact): boolean => {
    const text = plainTextOf(f)?.toLowerCase()
    if (text !== undefined) return distinctive.some(identity => boundedContains(text, identity))
    const states = (record: JsonRecord, identities: readonly string[]): boolean =>
      Object.values(record).some(value => identities.includes(selfIdNorm(value)))
    if ([...standaloneRecordsOf(f).values()].some(r => states(r, [...attested]))) return true
    const listed = listingRecordsOf(f) ?? []
    return listed.length > 0 && listed.every(r => states(r, distinctive))
  }
  const isPersonal = (own: KisFact): boolean => {
    const others = documents.filter(f => isOther(f) && requestKeyOf(f) === requestKeyOf(own))
    const differing = others.filter(f => answerOf(f) !== answerOf(own))
    return differing.length > 0 || (others.length === 0 && namesPersona(own))
  }
  const isSelfRead = (own: KisFact): boolean => {
    if (isSelectorlessRead(own)) return documents.includes(own) && isPersonal(own)
    const by = selfReadAddressOf(own, attested, ownIds)
    if (by !== 'query') return by === 'path'
    return !elsewhere.some(
      f => isOther(f) && requestKeyOf(f) === requestKeyOf(own) && answerOf(f) === answerOf(own),
    )
  }
  const picked = new Map<string, KisFact>()
  const mine = elsewhere
    .filter(f => f.actorPersona === persona)
    .toSorted((a, b) => universeRankOf(probe, a) - universeRankOf(probe, b))
  for (const read of mine) {
    const isSignIn = isSignInAnswer(snapshot, persona, read)
    const { requestBody: _sent, ...answered } = read
    // One sign-in per endpoint, whatever each request sent.
    const shown = isSignIn ? answered : read
    const key = requestKeyOf(shown)
    if (!picked.has(key) && (isSignIn || isSelfRead(read))) picked.set(key, shown)
  }
  return [...picked.values()]
}

/** The reads that show `probe`'s actor to itself. */
export const actorIdentityReadsOf = (
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  principalIds: ReadonlyMap<string, ReadonlySet<string>>,
  reads: readonly KisFact[],
): readonly KisFact[] => {
  const { actorPersona: actor } = probe
  return identityReadsOf(snapshot, probe, actor, principalIds.get(actor) ?? new Set(), reads)
}

/**
 * What ties a shown persona to the probed record:
 *   - `referenced`: its own self record states an id the record held;
 *   - `attested_counterparty`: the capsule attests it as the record's counterparty (`counterpartiesOf`);
 *   - `none_recorded`: nothing does. It is another account of the run, shown beside the actor for contrast alone.
 */
export type OwnerIdentityRelation = 'referenced' | 'attested_counterparty' | 'none_recorded'

/** A recorded persona other than the actor, what ties it to the probed record, and the reads that show it to itself. */
export interface OwnerIdentityFact {
  readonly persona: string
  readonly relation: OwnerIdentityRelation
  /** Every reference of the probed record that states this persona's id; empty unless it is `referenced`. */
  readonly references: readonly OwnerReference[]
  readonly reads: readonly KisFact[]
}

/** Whom an id names, by the recorded handles whose own self records state it. */
type IdHolder =
  | { readonly kind: 'nobody' }
  | { readonly kind: 'sole_handle'; readonly handle: string }
  /** Several handles, each one with every other by the host's attestation (`sharesAccount`). */
  | { readonly kind: 'shared_account'; readonly handles: readonly string[] }
  /** Several handles that are not all one account: the id names none of them. */
  | { readonly kind: 'ambiguous' }

function holderOf(
  snapshot: KernelInputSnapshotV1,
  value: string,
  principalIds: ReadonlyMap<string, ReadonlySet<string>>,
): IdHolder {
  const handles = [...principalIds].flatMap(([handle, ids]) => (ids.has(value) ? [handle] : []))
  const [handle, ...others] = handles
  if (handle === undefined) return { kind: 'nobody' }
  if (others.length === 0) return { kind: 'sole_handle', handle }
  return handles.every((a, i) => handles.slice(i + 1).every(b => sharesAccount(snapshot, a, b)))
    ? { kind: 'shared_account', handles }
    : { kind: 'ambiguous' }
}

/** The handles an id names, all of one account. */
function namedHandlesOf(holder: IdHolder): readonly string[] {
  switch (holder.kind) {
    case 'sole_handle':
      return [holder.handle]
    case 'shared_account':
      return holder.handles
    case 'nobody':
    case 'ambiguous':
      return []
    default:
      return assertNever(holder, 'IdHolder')
  }
}

/**
 * The personas the probed record's `references` name, by the primary ids their own self records state. An id two accounts
 * state names neither. One that several handles of one account state names that account, shown once, under its first handle
 * with a read to show; where that is the actor's account, it is the actor's own, and the actor's own reads are shown
 * as its own. Which reference is the owner is the reviewer's to read: a number may be the id of another kind of record too.
 *
 * Each of the `counterparties` no reference named follows, once per account. Its self-reads are taken from the capsule's own
 * exchanges too: a claim may have recorded them in its round alone.
 *
 * When neither shows anybody, every other recorded account with a self-read follows, once each, as `none_recorded`: a
 * record with no single owner (an admin operation) still has accounts the application tells apart from the actor.
 */
export function ownerIdentityFactsOf(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  references: readonly OwnerReference[],
  principalIds: ReadonlyMap<string, ReadonlySet<string>>,
  reads: readonly KisFact[],
  counterparties: readonly string[],
): readonly OwnerIdentityFact[] {
  const named = references.map(reference => ({
    reference,
    handles: namedHandlesOf(holderOf(snapshot, reference.value, principalIds)),
  }))
  const isActor = (handle: string): boolean => sharesAccount(snapshot, handle, probe.actorPersona)
  const shown = new Set<OwnerReference>()
  const referenced = [...principalIds].flatMap(([persona, ownIds]): OwnerIdentityFact[] => {
    const mine = named.flatMap(({ reference, handles }) =>
      handles.includes(persona) && !handles.some(isActor) && !shown.has(reference)
        ? [reference]
        : [],
    )
    if (mine.length === 0) return []
    const own = identityReadsOf(snapshot, probe, persona, ownIds, reads)
    if (own.length === 0) return []
    for (const reference of mine) shown.add(reference)
    return [{ persona, relation: 'referenced', references: mine, reads: own }]
  })
  const everyRead = [...reads, ...snapshot.facts.filter(f => !isAnonymousKisFact(snapshot, f))]
  const facts = [...referenced]
  for (const counterparty of counterparties) {
    if (isActor(counterparty)) continue
    if (facts.some(({ persona }) => sharesAccount(snapshot, persona, counterparty))) continue
    // The first handle of the account with a read to show stands for it.
    for (const persona of accountHandlesOf(snapshot, counterparty)) {
      const ownIds = principalIds.get(persona) ?? new Set<string>()
      const own = identityReadsOf(snapshot, probe, persona, ownIds, everyRead)
      if (own.length === 0) continue
      facts.push({ persona, relation: 'attested_counterparty', references: [], reads: own })
      break
    }
  }
  return facts.length > 0 ? facts : contrastFactsOf(snapshot, probe, principalIds, everyRead)
}

/** Every recorded account but the actor's, under its first handle with a read to show; nothing ties it to the record. */
function contrastFactsOf(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  principalIds: ReadonlyMap<string, ReadonlySet<string>>,
  everyRead: readonly KisFact[],
): readonly OwnerIdentityFact[] {
  const signedIn = everyRead.filter(f => !isAnonymousKisFact(snapshot, f))
  const handles = new Set([...principalIds.keys(), ...signedIn.flatMap(f => f.actorPersona ?? [])])
  const facts: OwnerIdentityFact[] = []
  for (const persona of handles) {
    const taken = [probe.actorPersona, ...facts.map(f => f.persona)]
    if (taken.some(handle => sharesAccount(snapshot, persona, handle))) continue
    const ownIds = principalIds.get(persona) ?? new Set<string>()
    const own = identityReadsOf(snapshot, probe, persona, ownIds, signedIn)
    if (own.length > 0)
      facts.push({ persona, relation: 'none_recorded', references: [], reads: own })
  }
  return facts
}
