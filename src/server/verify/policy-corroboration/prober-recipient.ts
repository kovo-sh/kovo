/**
 * Whether the owner itself named the prober in the write that set up the probed object (`{"assignee":"<prober login>"}`):
 * the prober's access is then the owner's explicit grant, never a finding. Pure over the sealed facts, and matched by
 * VALUE alone: a field name is never read, so any framework's recipient field counts.
 *
 * By value alone, a purely numeric id (`serial`) names nobody for certain: `2` is the prober's `/me` id and a quantity, a
 * rank or a count alike. Its match is `ambiguous_serial`, a question for the reviewer; only a `distinctive` identifier
 * settles that the object was addressed to the prober.
 *
 * The prober's wire identifiers, each host-attested:
 *   - its persona handle and tenant ref;
 *   - the identities the host sealed for it (`runGrantCustody.proberIdentity`: vault login, JWT `sub`;
 *     `claims.probeIdentifiers`);
 *   - the primary id and mailbox of its own self record: a served read that names no object (`GET /me`), whose
 *     single (never listed) record states one of its attested identities.
 * A number seen anywhere else in a response is no identity. Left out: everything that is the owner's identity too, and a
 * handle that spells a role (`{"role":"member"}` grants a role, it names nobody).
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  isLongHexSegment,
  isNumericSegment,
  isOrdinalSegment,
  isPrefixedIdSegment,
  isUuidSegment,
} from '../../core/url/id-segment-shape.ts'
import { readOwnPrimaryId } from '../../kernel/support/shared-authz-bedrock.ts'
import { jsonPathLeaves, selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { spellsConfigRole } from '../replay/kis-config-roles.ts'
import { readOwnExactId } from './exact-id.ts'
import { perFact } from './per-fact-memo.ts'
import { protocolCallOf, soleArgumentIdOf } from './protocol-call.ts'
import { accountHandlesOf } from './shared-account.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  objectArgsOf,
  principalOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

type ProberIdentifier =
  /** A handle, a mailbox, a tenant ref, or a non-numeric (opaque) id. */
  | { readonly kind: 'distinctive'; readonly value: string }
  /** A purely numeric id: it collides with counts, ranks and statuses. */
  | { readonly kind: 'serial'; readonly value: string }

/** What the owner's anchor write says about the prober. */
export type AnchorAddressing =
  | {
      readonly kind: 'addressed'
      readonly by: Extract<ProberIdentifier, { readonly kind: 'distinctive' }>
    }
  | { readonly kind: 'ambiguous_serial'; readonly value: string }
  | { readonly kind: 'unaddressed' }

const UNADDRESSED: AnchorAddressing = { kind: 'unaddressed' }

const identifierOf = (value: string): ProberIdentifier => ({
  kind: isNumericSegment(value) ? 'serial' : 'distinctive',
  value,
})

type JsonRecord = Readonly<Record<string, unknown>>

/**
 * The records of a JSON body that stand alone, by path: an array holds a listing, never the caller's own record. Decoded
 * once per fact.
 */
export const standaloneRecordsOf = perFact((f): ReadonlyMap<string, JsonRecord> => {
  const parsed = f.responseJson === undefined ? parseJsonSafe(f.responseBody) : null
  const root: unknown = parsed?.ok === true ? parsed.value : f.responseJson
  const out = new Map<string, JsonRecord>()
  const pending: [string, unknown][] = [['', root]]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [path, node] = next
    if (node === null || typeof node !== 'object' || Array.isArray(node)) continue
    out.set(path, node as JsonRecord)
    for (const [key, value] of Object.entries(node)) pending.push([`${path}.${key}`, value])
  }
  return out
})

/** Where each protocol answers one call with its result, by transport prefix of the opId. */
const isResultPath = (opId: string, path: string): boolean =>
  opId.startsWith('gql:')
    ? path.startsWith('.data.') && path.split('.').length === 3
    : path === '.result' || path === '.result.data' || path === '.result.data.json'

/** The record a protocol call answered as its own result; `null`: no call, a listing, or no one record to tell. */
export function resultRecordOf(f: KisFact): JsonRecord | null {
  const call = protocolCallOf(f)
  if (call === null) return null
  const results = [...standaloneRecordsOf(f)].filter(
    ([path, record]) => isResultPath(call.opId, path) && readOwnExactId(record) !== null,
  )
  return results.length === 1 ? results[0]![1] : null
}

/** A read the application answered whole. */
const isWholeServedRead = (f: KisFact): boolean =>
  outcomeIsOk(foldStatus(f.status)) &&
  !carriesBrokerCutMark(f.responseHeaders) &&
  decodedRequestOf(f).isReadOperation

/** A whole served read whose request names no object: it can only answer for its caller, or the same for everyone. */
export const isSelectorlessRead = (f: KisFact): boolean =>
  isWholeServedRead(f) && decodedRequestOf(f).argSlots.length === 0

/** What a REST read is addressed by, when that may still be its own caller. */
type SelfAddress =
  /** A query alone, none of its values an id, on a path that names no object (`GET /me?include=role`). */
  | { readonly by: 'query' }
  /** The one id its path names, in its last segment (`GET /users/<id>`). */
  | { readonly by: 'path'; readonly id: string }

/** Whether a query value has the shape of an id: a request that sends one asks for that object (`GET /me?user=1`). */
const isIdShaped = (value: string): boolean =>
  isOrdinalSegment(value) ||
  isUuidSegment(value) ||
  isLongHexSegment(value) ||
  isPrefixedIdSegment(value)

/** `null`: a read of no argument, of an object its query or an outer path segment names, or of a protocol call. */
export function selfAddressOf(
  { transport, argSlots }: Pick<DecodedRequest, 'transport' | 'argSlots'>,
  path: string,
  queryValues: readonly string[],
): SelfAddress | null {
  if (transport !== 'rest' || argSlots.length === 0 || queryValues.some(isIdShaped)) return null
  const others = argSlots.filter(slot => slot.location !== 'query')
  if (others.length === 0) return { by: 'query' }
  const segments = path.split('/')
  const isLastSegment = others[0]?.name === `path[${segments.length - 2}]`
  return others.length === 1 && others[0]?.location === 'path' && isLastSegment
    ? { by: 'path', id: selfIdNorm(segments.at(-1)) }
    : null
}

/** The id the document itself states: no nested record's. */
const rootIdOf = (f: KisFact): string | null => {
  const root = standaloneRecordsOf(f).get('')
  return root === undefined ? null : readOwnExactId(root)
}

/**
 * Every id that may be `handle`'s own: the host's `attested` ones, and those any record its `reads` hold states. It only
 * picks which reads are worth their bodies; {@link selfReadAddressOf} decides on them.
 */
export const candidateIdsOf = (
  handle: string,
  attested: readonly string[],
  reads: readonly KisFact[],
): ReadonlySet<string> => {
  const own = reads.filter(f => f.actorPersona === handle)
  const records = own.flatMap(f => [...standaloneRecordsOf(f).values()])
  return new Set([...attested.map(selfIdNorm), ...records.flatMap(r => readOwnExactId(r) ?? [])])
}

/**
 * How an addressed read shows a persona its own record (`null`: it does not). The document's root record must state one of
 * the persona's `identities` that is no bare number, and a path must name an id that is the persona's: such an identity, or
 * one of `ownIds`, which its own selectorless reads state. An order holding the persona's mailbox names another id. A
 * protocol call is addressed like a path by the only argument it sends, and its result is the root record.
 */
export function selfReadAddressOf(
  f: KisFact,
  identities: ReadonlySet<string>,
  ownIds: ReadonlySet<string>,
): SelfAddress['by'] | null {
  const call = protocolCallOf(f)
  const calledId = call === null ? null : soleArgumentIdOf(call)
  const address: SelfAddress | null =
    calledId === null
      ? selfAddressOf(
          decodedRequestOf(f),
          f.path,
          kisQueryPairsOf(f).map(([, value]) => value),
        )
      : { by: 'path', id: calledId }
  if (address === null || !isWholeServedRead(f)) return null
  const isDistinctive = (v: string): boolean => identities.has(v) && !isNumericSegment(v)
  const root = (call === null ? standaloneRecordsOf(f).get('') : resultRecordOf(f)) ?? {}
  if (!Object.values(root).some(value => isDistinctive(selfIdNorm(value)))) return null
  if (address.by === 'query') return 'query'
  const { id } = address
  return readOwnExactId(root) === id && (isDistinctive(id) || ownIds.has(id)) ? 'path' : null
}

/** One bare mailbox (`local@domain`, no whitespace). */
const isMailbox = (text: string): boolean => {
  const [local, domain, ...rest] = text.split('@')
  return !!local && !!domain && rest.length === 0 && [...text].every(c => c.trim() !== '')
}

/** The self records `handle` was served, each stating one of `attested` and served to nobody `isOther` tells from it. */
function selfRecordsOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
  attested: ReadonlySet<string>,
  isOther: (persona: string | null) => boolean,
): JsonRecord[] {
  const reads = snapshot.facts.filter(
    f =>
      f.exchangeId !== snapshot.claims.probe &&
      !isAnonymousKisFact(snapshot, f) &&
      isSelectorlessRead(f),
  )
  return reads
    .filter(f => f.actorPersona === handle)
    .flatMap(own => {
      const others = reads
        .filter(f => isOther(f.actorPersona) && f.origin === own.origin && f.path === own.path)
        .map(standaloneRecordsOf)
      return [...standaloneRecordsOf(own)].flatMap(([path, record]) => {
        const texts = Object.values(record).map(selfIdNorm)
        if (!texts.some(text => attested.has(text))) return []
        const id = readOwnPrimaryId(record)
        // Another principal was served the very same record there: it is a shared one, whoever it names.
        const isShared = others.some(records => {
          const theirs = records.get(path)
          return id !== null && theirs !== undefined && readOwnPrimaryId(theirs) === id
        })
        return isShared ? [] : [record]
      })
    })
}

/** The primary ids and mailboxes of the self records `handle` was served, each stating one of `attested`. */
const selfRecordIdsOf = (
  snapshot: KernelInputSnapshotV1,
  handle: string,
  attested: ReadonlySet<string>,
): string[] =>
  selfRecordsOf(snapshot, handle, attested, persona => persona !== handle).flatMap(record => {
    const id = readOwnPrimaryId(record)
    return [
      ...(id === null ? [] : [id]),
      ...Object.values(record).map(selfIdNorm).filter(isMailbox),
    ]
  })

const identitySetOf = (values: readonly unknown[]): Set<string> =>
  new Set(values.map(selfIdNorm).filter(v => v !== ''))

/** A persona handle, unless it only spells a role. */
const namingHandleOf = (snapshot: KernelInputSnapshotV1, handle: string): string[] =>
  spellsConfigRole(snapshot, handle) ? [] : [handle]

/** The identities the host attests for `handle`, the probe's persona: its handle, vault login, JWT `sub` (case-folded). */
export function attestedIdentitiesOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
): ReadonlySet<string> {
  const sealed = snapshot.runGrantCustody?.proberIdentity
  return identitySetOf([
    ...namingHandleOf(snapshot, handle),
    ...(sealed?.kind === 'attested' && sealed.persona === handle ? sealed.identities : []),
    ...(snapshot.claims.probeIdentifiers ?? []),
  ])
}

/**
 * The identities that name any recorded persona: what the host attests for the probe's own; of any other, its handle and
 * the sealed identities that are no bare number (`3` is a count as much as a JWT `sub`).
 */
export function namingIdentitiesOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
): ReadonlySet<string> {
  const actor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)?.actorPersona
  if (handle === actor) return attestedIdentitiesOf(snapshot, handle)
  const sealed = snapshot.runGrantCustody?.personaIdentities?.find(p => p.persona === handle)
  const identities = sealed?.kind === 'attested' ? sealed.identities : []
  return identitySetOf([
    ...namingHandleOf(snapshot, handle),
    ...identities.filter(identity => !isNumericSegment(identity)),
  ])
}

/**
 * The ids `handle`'s addressed self reads state beyond `ownIds`. A record another persona was served too is a shared one, a
 * serial path id is proved by a selectorless read alone, and an id the query itself sent names what was asked for.
 */
function addressedSelfIdsOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
  identities: ReadonlySet<string>,
  ownIds: ReadonlySet<string>,
  isOther: (persona: string | null) => boolean,
): readonly string[] {
  const reads = snapshot.facts.filter(
    f => f.exchangeId !== snapshot.claims.probe && !isAnonymousKisFact(snapshot, f),
  )
  return reads.flatMap(own => {
    const by = own.actorPersona === handle ? selfReadAddressOf(own, identities, ownIds) : null
    const id = by === null ? null : rootIdOf(own)
    if (id === null) return []
    const isUnproved =
      by === 'path'
        ? isNumericSegment(id)
        : kisQueryPairsOf(own).some(([, value]) => selfIdNorm(value) === id)
    const isShared = reads.some(
      f =>
        isOther(f.actorPersona) &&
        f.origin === own.origin &&
        f.path === own.path &&
        rootIdOf(f) === id,
    )
    return isUnproved || isShared ? [] : [id]
  })
}

/**
 * The primary ids each recorded persona's own self records state, `reads` (any persona's) beside the capsule's own. Two
 * handles of one attested account (`accountHandlesOf`) are answered one record, which is each one's own and no shared one.
 */
export function recordedPrincipalIdsOf(
  snapshot: KernelInputSnapshotV1,
  reads: readonly KisFact[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const beside = { ...snapshot, facts: [...snapshot.facts, ...reads] }
  return new Map(
    snapshot.personas.map(({ handle }) => {
      const identities = namingIdentitiesOf(snapshot, handle)
      const account = accountHandlesOf(beside, handle)
      const isOther = (persona: string | null): boolean => persona === null || !account.has(persona)
      const records = selfRecordsOf(beside, handle, identities, isOther)
      const own = new Set(records.flatMap(record => readOwnExactId(record) ?? []))
      const ids = [...own, ...addressedSelfIdsOf(beside, handle, identities, own, isOther)]
      return [handle, new Set(ids.filter(id => !isMailbox(id)))]
    }),
  )
}

/** The values the host attests as `probe`'s actor and not as `owner`'s (trimmed, case-folded). */
function proberIdentifiersOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owner: KisFact,
): readonly ProberIdentifier[] {
  const [me, them] = [principalOf(snapshot, probe), principalOf(snapshot, owner)]
  if (me.handle === null || them.handle === null) return []
  const attested = attestedIdentitiesOf(snapshot, me.handle)
  const ownerHandle = identitySetOf(namingHandleOf(snapshot, them.handle))
  const owners = identitySetOf([
    them.handle,
    them.tenant,
    ...selfRecordIdsOf(snapshot, them.handle, ownerHandle),
  ])
  // An owner of no known tenant may be of the prober's own: that ref then tells the two apart for nobody.
  const tenant = them.tenant === null ? null : me.tenant
  const mine = identitySetOf([
    ...attested,
    tenant,
    ...selfRecordIdsOf(snapshot, me.handle, attested),
  ])
  return [...mine].filter(v => !owners.has(v)).map(identifierOf)
}

/**
 * Whether the anchor write of another principal assigned one of the prober's identifiers to a query, form, JSON or RPC
 * argument. A distinctive match wins over a serial one beside it. A path segment is no assignment: it names the object
 * written to, whose serial id may equal a user's.
 */
export function anchorAddressingOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): AnchorAddressing {
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  if (anchor === undefined || anchor.actorPersona === probe.actorPersona) return UNADDRESSED
  if (isAnonymousKisFact(snapshot, anchor) || isAnonymousKisFact(snapshot, probe))
    return UNADDRESSED
  if (!statusMayHaveLanded(anchor.status)) return UNADDRESSED
  const decoded = decodedRequestOf(anchor)
  if (decoded.isReadOperation) return UNADDRESSED
  const leaves = jsonPathLeaves(objectArgsOf(anchor, decoded) ?? decoded.args)
  if (leaves === null) return UNADDRESSED
  const sent = new Set(leaves.values())
  let addressing = UNADDRESSED
  for (const identifier of proberIdentifiersOf(snapshot, probe, anchor)) {
    if (!sent.has(identifier.value)) continue
    if (identifier.kind === 'distinctive') return { kind: 'addressed', by: identifier }
    addressing = { kind: 'ambiguous_serial', value: identifier.value }
  }
  return addressing
}
