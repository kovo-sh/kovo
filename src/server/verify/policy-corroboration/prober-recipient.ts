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
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { readOwnPrimaryId } from '../../kernel/support/shared-authz-bedrock.ts'
import { jsonPathLeaves, selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { spellsConfigRole } from '../replay/kis-config-roles.ts'
import { readOwnExactId } from './exact-id.ts'
import { perFact } from './per-fact-memo.ts'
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

/** A whole served read whose request names no object: it can only answer for its caller, or the same for everyone. */
export const isSelectorlessRead = (f: KisFact): boolean => {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return false
  const { isReadOperation, argSlots } = decodedRequestOf(f)
  return isReadOperation && argSlots.length === 0
}

/** One bare mailbox (`local@domain`, no whitespace). */
const isMailbox = (text: string): boolean => {
  const [local, domain, ...rest] = text.split('@')
  return !!local && !!domain && rest.length === 0 && [...text].every(c => c.trim() !== '')
}

/** The self records `handle` was served, each stating one of `attested`. */
function selfRecordsOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
  attested: ReadonlySet<string>,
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
        .filter(f => f.actorPersona !== handle && f.origin === own.origin && f.path === own.path)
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
  selfRecordsOf(snapshot, handle, attested).flatMap(record => {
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

/** The identities that name any recorded persona: what the host attests for the probe's own, the handle of any other. */
export function namingIdentitiesOf(
  snapshot: KernelInputSnapshotV1,
  handle: string,
): ReadonlySet<string> {
  const actor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)?.actorPersona
  return handle === actor
    ? attestedIdentitiesOf(snapshot, handle)
    : identitySetOf(namingHandleOf(snapshot, handle))
}

/** The primary ids each recorded persona's own self records state, `reads` (any persona's) beside the capsule's own. */
export function recordedPrincipalIdsOf(
  snapshot: KernelInputSnapshotV1,
  reads: readonly KisFact[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const beside = { ...snapshot, facts: [...snapshot.facts, ...reads] }
  return new Map(
    snapshot.personas.map(({ handle }) => {
      const records = selfRecordsOf(beside, handle, namingIdentitiesOf(snapshot, handle))
      const ids = records.flatMap(record => readOwnExactId(record) ?? [])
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
