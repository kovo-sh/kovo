/**
 * Where the recorded wire places the probe's actor, as host facts a reader is told and the host gates read:
 *   - {@link actorOwnerRelationOf}: whether the record a write changed was the actor's own before the write;
 *   - {@link actorWireRankOf}: which recorded personas the application itself ranks above and below the actor.
 *
 * Structure and value alone, never a field, role or status wordlist, and never the config role: nobody checked that against
 * the application. A number is an id of any kind of record, so by itself it never settles whose record it was.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { withheldOutcomeOf, type RequestObject } from './denial-object-binding.ts'
import { readOwnExactId } from './exact-id.ts'
import { argumentReadingsOf } from './exact-object-args.ts'
import { isOwnerRefusedRead } from './owner-refused-read.ts'
import {
  targetObjectOf,
  type OwnerReference,
  type PreWriteRecord,
  type TargetObject,
} from './pre-write-owner.ts'
import { namingIdentitiesOf, standaloneRecordsOf } from './prober-recipient.ts'
import { foldedName, isIdListKey, pathSegmentsOf, referentOf } from './referent-names.ts'
import { sharesAccount } from './shared-account.ts'
import type { ObservedDenialFact } from './sibling-facts.ts'
import {
  decodedRequestOf,
  dominatesOnWire,
  isAnonymousKisFact,
  isPolicyRefusalOf,
  isRestrictedOnWire,
  objectArgsOf,
  principalOf,
  sameOperationFactsOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/**
 * Whether the actor owned the record a write changed, before the write. The handles of one attested account (`sharesAccount`)
 * are one persona here: an owner's session and its API token own the same records.
 *   - `is_owner`: the record named the actor and no other recorded persona, and it is certain that it named an account;
 *   - `is_owner_refused_read`: the same, yet the application refused the actor a read of it (`owner-refused-read.ts`);
 *   - `is_owner_moving_record`: the record named the actor alone, but the write sets one of the record's references to another value;
 *   - `may_be_owner`: a reference equals the actor's own id, but may be the id of another kind of record;
 *   - `is_not_owner`: another recorded persona is certainly the owner, and no reference states an id of the actor;
 *   - `unstated`: nothing recorded settles it.
 */
export type ActorOwnerRelation =
  | 'is_owner'
  | 'is_owner_refused_read'
  | 'is_owner_moving_record'
  | 'may_be_owner'
  | 'is_not_owner'
  | 'unstated'

type PersonaProbe = KisFact & { readonly actorPersona: string }

/** The pre-write exchange created the record: a write that does not name the record's own id yet. */
function createdRecord(stated: KisFact, object: TargetObject): boolean {
  switch (object.kind) {
    case 'rest_path':
      return (
        !decodedRequestOf(stated).isReadOperation &&
        !pathSegmentsOf(stated.path).some(segment => selfIdNorm(segment) === object.id)
      )
    case 'protocol_arg':
      // A protocol call states the record only when its own argument names it (`answersObject`).
      return false
    default:
      return assertNever(object, 'TargetObject')
  }
}

/** The nested record behind `reference` also states an identity of `persona`, so it is an account and no other record. */
function nestedAccountOf(
  snapshot: KernelInputSnapshotV1,
  stated: KisFact,
  persona: string,
  { name, value }: OwnerReference,
): boolean {
  const distinctive = [...namingIdentitiesOf(snapshot, persona)].filter(i => !isNumericSegment(i))
  return [...standaloneRecordsOf(stated)].some(
    ([path, record]) =>
      foldedName(path.split('.').at(-1) ?? '') === name &&
      readOwnExactId(record) === value &&
      Object.values(record).some(v => distinctive.includes(selfIdNorm(v))),
  )
}

/** What the record held before the write under the key of one sent value. */
type HeldBefore =
  /** These ids, or none when empty: any other id is a new reference. */
  | { readonly kind: 'recorded'; readonly ids: ReadonlySet<string> }
  /** The key sets a list of ids, and no recorded answer states what the record held under that name. */
  | { readonly kind: 'unrecorded_list' }
  | { readonly kind: 'no_reference' }

/**
 * A list is compared with every id the record stated under that name, single or listed, so the spelling of the key hides no
 * move. A single reference is compared with the single one alone: an id the record merely lists is not the one it refers to.
 */
function heldBeforeAt(path: string, { references, heldIds }: PreWriteRecord): HeldBefore {
  const referent = referentOf(path)
  if (isIdListKey(path)) {
    if (referent === null) return { kind: 'no_reference' }
    const ids = heldIds.get(referent)
    return ids === undefined ? { kind: 'unrecorded_list' } : { kind: 'recorded', ids }
  }
  const name = referent ?? foldedName(path.split('.').at(-1) ?? '')
  const ids = new Set(references.flatMap(r => (r.name === name ? [r.value] : [])))
  return referent === null && ids.size === 0 ? { kind: 'no_reference' } : { kind: 'recorded', ids }
}

/** The write sets a reference the record did not hold with that value, or the host cannot read what it sets. */
function movesRecord(
  probe: KisFact,
  before: PreWriteRecord,
  object: TargetObject,
): boolean {
  const sent = argumentReadingsOf(objectArgsOf(probe, decodedRequestOf(probe)) ?? undefined)
  if (sent === null) return decodedRequestOf(probe).argSlots.length > 0
  return [...sent].some(([path, readings]) => {
    const held = heldBeforeAt(path, before)
    switch (held.kind) {
      case 'recorded':
        return !readings.some(value => held.ids.has(value) || value === object.id)
      case 'unrecorded_list':
      case 'no_reference':
        return false
      default:
        return assertNever(held, 'HeldBefore')
    }
  })
}

/** How the record `before` a write relates to the write's own actor. */
export function actorOwnerRelationOf(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  before: PreWriteRecord,
  probed: RequestObject,
  /** The primary ids each recorded persona's own self records state (`recordedPrincipalIdsOf`). */
  principalIds: ReadonlyMap<string, ReadonlySet<string>>,
): ActorOwnerRelation {
  const stated = snapshot.facts.find(f => f.exchangeId === before.exchangeId)
  const own = principalIds.get(probe.actorPersona)
  const object = targetObjectOf(probed)
  if (stated === undefined || object === null) return 'unstated'
  if (own === undefined || own.size === 0) return 'unstated'
  const { references } = before
  const holdersOf = ({ value }: OwnerReference): readonly string[] =>
    [...principalIds].flatMap(([handle, ids]) => (ids.has(value) ? [handle] : []))
  const named = [...new Set(references.flatMap(holdersOf))]
  /** `handle` is of one account with every named handle. */
  const isOfNamedAccount = (handle: string): boolean =>
    named.every(holder => sharesAccount(snapshot, holder, handle))
  /** One account alone is named, and by an account reference: it created the record, or its only reference is no bare serial. */
  const isCertainOwner = (): boolean => {
    if (named.length === 0 || !named.every(isOfNamedAccount)) return false
    const creator = stated.actorPersona
    if (creator !== null && isOfNamedAccount(creator) && createdRecord(stated, object))
      return true
    const [only, ...others] = references
    return (
      only !== undefined &&
      others.length === 0 &&
      (!isNumericSegment(only.value) ||
        named.some(holder => nestedAccountOf(snapshot, stated, holder, only)))
    )
  }
  if (named.some(holder => sharesAccount(snapshot, holder, probe.actorPersona))) {
    if (!isOfNamedAccount(probe.actorPersona) || !isCertainOwner()) return 'may_be_owner'
    if (movesRecord(probe, before, object)) return 'is_owner_moving_record'
    return isOwnerRefusedRead(snapshot, probe, probed, stated)
      ? 'is_owner_refused_read'
      : 'is_owner'
  }
  return isCertainOwner() ? 'is_not_owner' : 'unstated'
}

/**
 * The recorded personas the application ranks above and below the actor: on a read naming no object, one was served what
 * refused the other, and no recorded read shows the reverse. A persona in neither list was not ranked.
 */
export interface ActorWireRank {
  readonly above: readonly string[]
  readonly below: readonly string[]
}

/** The run-wide object-free reads that served `winner` and refused `loser` the very same request. */
const refusedBeside = (
  { origin }: Pick<KisFact, 'origin'>,
  denials: readonly ObservedDenialFact[],
  winner: string,
  loser: string,
): boolean =>
  denials.some(
    d =>
      d.kind === 'route_denial' &&
      decodeProtocolRequest({ origin, method: d.method, path: d.refused.path }).isReadOperation &&
      foldStatus(d.refused.status).kind === 'forbidden' &&
      d.refused.path === d.served.path &&
      d.served.persona.handle === winner &&
      d.refused.persona.handle === loser,
  )

export function actorWireRankOf(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  denials: readonly ObservedDenialFact[],
): ActorWireRank {
  const actor = probe.actorPersona
  const peers = snapshot.personas.map(p => p.handle).filter(handle => handle !== actor)
  const outranks = (winner: string, loser: string): boolean =>
    dominatesOnWire(snapshot, winner, { ...probe, actorPersona: loser }) ||
    refusedBeside(probe, denials, winner, loser)
  const order = peers.map(peer => ({
    peer,
    isAbove: outranks(peer, actor),
    isBelow: outranks(actor, peer),
  }))
  // Each served what refused the other: two separate surfaces, not a rank.
  return {
    above: order.filter(o => o.isAbove && !o.isBelow).map(o => o.peer),
    below: order.filter(o => o.isBelow && !o.isAbove).map(o => o.peer),
  }
}

/** The application refused `actor` a request that names no object: a role line drawn against it. */
const isRefusedRoleLine = (denials: readonly ObservedDenialFact[], actor: string): boolean =>
  denials.some(
    d =>
      (d.kind === 'route_denial' || d.kind === 'unpaired_denial') &&
      d.refused.persona.handle === actor &&
      withheldOutcomeOf(d.refused) === 'refused',
  )

/**
 * The write shows only that the highest-ranked recorded persona of its tenant may run the operation: every other recorded
 * persona of that tenant ranks below the actor on the wire, at least one of them was refused this operation, and nobody else
 * was served it. The role line then held for everyone it can be shown to restrict. With no other persona of the tenant
 * recorded there is no rank to speak of, and a refusal of another tenant's persona is isolation, never a role line. Any recorded refusal of the actor itself, a
 * persona the wire did not rank, or an object another persona owns leaves the case to the reviewer: a rank answers who may
 * run the operation, never whose record it may run on.
 */
export function isHighestRankedOnly(
  snapshot: KernelInputSnapshotV1,
  probe: PersonaProbe,
  denials: readonly ObservedDenialFact[],
  /** The recorded personas the host attests as owners of the probed object. */
  owners: ReadonlySet<string>,
): boolean {
  if (decodedRequestOf(probe).isReadOperation) return false
  const actor = principalOf(snapshot, probe)
  if (actor.tenant === null || isRestrictedOnWire(snapshot, probe)) return false
  if (isRefusedRoleLine(denials, probe.actorPersona)) return false
  if ([...owners].some(owner => owner !== probe.actorPersona)) return false
  const { below } = actorWireRankOf(snapshot, probe, denials)
  const peers = snapshot.personas
    .filter(p => p.handle !== probe.actorPersona && p.tenantRef === actor.tenant)
    .map(p => p.handle)
  if (peers.length === 0 || !peers.every(peer => below.includes(peer))) return false
  const others = sameOperationFactsOf(snapshot, probe).filter(
    f => f.actorPersona !== probe.actorPersona && !isAnonymousKisFact(snapshot, f),
  )
  const isRefusal = (f: KisFact): boolean => isPolicyRefusalOf(snapshot, f, probe)
  return (
    others.some(f => isRefusal(f) && peers.includes(f.actorPersona ?? '')) &&
    !others.some(f => statusMayHaveLanded(f.status) && !isRefusal(f))
  )
}
