/**
 * DJ-DBDIFF run-level veto of the DB row-diff stage (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero route /
 * table / column vocabulary), plus the stage's shared wire primitives: host order over arms and snapshots
 * (`support/host-order.ts` only: the bracket's order and its quiescence cover), the probe's decoded request values and
 * the typed credit they bind (`typedCredit`).
 * S9: ONE total veto (`runQuietVeto`) partitions every exchange of the sealed run (`input.run`, prior rounds included)
 * into exactly one of three regions around a candidate discharge `d` and judges each by its sender
 * (`db-row-diff-parties.ts`: the owner, the actor, the discharging peer, a `tenantless`, anonymous or stranger sender):
 *  - (c) after the causal horizon (a round exchange strictly after the probe AND `d.peerOwn`): it cannot have shaped the
 *    bracket or the discharge, so it is never judged;
 *  - (a) inside `[s0, peerOwn]` on the round's counter (or unordered against `s0`): nothing but the probe rides
 *    `(s1, s2)`, no uncited mutation rides `[s0, s3]`, and elsewhere only a clean refusal that is no write, or a cited
 *    same-operation denial, passes: every served exchange by any sender (a safe `GET` too: it may mutate) vetoes;
 *  - (b) strictly before `s0` or on a prior run's counter (stamps never compared across rounds): a clean refusal or a
 *    byte-exact replay of the probe or `peerOwn` passes; a served write that may grant (by a party, a `tenantless`
 *    sender, or a stranger not ranked below / equal to the actor) vetoes; so does any exchange whose wire mentions
 *    another party's id, handle or mailbox (`crossMentions`: a share link, an invite).
 * `actorReadsRow` scans the whole run for the actor already reaching the row (the sealer's prior-grant premise).
 */
import type {
  DbCellObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { comparePrivilege, normalizeRole } from '../invariants/oracle-invariants-1.ts'
import type { ActorIdentity } from '../ir/oracle-invariants-types.ts'
import {
  compareHostOrder,
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostCustodyRelation,
  type HostOrderArm,
  type HostSpanStamp,
} from '../support/host-order.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { isCleanClientRejection, poisons } from './adapters/authz-causal-bridge-helpers.ts'
import {
  byteReplay,
  crossMentions,
  foldedId,
  norm,
  othersOf,
  sameOperation,
  senderOf,
  wholeWire,
  type Party,
  type PartyIdentities,
  type PartyRole,
  type Sender,
} from './db-row-diff-parties.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffCredit,
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  PeerDischarge,
} from './db-row-diff-types.ts'
import { exchangeValuePlanes, type WirePlaneValue } from './wire-value-planes.ts'

// ---- host order (never a raw stamp comparison) ----

const spanned = (s: HostSpanStamp): boolean => typeof s === 'object' && 'sent' in s
/** Both arms carry a validated host span on the round's counter (the base relation; an untimed arm never orders). */
const bothSpanned = (a: HostOrderArm, b: HostOrderArm): boolean =>
  spanned(a.span) && spanned(b.span)
export const armPlace = (arm: CustodyArm): HostOrderArm => ({
  span: hostSpanOf(arm.fact.hostOrder?.sent, arm.fact.hostOrder?.done),
})
export const before = (a: HostOrderArm, b: HostOrderArm): boolean =>
  strictlyBeforeByHostOrder(a, b, bothSpanned)

/** Host tick `a` is no later than tick `b` on the round's counter (both validated stamps; `compareHostOrder` only). */
export function notAfter(a: number, b: number): boolean {
  const [x, y] = [{ span: hostSpanOf(a, a) }, { span: hostSpanOf(b, b) }]
  const base = (l: HostOrderArm, r: HostOrderArm): HostCustodyRelation =>
    bothSpanned(l, r) ? 'before' : 'unordered'
  return bothSpanned(x, y) && compareHostOrder(y, x, base) !== 'before'
}

// ---- the bracket's host order ----

/** A host snapshot's place on the round's counter (its read span). */
export const snapPlace = (s: HostDbRowSnapshotFact): HostOrderArm => ({
  span: hostSpanOf(s.span.startOrder, s.span.endOrder),
})

/**
 * `s0 ≺ every control ≺ s1 ≺ probe ≺ s2 ≺ s3`, each link strict on host spans, the probe and every control on the
 * round's own counter (a prior-run arm's stamps are another round's ticks: they never order by numeric coincidence).
 */
export function ordered(input: DbRowDiffStageInput, roundIds: ReadonlySet<string>): boolean {
  const b = input.bracket
  const [s0, s1, s2, s3] = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(snapPlace)
  const probe = armPlace(input.probe)
  return (
    roundIds.has(input.probe.fact.exchangeId) &&
    input.controls.every(c => roundIds.has(c.fact.exchangeId)) &&
    input.controls.every(c => before(s0!, armPlace(c)) && before(armPlace(c), s1!)) &&
    before(s0!, s1!) &&
    before(s1!, probe) &&
    before(probe, s2!) &&
    before(s2!, s3!)
  )
}

/**
 * The broker attests the origin quiesced over a host-counter window covering `[s0.start, s3.end]` and, given a
 * discharge `d`, through its `peerOwn` landing (`d.peerOwn.done`): a mutation between `s3` and `peerOwn` may have shaped
 * the discharge. An unstamped `peerOwn` is never covered.
 */
export function quiesced(b: DbRowDiffBracket, d: PeerDischarge | null): boolean {
  const q = b.originQuiesce
  const done = d === null ? b.s3Persist.span.endOrder : d.peerOwn.fact.hostOrder?.done
  return (
    q.kind === 'broker_origin_quiesced' &&
    !q.uncertainEpoch &&
    q.foreignMutationsInWindow === 0 &&
    q.epochDelta === q.ownMutatingExchanges &&
    notAfter(q.windowStartOrder, b.s0PreControl.span.startOrder) &&
    notAfter(b.s3Persist.span.endOrder, q.windowEndOrder) &&
    done !== undefined &&
    notAfter(done, q.windowEndOrder)
  )
}

// ---- the sealed persona's privilege rank ----

/** The sealed persona as the one privilege comparator's identity (role only: no attested tier rides a fact). */
const identityOf = (role: string): ActorIdentity => ({
  handle: null,
  role: normalizeRole(role),
  tenant: null,
  auth: 'unknown',
  sameSite: null,
})

/** `arm`'s sealed role against `probe`'s on one ladder (`null`: either role is unsealed, so unranked). */
export function rankAgainst(
  arm: CustodyArm,
  probe: CustodyArm,
): ReturnType<typeof comparePrivilege> | null {
  const [a, b] = [arm.fact.role, probe.fact.role]
  return a === null || b === null ? null : comparePrivilege(identityOf(a), identityOf(b))
}

// ---- the decoded request ----

/** A decoded write op (a read, or an operation the seal cannot decode, is no write). */
export function isDecodedWrite(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && !op.value.isReadOperation
}

/** The round's own exchange ids: the one host counter the bracket orders on (a prior-run arm rides another round's). */
export const roundIdsOf = (input: DbRowDiffStageInput): ReadonlySet<string> =>
  new Set(input.round.map(a => a.fact.exchangeId))

/** The probe's whole decoded request: its path, query and body value leaves (`null`: the request side is not whole). */
export interface ProbeRequestValues {
  /** Request-target value leaves (path segments and query values): the object the request addresses. */
  readonly target: ReadonlySet<string>
  /** Query and body value leaves: the values a write may carry into a cell. */
  readonly carried: ReadonlySet<string>
  /**
   * Each query / body field name (a JSON member's own key, a form or query name) and every value it carries (none for
   * a member holding only an object or an empty array).
   */
  readonly fields: ReadonlyMap<string, ReadonlySet<string>>
}

/** The field name one query / body value leaf rides under (`null`: a path segment, a header, or no named field). */
function fieldNameOf(v: WirePlaneValue): string | null {
  if (v.plane === 'query') return v.key
  if (v.plane !== 'request_body') return null
  if (v.key.startsWith('form:')) return v.key.slice('form:'.length)
  if (!v.key.startsWith('json:/') && !v.key.startsWith('args:/')) return null
  // RFC 6901: the leaf's own member name is the pointer's last reference token.
  return v.key
    .slice(v.key.lastIndexOf('/') + 1)
    .replaceAll('~1', '/')
    .replaceAll('~0', '~')
}

export function probeRequestValues(probe: CustodyArm): ProbeRequestValues | null {
  const view = sealFactCustodyView([probe.fact])
  if (view === null) return null
  const side = exchangeValuePlanes(view, probe.fact).request
  if (side.kind !== 'complete') return null
  const values = side.values.filter(v => v.role === 'value')
  const fields = new Map<string, Set<string>>()
  for (const v of side.values) {
    if (v.plane !== 'query' && v.plane !== 'request_body') continue
    const name = fieldNameOf(v)
    if (name === null) continue
    const carried = fields.get(name) ?? new Set<string>()
    fields.set(name, v.role === 'value' ? carried.add(v.value) : carried)
  }
  return {
    target: new Set(
      values.filter(v => v.plane === 'path' || v.plane === 'query').map(v => v.value),
    ),
    carried: new Set(
      values.filter(v => v.plane === 'query' || v.plane === 'request_body').map(v => v.value),
    ),
    fields,
  }
}

/**
 * The request targets the row keyed `pk`: `pk` is a high-entropy object id (never a coincidence-prone small integer or
 * short token) its request target carries as a decoded path segment or query value (a body-only reference never
 * addresses: a write to the actor's own object may carry principal_b's id as a link).
 */
export const probeAddresses = (values: ProbeRequestValues, pk: string): boolean =>
  isValidBaselineObjectId(pk) && values.target.has(pk)

/** A changed cell of this catalog class may credit as a typed transition (text, JSON, temporal and others never do). */
function typedClass(c: DbRowValueClass): boolean {
  switch (c) {
    case 'boolean':
    case 'enum':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
      return true
    case 'text':
    case 'temporal':
    case 'json':
    case 'other':
      return false
    default: {
      const unreachable: never = c
      throw new TypeError(`unknown db value class ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The typed credit: a changed typed cell the probe (which targets this row) binds: a query / body field named exactly
 * the cell's column carries its new spelling and nothing else (key-aligned, `transition-value.ts` `intentBinds`), or its
 * new value is a high-entropy object id the probe carried. A boolean, enum or small integer the probe carried under
 * another name never attributes alone: it carries no entropy, so a side-effect counter may move to the same value by
 * coincidence.
 */
export function typedCredit(
  input: DbRowDiffStageInput,
  changed: readonly { readonly column: string; readonly after: DbCellObservation }[],
  values: ProbeRequestValues,
): DbRowDiffCredit | DbRowDiffRejectCode {
  const typed = changed.filter(c => typedClass(c.after.valueClass))
  if (typed.length === 0) return 'db_row_diff_no_creditable_change'
  // The row's own key names the row; it never attributes a cell that happens to equal it.
  const bound = typed.find(c => {
    const after = c.after.value
    if (after.kind !== 'text' || foldedId(after.spelling) === foldedId(input.bracket.targetPk))
      return false
    const spelling = after.spelling
    const field = values.fields.get(c.column)
    const keyAligned = field !== undefined && field.size === 1 && field.has(spelling)
    return keyAligned || (isValidBaselineObjectId(spelling) && values.carried.has(spelling))
  })
  return bound === undefined
    ? 'db_row_diff_unattributed_change'
    : { kind: 'typed_intent', column: bound.column }
}

// ---- the run-level veto ----

/** The reject naming a vetoing sender: the owner's wire write, the actor's prior write, a tainted peer, a fourth party. */
function codeOf(s: Sender): DbRowDiffRejectCode {
  switch (s.kind) {
    case 'party':
      switch (s.party.role) {
        case 'owner':
          return 'db_row_diff_victim_wire_write'
        case 'actor':
          return 'db_row_diff_actor_prior_write'
        case 'peer':
          return 'db_row_diff_control_not_denied'
        default: {
          const unreachable: never = s.party.role
          throw new TypeError(`unknown party role ${JSON.stringify(unreachable)}`)
        }
      }
    // A credentialed sender with no attested tenant may be the discharging peer's co-tenant (fail closed).
    case 'tenantless':
      return 'db_row_diff_control_not_denied'
    case 'credential_free':
    case 'stranger':
      return 'db_row_diff_foreign_prior_write'
    default: {
      const unreachable: never = s
      throw new TypeError(`unknown sender ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * A served write by `s` may have granted the actor the row: any party's or `tenantless` sender's, or a stranger's ranked
 * above, incomparable to or unranked against the actor (a global role the snapshots cannot see). An anonymous write
 * grants only through what its wire names (`crossMentions`).
 */
function mayGrant(s: Sender, x: CustodyArm, probe: CustodyArm): boolean {
  switch (s.kind) {
    case 'party':
    case 'tenantless':
      return true
    case 'credential_free':
      return false
    case 'stranger': {
      const order = rankAgainst(x, probe)
      return order !== 'below' && order !== 'equal'
    }
    default: {
      const unreachable: never = s
      throw new TypeError(`unknown sender ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The run is quiet around discharge `d` (module doc): `null`, or the first vetoing exchange's reject. `ids` indexes the
 * owner's, the actor's and `d`'s peer's identities (`partyIdentitiesOf`), `parties` the same three.
 */
export function runQuietVeto(
  input: DbRowDiffStageInput,
  d: PeerDischarge,
  ids: ReadonlyMap<PartyRole, PartyIdentities>,
  parties: readonly Party[],
  roundIds: ReadonlySet<string>,
): DbRowDiffRejectCode | null {
  const { p, probe, bracket: b } = input
  const judged = new Set([probe.fact.exchangeId, d.peerOwn.fact.exchangeId])
  const cited = new Set(
    input.controls
      .filter(c => sameOperation(c, probe) && isCleanClientRejection(p, c))
      .map(c => c.fact.exchangeId),
  )
  const [s0, s1, s2, s3] = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(snapPlace)
  const [atProbe, atPeerOwn] = [armPlace(probe), armPlace(d.peerOwn)]
  for (const x of input.run) {
    const id = x.fact.exchangeId
    if (judged.has(id)) continue
    const at = armPlace(x)
    const round = roundIds.has(id)
    if (round && before(atProbe, at) && before(atPeerOwn, at)) continue
    const s = senderOf(x, parties)
    const [refused, writes] = [isCleanClientRejection(p, x), poisons(p, x)]
    if (round && !before(at, s0!)) {
      if (!before(at, s1!) && !before(s2!, at)) return 'db_row_diff_window_intruded'
      if (writes && !cited.has(id) && !before(s3!, at)) return 'db_row_diff_window_intruded'
      if (refused && (!writes || cited.has(id))) continue
      return codeOf(s)
    }
    if (refused || byteReplay(p, x, probe) || byteReplay(p, x, d.peerOwn)) continue
    if (writes && mayGrant(s, x, probe)) return codeOf(s)
    const own = s.kind === 'party' ? (ids.get(s.party.role) ?? null) : null
    if (crossMentions(x, othersOf(ids, s), own)) return codeOf(s)
  }
  return null
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant, or a `tenantless` sender: fail closed) already reaches the judged
 * row on the sealed run's wire: an exchange the application did not cleanly refuse whose request or response carries
 * the row's key in any spelling a lenient lookup resolves (`foldedId`: a case-variant id, a list read whose body names
 * the row), or whose wire is not whole. Such a reach is a grant the bracket cannot see, so the credit never stands on the
 * host's planted-row custody alone (`causal_prior_grant_unproven`). Only a byte-exact replay of the probe is exempt.
 */
export function actorReadsRow(input: DbRowDiffStageInput): boolean {
  const { canonicalActor, tenant } = input.probe.fact
  const actor: Party = {
    role: 'actor',
    principal: norm(canonicalActor ?? ''),
    tenant: norm(tenant ?? ''),
  }
  const pk = foldedId(input.bracket.targetPk)
  return input.run.some(x => {
    if (x.fact.exchangeId === input.probe.fact.exchangeId) return false
    const s = senderOf(x, [actor])
    if (s.kind !== 'party' && s.kind !== 'tenantless') return false
    if (isCleanClientRejection(input.p, x) || byteReplay(input.p, x, input.probe)) return false
    const w = wholeWire(x)
    return w === null || [...w.request, ...w.response].some(v => foldedId(v.value).includes(pk))
  })
}
