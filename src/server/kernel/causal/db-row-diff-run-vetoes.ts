/**
 * DJ-DBDIFF run-level veto of the DB row-diff stage (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero route /
 * table / column vocabulary), plus the stage's shared wire primitives: host order over arms and snapshots
 * (`support/host-order.ts` only: the bracket's order and its quiescence cover) and the typed credit the probe's decoded
 * request values (`db-row-diff-request-values.ts`) bind (`typedCredit`).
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
 *    another party's id, handle or mailbox (`crossMentions`: a share link, an invite). G1: the owner's ONE fresh create
 *    of the judged row (`ownerCreate`) is no grant: a served owner write of the round strictly before `s0` whose path /
 *    query / body carries the row's own fresh host draw (`rowCanaries`: the ONE cell of the frontier-walked first read
 *    holding it is the row's, never a key) and never the row's key, the round's only such owner write, still judged by
 *    `crossMentions` (it names no other party). An owner write that is the probe's own request re-addressed to another
 *    row key is never exempt: the wire cannot tell a sibling data row from the actor's own membership row (a role grant).
 *    A prior round's exchange earns no exemption beyond the byte-exact replay: the host sets a proof's own earlier round
 *    aside before the kernel judges it (`prove-own-earlier-round.ts`), so whatever still rides the run is judged in full.
 * `actorReadsRow` scans the whole run for the actor already reaching the row (the sealer's prior-grant premise).
 */
import type {
  DbCellObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import { comparePrivilege, normalizeRole } from '../invariants/oracle-invariants-1.ts'
import type { ActorIdentity } from '../ir/oracle-invariants-types.ts'
import type { HostOrderArm } from '../support/host-order.ts'
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { isCleanClientRejection, poisons } from './adapters/authz-causal-bridge-helpers.ts'
import { isCreditedAnonDenial } from './cross-tenant-control.ts'
import {
  byteReplay,
  carriersOf,
  foldedId,
  mentionJudge,
  norm,
  othersOf,
  sameOperation,
  senderOf,
  wholeWire,
  wireReader,
  type Party,
  type PartyIdentities,
  type PartyRole,
  type PartySource,
  type Sender,
  type WireReader,
} from './db-row-diff-parties.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffCredit,
  DbRowDiffOriginQuiesce,
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  PeerDischarge,
} from './db-row-diff-types.ts'
import { armPlace, before, notAfter, snapPlace } from './db-row-frame.ts'
import { carriesToken, uniformCanaryBits } from './db-row-ownership.ts'
import {
  keyedCellValues,
  type ProbeAddressSlot,
  type ProbeRequestValues,
} from './db-row-diff-request-values.ts'
import { percentDecodedOnce } from './entity-slot-codec.ts'
import type { WirePlaneValue } from './wire-value-planes.ts'

export {
  keyPlaneNames,
  probeRequestValues,
  type ProbeRequestValues,
} from './db-row-diff-request-values.ts'
/** W0: the host-order places live in `db-row-frame.ts`; re-exported for the sibling db-row stages. */
export { armPlace, before, snapPlace } from './db-row-frame.ts'

// ---- the bracket's host order ----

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
export const quiesced = (b: DbRowDiffBracket, d: PeerDischarge | null): boolean =>
  quiescedOver(b.originQuiesce, b.s0PreControl, b.s3Persist, d)

/** `quiesced` over any bracket's first (`open`) and last (`close`) read (the read bracket's `sPre` / `sPost`). */
export function quiescedOver(
  q: DbRowDiffOriginQuiesce,
  open: HostDbRowSnapshotFact,
  close: HostDbRowSnapshotFact,
  d: PeerDischarge | null,
): boolean {
  const done = d === null ? close.span.endOrder : d.peerOwn.fact.hostOrder?.done
  // DB-BINDING S1: every broker counter is a non-negative safe integer (replayed JSON may carry anything).
  const tick = (n: unknown): boolean => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0
  return (
    q.kind === 'broker_origin_quiesced' &&
    tick(q.windowStartOrder) &&
    tick(q.windowEndOrder) &&
    tick(q.ownMutatingExchanges) &&
    tick(q.epochDelta) &&
    !q.uncertainEpoch &&
    q.foreignMutationsInWindow === 0 &&
    q.epochDelta === q.ownMutatingExchanges &&
    notAfter(q.windowStartOrder, open.span.startOrder) &&
    notAfter(close.span.endOrder, q.windowEndOrder) &&
    done !== undefined &&
    notAfter(done, q.windowEndOrder)
  )
}

/**
 * One bracket as the shared discharge and run-veto primitives see it: the sealed arms, the judged row, the bracket's
 * first and last reads, and the four host-counter places the run veto partitions on (`s1` / `s2` bound the window only
 * the probe may ride). The write stage's frame is `writeFrame`; the read stage's places are `sPre`, the probe, `sPost`.
 */
export interface DbRowFrame extends PartySource {
  readonly mode: 'read' | 'write'
  readonly probe: CustodyArm
  readonly controls: readonly CustodyArm[]
  readonly round: readonly CustodyArm[]
  readonly targetTable: string
  readonly targetPk: string
  readonly last: HostDbRowSnapshotFact
  readonly places: {
    readonly s0: HostOrderArm
    readonly s1: HostOrderArm
    readonly s2: HostOrderArm
    readonly s3: HostOrderArm
  }
}

/** The write stage's frame (`s0 ≺ controls ≺ s1 ≺ probe ≺ s2 ≺ s3 ≺ peerOwn`). */
export function writeFrame(input: DbRowDiffStageInput): DbRowFrame {
  const { p, probe, controls, round, run, bracket: b } = input
  const [s0, s1, s2, s3] = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(snapPlace)
  return {
    mode: 'write',
    ...{ p, probe, controls, round, run },
    targetTable: b.targetTable,
    targetPk: b.targetPk,
    first: b.s0PreControl,
    last: b.s3Persist,
    places: { s0: s0!, s1: s1!, s2: s2!, s3: s3! },
  }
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

/** A decoded read op (an operation the seal cannot decode is neither a read nor a write). */
export function isDecodedRead(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

/** The round's own exchange ids: the one host counter the bracket orders on (a prior-run arm rides another round's). */
export const roundIdsOf = (input: DbRowDiffStageInput): ReadonlySet<string> =>
  new Set(input.round.map(a => a.fact.exchangeId))

/**
 * A changed cell of this catalog class may credit as a typed transition (text, JSON, temporal and others never do). A
 * class outside the catalog's closed set (a newer host's) never credits: fail closed, never throw.
 */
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
      void unreachable
      return false
    }
  }
}

/**
 * The typed credit: a changed typed cell the probe (which addresses this row through `slot`) binds. Request-target
 * addressing: a query / body field named exactly the cell's column carries its new spelling and nothing else
 * (key-aligned, `transition-value.ts` `intentBinds`), or its new value is a high-entropy object id the probe carried.
 * DJ-BHW S2 body-key addressing: the column is one of the addressed map key's own direct child cells
 * (`products[<pk>][<col>]`, `/products/<pk>/<col>`; never a sibling key's or a top-level field) carrying exactly the new
 * spelling, and that spelling is a high-entropy object id. A boolean, enum or small integer the probe carried under
 * another name never attributes alone: it carries no entropy, so a side-effect counter may move to the same value by
 * coincidence.
 */
export function typedCredit(
  input: DbRowDiffStageInput,
  changed: readonly { readonly column: string; readonly after: DbCellObservation }[],
  values: ProbeRequestValues,
  slot: ProbeAddressSlot,
): DbRowDiffCredit | DbRowDiffRejectCode {
  const typed = changed.filter(c => typedClass(c.after.valueClass))
  if (typed.length === 0) return 'db_row_diff_no_creditable_change'
  const pk = input.bracket.targetPk
  // The row's own key names the row; it never attributes a cell that happens to equal it.
  const bound = typed.find(c => {
    const after = c.after.value
    if (after.kind !== 'text' || foldedId(after.spelling) === foldedId(pk)) return false
    const spelling = after.spelling
    const only = (carried: ReadonlySet<string> | undefined): boolean =>
      carried !== undefined && carried.size === 1 && carried.has(spelling)
    switch (slot.kind) {
      case 'target':
        return (
          only(values.fields.get(c.column)) ||
          (isValidBaselineObjectId(spelling) && values.carried.has(spelling))
        )
      case 'body_key':
        return (
          slot.childKeys.includes(c.column) &&
          isValidBaselineObjectId(spelling) &&
          only(keyedCellValues(values, slot.carrier, pk, c.column))
        )
      default: {
        const unreachable: never = slot
        throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
      }
    }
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
          const unreachable: never = s.party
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
 * The judged row's candidate host canaries and key for the owner's fresh create of it: `targetCanaries` are the
 * >= 127-bit draws the bracket's first read holds in the row's own cells (a read bracket adds its located canary), each
 * credited only as the row's own draw (`rowCanaries`); `targetPk` the row's key.
 */
export interface OwnerCreateExemption {
  readonly targetCanaries: readonly string[]
  readonly targetPk: string
}

/**
 * The candidates that are the judged row's own host draw in the bracket's first read (G1): a >= 127-bit draw sitting in
 * exactly ONE cell of the whole read (rows and grant frontier), a cell of the present judged row, and inside no row's
 * or frontier row's key. A read that never walked the frontier credits none: only the walked ancestor chain shows a
 * parent key spelled in a cell (an FK) to be another object's id, never the row's draw.
 */
function rowCanaries(frame: DbRowFrame, e: OwnerCreateExemption): readonly string[] {
  const capture = frame.first.capture
  if (capture.kind !== 'complete' || capture.links === undefined) return []
  const all = [...capture.rows, ...capture.links]
  return [...new Set(e.targetCanaries)].filter(c => {
    if (uniformCanaryBits(c) === null || all.some(r => foldedId(r.pk).includes(c))) return false
    const hits = all.flatMap(r =>
      r.cells.flatMap(({ value: v }) =>
        v.kind === 'text' && foldedId(v.spelling).includes(c) ? [r] : [],
      ),
    )
    const [hit] = hits
    return (
      hits.length === 1 &&
      hit!.presence === 'present' &&
      capture.rows.includes(hit!) &&
      hit!.table === frame.targetTable &&
      hit!.pk === e.targetPk
    )
  })
}

/**
 * A draw was on the wire before round exchange `x` (no fresh draw at `x`): one of its `carriers` (`carriersOf`: an
 * exchange whose request or response carries it in any spelling, a parent key an earlier read named but never echoed
 * included, or whose wire is not whole) is a prior round's exchange, or a round exchange not strictly after `x`.
 */
function seenBefore(
  roundIds: ReadonlySet<string>,
  x: CustodyArm,
  carriers: readonly CustodyArm[],
): boolean {
  const at = armPlace(x)
  return carriers.some(y => {
    const id = y.fact.exchangeId
    return id !== x.fact.exchangeId && !(roundIds.has(id) && before(at, armPlace(y)))
  })
}

/**
 * The owner's ONE fresh create of the judged row (module doc, G1): a served owner write of the round strictly before
 * `s0` whose path / query / body (never a cookie or header: the sender's credential, a trace or idempotency id) carries
 * one of the row's own draws (`rowCanaries`) verbatim, fresh (`seenBefore`: no earlier exchange carried it), and never
 * names `e.targetPk` (a high-entropy key in any spelling and plane, a small integer key as a whole path / query / body
 * token). `null`: none, or two such writes in the round (a create and a share), which exempt neither. The caller still
 * judges the exempted write by `crossMentions`.
 */
function ownerCreate(
  frame: DbRowFrame,
  parties: readonly Party[],
  roundIds: ReadonlySet<string>,
  judged: ReadonlySet<string>,
  e: OwnerCreateExemption,
  read: WireReader,
): string | null {
  const { p } = frame
  const canaries = rowCanaries(frame, e)
  const high = isValidBaselineObjectId(e.targetPk)
  const namesRow = (w: NonNullable<ReturnType<WireReader>>): boolean =>
    (high
      ? w.request
      : w.request.filter(v => v.plane !== 'request_header' && v.plane !== 'cookie')
    ).some(v => carriesToken(v.value, e.targetPk))
  const served = (x: CustodyArm): NonNullable<ReturnType<WireReader>> | null => {
    if (judged.has(x.fact.exchangeId) || !poisons(p, x) || isCleanClientRejection(p, x)) return null
    const s = senderOf(x, parties)
    if (s.kind !== 'party' || s.party.role !== 'owner') return null
    const w = read(x)
    return w === null || namesRow(w) ? null : w
  }
  const creates: { readonly x: CustodyArm; readonly carried: readonly string[] }[] = []
  for (const x of canaries.length === 0 ? [] : frame.run) {
    if (!roundIds.has(x.fact.exchangeId) || !before(armPlace(x), frame.places.s0)) continue
    const w = served(x)
    if (w === null) continue
    const content = w.request.filter(v => v.plane !== 'request_header' && v.plane !== 'cookie')
    const carried = canaries.filter(c => content.some(v => v.value.includes(c)))
    if (carried.length > 0) creates.push({ x, carried })
  }
  const carriers = carriersOf(
    frame.run,
    creates.flatMap(k => k.carried),
    read,
  )
  const found = creates
    .filter(({ x, carried }) => carried.some(c => !seenBefore(roundIds, x, carriers.get(c)!)))
    .map(k => k.x)
  return found.length === 1 ? found[0]!.fact.exchangeId : null
}

/**
 * A cited control's denial: a clean client rejection, or (4D-03) a credited anonymous denial (`302 /login`). The redirect
 * alone never shows that the request changed nothing.
 */
export const cleanlyRefused = (p: FactEvidenceProjection, x: CustodyArm): boolean =>
  isCleanClientRejection(p, x) || isCreditedAnonDenial(p, x)

const SAME_REQUEST = ['origin', 'object', 'operation', 'requestPlane'] as const

/**
 * A refusal the run may skip: one by status (`401` / `403` or another clean `4xx`). A redirect to sign-in may follow a
 * committed write, so it counts only for a decoded read (the sign-in wall of a page) or for a cited control's own request,
 * which the bracket shows to change nothing.
 */
export function refusedUnchanged(
  p: FactEvidenceProjection,
  x: CustodyArm,
  controls: readonly CustodyArm[],
): boolean {
  if (!cleanlyRefused(p, x)) return false
  const o = foldSealedOutcome(p.view, x.ref)
  if (o.kind !== 'denied' || o.outcome.kind !== 'redirect' || isDecodedRead(p, x)) return true
  return controls.some(
    c =>
      isCreditedAnonDenial(p, c) &&
      (c.ref === x.ref || !('kind' in p.view.bind(c.ref, x.ref, SAME_REQUEST, { baseline: null }))),
  )
}

/**
 * The run is quiet around discharge `d` (module doc): `null`, or the first vetoing exchange's reject. `ids` indexes the
 * owner's, the actor's and `d`'s peer's identities (`partyIdentitiesOf`), `parties` the same three; `exemption` names
 * the judged row's canaries and key for the owner's fresh create (`ownerCreate`).
 */
export function runQuietVeto(
  frame: DbRowFrame,
  d: PeerDischarge,
  ids: ReadonlyMap<PartyRole, PartyIdentities>,
  parties: readonly Party[],
  roundIds: ReadonlySet<string>,
  exemption: OwnerCreateExemption,
): DbRowDiffRejectCode | null {
  const { p, probe } = frame
  const read = wireReader()
  const judged = new Set([probe.fact.exchangeId, d.peerOwn.fact.exchangeId])
  const created = ownerCreate(frame, parties, roundIds, judged, exemption, read)
  const cited = new Set(
    frame.controls
      .filter(c => sameOperation(c, probe) && cleanlyRefused(p, c))
      .map(c => c.fact.exchangeId),
  )
  const { s0, s1, s2, s3 } = frame.places
  // One judge per sender's own role: the ids it looks for are indexed once, not per exchange.
  const judges = new Map<PartyRole | null, ReturnType<typeof mentionJudge>>()
  const judgeOf = (s: Sender): ReturnType<typeof mentionJudge> => {
    const role = s.kind === 'party' ? s.party.role : null
    const judge = judges.get(role) ?? mentionJudge(othersOf(ids, s), read)
    judges.set(role, judge)
    return judge
  }
  const [atProbe, atPeerOwn] = [armPlace(probe), armPlace(d.peerOwn)]
  for (const x of frame.run) {
    const id = x.fact.exchangeId
    if (judged.has(id)) continue
    const at = armPlace(x)
    const round = roundIds.has(id)
    if (round && before(atProbe, at) && before(atPeerOwn, at)) continue
    const s = senderOf(x, parties)
    const [refused, writes] = [refusedUnchanged(p, x, frame.controls), poisons(p, x)]
    if (round && !before(at, s0)) {
      if (!before(at, s1) && !before(s2, at)) return 'db_row_diff_window_intruded'
      if (writes && !cited.has(id) && !before(s3, at)) return 'db_row_diff_window_intruded'
      if (refused && (!writes || cited.has(id))) continue
      return codeOf(s)
    }
    if (refused || byteReplay(p, x, probe) || byteReplay(p, x, d.peerOwn)) continue
    if (writes && mayGrant(s, x, probe) && id !== created) return codeOf(s)
    const own = s.kind === 'party' ? (ids.get(s.party.role) ?? null) : null
    if (judgeOf(s)(x, own)) return codeOf(s)
  }
  return null
}

/**
 * The spellings of header `value` that may address an object of the app at `origin` (`namesKey`): raw and with every
 * `%XX` run decoded. The field is no single URI reference: a literal `%` or an invalid escape elsewhere in it (an RFC 8288
 * `title="50% off"`) never hides an encoded separator beside the key.
 */
function headerReference(value: string, origin: string): readonly string[] {
  const ref = value.trim()
  if (!ref.startsWith('<') && [...ref].some(c => c.trim() === '')) return []
  const absolute = URL.parse(ref)
  if (
    absolute !== null &&
    absolute.origin !== 'null' &&
    absolute.origin !== URL.parse(origin)?.origin
  )
    return []
  return [ref, percentDecodedOnce(ref)]
}

/**
 * Whether exchange `x`'s wire names row key `pk` (a side that is not whole names every key). A high-entropy key counts on
 * every plane. A small integer key collides with clocks and counters, so it counts in the path, the query, the bodies and
 * a header field that may be a URI reference: RFC 3986 admits no whitespace in one (`Date: Mon, 21 Dec`), an RFC 8288
 * `<...>` list aside, and an absolute URL of another origin names no row of this app.
 */
function namesKey(x: CustodyArm, pk: string): boolean {
  const w = wholeWire(x)
  if (w === null) return true
  const high = isValidBaselineObjectId(pk)
  const { origin, requestHeaders, responseHeaders } = x.fact
  const spellings = ({ plane, key, value }: WirePlaneValue): readonly string[] => {
    if (high) return [value]
    if (plane === 'cookie' || plane === 'set_cookie') return []
    // A link a query or body value carries may encode its separators (`/login?next=%2Fboards%2F21`).
    if (plane !== 'request_header' && plane !== 'response_header')
      return [value, percentDecodedOnce(value)]
    // The whole field: the codec's second reading past a space (`Keep-Alive: timeout=1, max=11`) is no address.
    const fields = plane === 'request_header' ? requestHeaders : responseHeaders
    const field = fields && Object.hasOwn(fields, key) ? fields[key] : undefined
    return headerReference(field ?? value, origin)
  }
  return [...w.request, ...w.response].some(v => spellings(v).some(t => carriesToken(t, pk)))
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant, or a `tenantless` sender: fail closed) already reaches the judged
 * row on the sealed run's wire: an exchange the application did not cleanly refuse whose request or response names the
 * row's key (`namesKey`). Such a reach is a grant the bracket cannot see, so the credit never stands on the host's
 * planted-row custody alone (`causal_prior_grant_unproven`). Only a byte-exact replay of the probe is exempt.
 */
export function actorReadsRow(
  f: Pick<DbRowFrame, 'p' | 'probe' | 'run'>,
  targetPk: string,
): boolean {
  const { canonicalActor, tenant } = f.probe.fact
  const actor: Party = {
    role: 'actor',
    principal: norm(canonicalActor ?? ''),
    tenant: norm(tenant ?? ''),
  }
  return f.run.some(x => {
    if (x.fact.exchangeId === f.probe.fact.exchangeId) return false
    const s = senderOf(x, [actor])
    if (s.kind !== 'party' && s.kind !== 'tenantless') return false
    if (isCleanClientRejection(f.p, x)) return false
    if (byteReplay(f.p, x, f.probe)) return false
    return namesKey(x, targetPk)
  })
}
