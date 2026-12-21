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
 *    of the judged row (`ownerCreates`) is no grant: a served owner write of the round strictly before `s0` whose path /
 *    query / body carries the row's own fresh host draw (`rowCanaries`: the ONE cell of the frontier-walked first read
 *    holding it is the row's, never a key) and never the row's key, the round's only such owner write, still judged by
 *    `crossMentions` (it names no other party). G3a: a prior round's owner write is one only as a re-send of that ONE
 *    create with one draw rotated (`sameProbeReplay`), and a prior round's re-send of the probe or `peerOwn` with one
 *    draw rotated, or of the probe on a prior create's fresh key (`keyRotatedProbe`), is the claim re-run. An owner write
 *    that is the probe's own request re-addressed to another row key is never exempt: the wire cannot tell a sibling
 *    data row from the actor's own membership row (a role grant). QA c60-eb92297c3c: a rotated draw is a draw on both
 *    wires (never the row's key, a map key, or an id the application served first) and, in the veto, held in a `text`
 *    cell of the bracket's host reads (`canarySwap`): a body-keyed record key or an un-attested id never rotates.
 * `actorReadsRow` scans the whole run for the actor already reaching the row (the sealer's prior-grant premise).
 */
import type {
  DbCellObservation,
  DbRowObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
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
  replayRequests,
  sameOperation,
  senderOf,
  wholeWire,
  type Party,
  type PartyIdentities,
  type PartyRole,
  type PartySource,
  type Sender,
} from './db-row-diff-parties.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffCredit,
  DbRowDiffOriginQuiesce,
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  PeerDischarge,
} from './db-row-diff-types.ts'
import { canaryTokensOf, carriesToken, uniformCanaryBits } from './db-row-ownership.ts'
import {
  keyedCellValues,
  keyPlaneNames,
  probeRequestValues,
  type ProbeAddressSlot,
  type ProbeRequestValues,
} from './db-row-diff-request-values.ts'

export {
  keyPlaneNames,
  probeRequestValues,
  type ProbeRequestValues,
} from './db-row-diff-request-values.ts'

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
  return (
    q.kind === 'broker_origin_quiesced' &&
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

// ---- a prior round's re-send of a judged exchange ----

/** `pair[0]` is `pair[1]` with every `from` renamed `to` and nothing else: a bijective rename (neither side holds the other's). */
function renamedOnly(pair: readonly [string, string], from: string, to: string): boolean {
  const [a, b] = pair
  return from !== to && !a.includes(to) && !b.includes(from) && a.replaceAll(from, to) === b
}

/**
 * Where a rotated draw's custody is judged (`canarySwap`). Both kinds name the judged row's key (never a draw).
 * `bracket_reads`: the stage's run veto and the owner create hold the bracket's host-signed reads (its first and last),
 * and the re-sent exchange's draw must sit in one of their `text` cells. `premise_scan`: the sealer's grant-premise
 * scan (`actorReadsRow`) holds no host read; it runs only on a confirmed stage, whose run veto already judged every
 * prior write under `bracket_reads`, and keeps the wire seal alone.
 */
type DrawCustody =
  | {
      readonly kind: 'bracket_reads'
      readonly targetPk: string
      readonly reads: readonly HostDbRowSnapshotFact[]
    }
  | { readonly kind: 'premise_scan'; readonly targetPk: string }

/** The bracket custody of `frame`: its row key and its first and last host reads. */
const bracketCustody = (frame: DbRowFrame): DrawCustody => ({
  kind: 'bracket_reads',
  targetPk: frame.targetPk,
  reads: [frame.first, frame.last],
})

/**
 * Every >= 127-bit draw (`canaryTokensOf`) a `text` cell of the host reads holds (rows and grant frontier) that sits
 * inside no row's key: an id column (`uuid`, an integer) or a key is never a draw. Any incomplete read holds none.
 */
function heldDraws(reads: readonly HostDbRowSnapshotFact[]): ReadonlySet<string> {
  const rows: DbRowObservation[] = []
  for (const s of reads) {
    if (s.capture.kind !== 'complete') return new Set()
    rows.push(...s.capture.rows, ...(s.capture.links ?? []))
  }
  const keys = rows.map(r => foldedId(r.pk))
  return new Set(
    rows.flatMap(r =>
      r.cells.flatMap(c =>
        c.valueClass === 'text' && c.value.kind === 'text'
          ? canaryTokensOf(c.value.spelling).filter(t => !keys.some(k => k.includes(t)))
          : [],
      ),
    ),
  )
}

/**
 * QA c60-eb92297c3c: `t`, swapped on `arm`'s request, is a draw and never an address: it names no part of the judged
 * row's key either way, sits inside no map key of `arm`'s request (a JSON member name, a form key: a body-keyed record
 * id), and was served by no exchange of the run not sealed strictly after `arm` (an id the application issued, then
 * re-sent, is no draw; a non-whole wire may have served it: fail closed).
 */
function wireDraw(
  frame: Pick<DbRowFrame, 'p' | 'run'>,
  arm: CustodyArm,
  t: string,
  targetPk: string,
): boolean {
  if (carriesToken(t, targetPk) || carriesToken(targetPk, t)) return false
  const values = probeRequestValues(arm)
  if (values === null || keyPlaneNames(values).some(k => foldedId(k).includes(t))) return false
  return frame.run.every(y => {
    if (y.fact.exchangeId === arm.fact.exchangeId) return true
    const w = wholeWire(y)
    if (w !== null && !w.response.some(v => foldedId(v.value).includes(t))) return true
    return frame.p.view.order(arm.ref, y.ref) === 'before'
  })
}

/**
 * `x`'s body `a` is `ref`'s body `b` with exactly ONE >= 127-bit lowercase-hex draw (`canaryTokensOf`: maximal runs,
 * `uniformCanaryBits`) swapped for ONE other: `a` alone holds `tX`, `b` alone holds `tRef`, and renaming `tX` to `tRef`
 * makes them byte-equal. QA c60-eb92297c3c: both are draws on their own wire (`wireDraw`: never the row's key, a map
 * key, or an issued id), and under `bracket_reads` custody `tRef` is held in a `text` cell of the bracket's host reads
 * (`heldDraws`): two record keys, or two un-attested ids in a field, never rotate.
 */
function canarySwap(
  frame: Pick<DbRowFrame, 'p' | 'run'>,
  [x, ref]: readonly [CustodyArm, CustodyArm],
  [a, b]: readonly [string, string],
  custody: DrawCustody,
): boolean {
  const [ta, tb] = [new Set(canaryTokensOf(a)), new Set(canaryTokensOf(b))]
  const onlyA = [...ta].filter(t => !tb.has(t))
  const onlyB = [...tb].filter(t => !ta.has(t))
  if (onlyA.length !== 1 || onlyB.length !== 1) return false
  const [tX, tRef] = [onlyA[0]!, onlyB[0]!]
  if (!renamedOnly([a, b], tX, tRef)) return false
  if (!wireDraw(frame, x, tX, custody.targetPk) || !wireDraw(frame, ref, tRef, custody.targetPk))
    return false
  switch (custody.kind) {
    case 'bracket_reads':
      return heldDraws(custody.reads).has(tRef)
    case 'premise_scan':
      return true
    default: {
      const unreachable: never = custody
      throw new TypeError(`unknown draw custody ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * DJ-DB-OWNERSHIP-PLANE G3a: prior-round exchange `x` re-sends `ref` (the judged claim re-run, never a grant): a
 * byte-exact replay (`byteReplay`), or the same request shape (`replayRequests`: sender, operation, method, shaping
 * headers, cookie names, no session minted, a redirect only where `ref` redirected) on the exact path-and-query, both
 * sides whole, whose request bodies differ ONLY by swapping one host draw for another (`canarySwap` under `custody`).
 * Any other byte that differs (a role, a share field, a second draw, a record key) is no re-run.
 */
function sameProbeReplay(
  frame: Pick<DbRowFrame, 'p' | 'run'>,
  x: CustodyArm,
  ref: CustodyArm,
  custody: DrawCustody,
): boolean {
  const { p } = frame
  if (byteReplay(p, x, ref)) return true
  const r = replayRequests(p, x, ref, 'as_of')
  if (r === null || r.path[0] !== r.path[1]) return false
  if (wholeWire(x) === null || wholeWire(ref) === null) return false
  return canarySwap(frame, [x, ref], r.body, custody)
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
 * `c` was on the wire before round exchange `x` (no fresh draw at `x`): a prior round's exchange, or a round exchange
 * not strictly after `x`, whose request or response carries it in any spelling (`foldedId`: a parent key an earlier
 * read named but never echoed is no draw of `x`), or whose wire is not whole (it may).
 */
function seenBefore(frame: DbRowFrame, roundIds: ReadonlySet<string>, x: CustodyArm, c: string) {
  const at = armPlace(x)
  return frame.run.some(y => {
    const id = y.fact.exchangeId
    if (id === x.fact.exchangeId || (roundIds.has(id) && before(at, armPlace(y)))) return false
    const w = wholeWire(y)
    return w === null || [...w.request, ...w.response].some(v => foldedId(v.value).includes(c))
  })
}

/** The owner's exempted creates of the judged row: their ids, and the prior rounds' canary-rotated re-sends of it. */
interface OwnerCreates {
  readonly exempt: ReadonlySet<string>
  /** The round's ONE exempted create (`null`: none). */
  readonly create: CustodyArm | null
  readonly prior: readonly CustodyArm[]
}

/**
 * The owner's ONE fresh create of the judged row (module doc, G1): a served owner write of the round strictly before
 * `s0` whose path / query / body (never a cookie or header: the sender's credential, a trace or idempotency id) carries
 * one of the row's own draws (`rowCanaries`) verbatim, fresh (`seenBefore`: no earlier exchange carried it), and never
 * names `e.targetPk` (a high-entropy key in any spelling and plane, a small integer key as a whole path / query / body
 * token). Two such writes in the round (a create and a share) exempt neither. G3a: given that ONE create `c0`, a prior
 * round's served owner write is the same create re-run (the prior round's own row) ONLY when it re-sends `c0` with one
 * draw rotated (`sameProbeReplay`) and never names `e.targetPk`; any other prior owner write (a share) never is. The
 * caller still judges every exempted write by `crossMentions`.
 */
function ownerCreates(
  frame: DbRowFrame,
  parties: readonly Party[],
  roundIds: ReadonlySet<string>,
  judged: ReadonlySet<string>,
  e: OwnerCreateExemption,
): OwnerCreates {
  const { p } = frame
  const canaries = rowCanaries(frame, e)
  const high = isValidBaselineObjectId(e.targetPk)
  const namesRow = (w: NonNullable<ReturnType<typeof wholeWire>>): boolean =>
    (high
      ? w.request
      : w.request.filter(v => v.plane !== 'request_header' && v.plane !== 'cookie')
    ).some(v => carriesToken(v.value, e.targetPk))
  const served = (x: CustodyArm): NonNullable<ReturnType<typeof wholeWire>> | null => {
    if (judged.has(x.fact.exchangeId) || !poisons(p, x) || isCleanClientRejection(p, x)) return null
    const s = senderOf(x, parties)
    if (s.kind !== 'party' || s.party.role !== 'owner') return null
    const w = wholeWire(x)
    return w === null || namesRow(w) ? null : w
  }
  const found: CustodyArm[] = []
  for (const x of canaries.length === 0 ? [] : frame.run) {
    if (!roundIds.has(x.fact.exchangeId) || !before(armPlace(x), frame.places.s0)) continue
    const w = served(x)
    if (w === null) continue
    const content = w.request.filter(v => v.plane !== 'request_header' && v.plane !== 'cookie')
    const carried = canaries.filter(c => content.some(v => v.value.includes(c)))
    if (carried.some(c => !seenBefore(frame, roundIds, x, c))) found.push(x)
  }
  if (found.length !== 1) return { exempt: new Set(), create: null, prior: [] }
  const c0 = found[0]!
  const prior = frame.run.filter(
    x =>
      !roundIds.has(x.fact.exchangeId) &&
      served(x) !== null &&
      sameProbeReplay(frame, x, c0, bracketCustody(frame)),
  )
  return { exempt: new Set([c0, ...prior].map(x => x.fact.exchangeId)), create: c0, prior }
}

/** Every >= 127-bit lowercase-hex draw (`canaryTokensOf`) owner write `x` sent in its path, query or body. */
function sentCanaries(x: CustodyArm): ReadonlySet<string> {
  const w = wholeWire(x)
  const content = (w?.request ?? []).filter(
    v => v.plane !== 'request_header' && v.plane !== 'cookie',
  )
  return new Set(content.flatMap(v => canaryTokensOf(v.value)))
}

/**
 * The fresh keys a prior round's exempted owner create (`prior`) was answered with (G3a): every high-entropy response
 * leaf other than the judged row's key that the bracket's first read never shows in the judged row or on its grant
 * frontier (an incomplete or frontier-less read shows none: fail closed). G3b: the frontier walk also pulls in that
 * prior create's OWN row (it points at the judged row's ancestors): a frontier row is set aside for key `k` only when
 * it IS the row `k`'s create made, i.e. ALL of: a row of the judged table keyed `k` (`foldedId`), present, owned by the
 * judged row's own `owned` principal and tenant, and holding in a cell a >= 127-bit draw (`canaryTokensOf`) a prior
 * create answered with `k` sent and the round's create `c0` never sent (its one rotated draw). Any other mention of `k`
 * (the judged row, an ancestor or join / share row, a sibling, an absent or foreign-owned row, a canary-less row) still
 * disqualifies `k`.
 */
function priorCreateKeys(
  frame: DbRowFrame,
  c0: CustodyArm | null,
  prior: readonly CustodyArm[],
): readonly string[] {
  const capture = frame.first.capture
  if (c0 === null || capture.kind !== 'complete' || capture.links === undefined) return []
  const target = capture.rows.find(r => r.table === frame.targetTable && r.pk === frame.targetPk)
  if (target === undefined) return []
  const shown = [target, ...capture.links]
  const round = sentCanaries(c0)
  const answered = prior.map(x => ({
    keys: (wholeWire(x)?.response ?? []).map(v => v.value),
    draws: [...sentCanaries(x)].filter(c => !round.has(c)),
  }))
  const owner = target.owner
  const selfRow = (r: DbRowObservation, k: string): boolean => {
    if (owner.kind !== 'owned' || r.owner.kind !== 'owned') return false
    if (r.table !== frame.targetTable || foldedId(r.pk) !== foldedId(k)) return false
    if (r.presence !== 'present') return false
    if (norm(r.owner.principal) !== norm(owner.principal)) return false
    if (norm(r.owner.tenant) !== norm(owner.tenant)) return false
    const draws = answered.filter(a => a.keys.includes(k)).flatMap(a => a.draws)
    return r.cells.some(
      c => c.value.kind === 'text' && canaryTokensOf(c.value.spelling).some(t => draws.includes(t)),
    )
  }
  return [...new Set(answered.flatMap(a => a.keys))].filter(
    k =>
      isValidBaselineObjectId(k) &&
      foldedId(k) !== foldedId(frame.targetPk) &&
      !shown.some(
        r =>
          !selfRow(r, k) &&
          (carriesToken(r.pk, k) ||
            r.cells.some(c => c.value.kind === 'text' && carriesToken(c.value.spelling, k))),
      ),
  )
}

/**
 * G3a: prior-round actor write `x` is the probe re-run on a prior round's fresh row: the same request shape
 * (`replayRequests`) whose path-and-query and body differ from the probe's ONLY by naming one of `keys` (a prior
 * exempted create's fresh key, `priorCreateKeys`) where the probe names the judged row's high-entropy key, `x` never
 * naming that key and the probe never naming the prior one. Returns the prior key (`null`: no such re-run).
 */
function keyRotatedProbe(frame: DbRowFrame, x: CustodyArm, keys: readonly string[]): string | null {
  const { p, probe, targetPk } = frame
  if (keys.length === 0 || !isValidBaselineObjectId(targetPk)) return null
  const r = replayRequests(p, x, probe, 'as_of')
  const [wx, wp] = [wholeWire(x), wholeWire(probe)]
  if (r === null || wx === null || wp === null) return null
  if (wx.request.some(v => carriesToken(v.value, targetPk))) return null
  const key = keys.find(
    k =>
      (r.path[0].includes(k) || r.body[0].includes(k)) &&
      !wp.request.some(v => carriesToken(v.value, k)) &&
      renamedOnly(r.path, k, targetPk) &&
      renamedOnly(r.body, k, targetPk),
  )
  return key ?? null
}

/**
 * The run is quiet around discharge `d` (module doc): `null`, or the first vetoing exchange's reject. `ids` indexes the
 * owner's, the actor's and `d`'s peer's identities (`partyIdentitiesOf`), `parties` the same three; `exemption` names
 * the judged row's canaries and key for the owner's fresh create (`ownerCreates`). G3a: a prior round's exchange that
 * re-sends the probe or `peerOwn` with one draw rotated (`sameProbeReplay`) is the claim re-run; given the round's
 * exempted create, so is a prior actor write re-sending the probe on a prior create's fresh key (`keyRotatedProbe`),
 * judged by `crossMentions` with that one key (the re-run's own address) set aside.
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
  const judged = new Set([probe.fact.exchangeId, d.peerOwn.fact.exchangeId])
  const creates = ownerCreates(frame, parties, roundIds, judged, exemption)
  const priorKeys =
    creates.exempt.size === 0 ? [] : priorCreateKeys(frame, creates.create, creates.prior)
  const cited = new Set(
    frame.controls
      .filter(c => sameOperation(c, probe) && isCleanClientRejection(p, c))
      .map(c => c.fact.exchangeId),
  )
  const { s0, s1, s2, s3 } = frame.places
  const custody = bracketCustody(frame)
  const [atProbe, atPeerOwn] = [armPlace(probe), armPlace(d.peerOwn)]
  for (const x of frame.run) {
    const id = x.fact.exchangeId
    if (judged.has(id)) continue
    const at = armPlace(x)
    const round = roundIds.has(id)
    if (round && before(atProbe, at) && before(atPeerOwn, at)) continue
    const s = senderOf(x, parties)
    const [refused, writes] = [isCleanClientRejection(p, x), poisons(p, x)]
    if (round && !before(at, s0)) {
      if (!before(at, s1) && !before(s2, at)) return 'db_row_diff_window_intruded'
      if (writes && !cited.has(id) && !before(s3, at)) return 'db_row_diff_window_intruded'
      if (refused && (!writes || cited.has(id))) continue
      return codeOf(s)
    }
    const replays = (ref: CustodyArm): boolean =>
      round ? byteReplay(p, x, ref) : sameProbeReplay(frame, x, ref, custody)
    if (refused || replays(probe) || replays(d.peerOwn)) continue
    const actor = s.kind === 'party' && s.party.role === 'actor'
    const rotated = !round && actor && writes ? keyRotatedProbe(frame, x, priorKeys) : null
    if (writes && mayGrant(s, x, probe) && !creates.exempt.has(id) && rotated === null)
      return codeOf(s)
    const own = s.kind === 'party' ? (ids.get(s.party.role) ?? null) : null
    const others = othersOf(ids, s)
    const aside = rotated === null ? null : foldedId(rotated)
    const judgedOthers =
      aside === null ? others : { ...others, ids: others.ids.filter(i => i !== aside) }
    if (crossMentions(x, judgedOthers, own)) return codeOf(s)
  }
  return null
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant, or a `tenantless` sender: fail closed) already reaches the judged
 * row on the sealed run's wire: an exchange the application did not cleanly refuse whose request or response carries
 * the row's key in any spelling a lenient lookup resolves (`foldedId`: a case-variant id, a list read whose body names
 * the row), or whose wire is not whole. Such a reach is a grant the bracket cannot see, so the credit never stands on the
 * host's planted-row custody alone (`causal_prior_grant_unproven`). Only a byte-exact replay of the probe is exempt,
 * or (G3a) a prior round's re-send of it with one draw rotated (`sameProbeReplay` under `premise_scan` custody: no host
 * read rides the premise scan, so the wire seal alone; the stage's run veto judged every prior write under its reads).
 */
export function actorReadsRow(
  f: Pick<DbRowFrame, 'p' | 'probe' | 'run' | 'round'>,
  targetPk: string,
): boolean {
  const roundIds = new Set(f.round.map(a => a.fact.exchangeId))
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
    const replays = roundIds.has(x.fact.exchangeId)
      ? byteReplay(f.p, x, f.probe)
      : sameProbeReplay(f, x, f.probe, { kind: 'premise_scan', targetPk })
    if (replays) return false
    const w = wholeWire(x)
    // Whole-token (`carriesToken`): a small integer key never matches inside `v1` or `12`; a high-entropy one folds.
    return w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, targetPk))
  })
}
