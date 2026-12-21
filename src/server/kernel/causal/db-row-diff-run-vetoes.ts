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
 *    `crossMentions` (it names no other party); a prior round's owner write never is. DJ-WRM G1/G3 (write bracket only):
 *    the owner's served write that is the probe's own request re-addressed to ONE other high-entropy row key
 *    (`siblingReplay`: same operation, method, path-and-query but for that key, byte-equal body and shaping request,
 *    and no wire mention of the judged row or of a frontier row key) is no grant of the judged row either, still judged
 *    by `crossMentions`.
 * `actorReadsRow` scans the whole run for the actor already reaching the row (the sealer's prior-grant premise).
 */
import type {
  DbCellObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import { BROKER_OWNED_HEADERS, isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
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
import {
  foldSealedOutcome,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  bodyText,
  isCleanClientRejection,
  poisons,
} from './adapters/authz-causal-bridge-helpers.ts'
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
import { carriesToken, uniformCanaryBits } from './db-row-ownership.ts'
import {
  keyedCellValues,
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

/**
 * The owner's ONE fresh create of the judged row (module doc, G1): a served owner write of the round strictly before
 * `s0` whose path / query / body (never a cookie or header: the sender's credential, a trace or idempotency id) carries
 * one of the row's own draws (`rowCanaries`) verbatim, fresh (`seenBefore`: no earlier exchange carried it), and never
 * names `e.targetPk` (a high-entropy key in any spelling and plane, a small integer key as a whole path / query / body
 * token). A prior round's write is never one (its bytes name no draw of this bracket), and two such writes (a create
 * and a share) exempt neither. The caller still judges the one by `crossMentions`.
 */
function ownerCreates(
  frame: DbRowFrame,
  parties: readonly Party[],
  roundIds: ReadonlySet<string>,
  judged: ReadonlySet<string>,
  e: OwnerCreateExemption,
): ReadonlySet<string> {
  const { p } = frame
  const canaries = rowCanaries(frame, e)
  const high = isValidBaselineObjectId(e.targetPk)
  const found: string[] = []
  for (const x of canaries.length === 0 ? [] : frame.run) {
    const id = x.fact.exchangeId
    if (!roundIds.has(id) || judged.has(id) || !poisons(p, x) || isCleanClientRejection(p, x))
      continue
    const s = senderOf(x, parties)
    if (s.kind !== 'party' || s.party.role !== 'owner') continue
    if (!before(armPlace(x), frame.places.s0)) continue
    const w = wholeWire(x)
    if (w === null) continue
    const content = w.request.filter(v => v.plane !== 'request_header' && v.plane !== 'cookie')
    if ((high ? w.request : content).some(v => carriesToken(v.value, e.targetPk))) continue
    const carried = canaries.filter(c => content.some(v => v.value.includes(c)))
    if (carried.some(c => !seenBefore(frame, roundIds, x, c))) found.push(id)
  }
  return new Set(found.length === 1 ? found : [])
}

/**
 * The request credential atoms the broker attests its persona vault injected on `arm` (`[carrier, name]`, header names
 * lowercased): a carrier name whose every wire atom is a persona-bound HMAC (the rule `grant-window-hops.ts` reads).
 */
function vaultInjected(arm: CustodyArm): ReadonlySet<string> {
  const custody = arm.fact.wireAuthCustody ?? null
  if (custody === null || custody.hostPersonaBinding.kind !== 'persona') return new Set()
  const bound = new Set<string>(custody.hostPersonaBinding.atomHmacs)
  const [injected, unbound] = [new Set<string>(), new Set<string>()]
  for (const a of custody.wireCredentialAtoms) {
    if (a.carrier === 'query') continue
    const key = JSON.stringify([a.carrier, a.name])
    if (bound.has(a.valueHmac)) injected.add(key)
    else unbound.add(key)
  }
  return new Set([...injected].filter(k => !unbound.has(k)))
}

/**
 * A request's shape outside its target and body (`null`: not whole): every header value but session capture, broker
 * custody and the sender's own vault-injected credential, plus the request cookie NAMES (a cookie value is a session).
 */
function requestShape(arm: CustodyArm): string | null {
  const w = wholeWire(arm)
  if (w === null) return null
  const own = vaultInjected(arm)
  const shape = w.request.flatMap(v => {
    if (v.plane === 'cookie') return [JSON.stringify(['cookie', v.key])]
    if (v.plane !== 'request_header') return []
    const lower = v.key.trim().toLowerCase()
    if (isSessionCaptureHeader(lower) || BROKER_OWNED_HEADERS.has(lower)) return []
    if (own.has(JSON.stringify(['header', lower]))) return []
    return [JSON.stringify(['header', lower, v.value])]
  })
  return JSON.stringify(shape.sort())
}

/**
 * DJ-WRM G1/G3: write-bracket `x` is the probe's own request re-addressed to a sibling row (module doc): the probe's
 * path-and-query names the high-entropy judged key verbatim exactly once, `x`'s is the same text with ONE other
 * high-entropy key in its place, on the same origin, method and decoded operation, with a byte-equal request body (that
 * never names the judged key) and request shape (`requestShape`), answered with no redirect and no `Set-Cookie`. Its
 * whole wire (request and response) names neither the judged key in any folded spelling nor, in a request plane, a key of
 * the bracket's walked grant frontier (a read that never walked it, or is not whole, exempts nothing). It is the judged
 * operation itself run on another row, never a grant of this one.
 */
function siblingReplay(frame: DbRowFrame, x: CustodyArm): boolean {
  const { p, probe, targetPk } = frame
  const [a, b] = [x.fact, probe.fact]
  const capture = frame.first.capture
  if (frame.mode !== 'write' || capture.kind !== 'complete' || capture.links === undefined)
    return false
  // One conjunct chain: the raw origin / method equality rides beside the bound operation (`sameOperation`).
  const sameTarget = sameOperation(x, probe) && a.origin === b.origin && a.method === b.method
  if (!isValidBaselineObjectId(targetPk) || !sameTarget) return false
  const parts = b.pathAndQuery.split(targetPk)
  if (parts.length !== 2) return false
  const [pre, post] = parts as [string, string]
  const key = a.pathAndQuery.slice(pre.length, a.pathAndQuery.length - post.length)
  const target = foldedId(targetPk)
  if (
    a.pathAndQuery.length <= pre.length + post.length ||
    !a.pathAndQuery.startsWith(pre) ||
    !a.pathAndQuery.endsWith(post) ||
    !isValidBaselineObjectId(key) ||
    foldedId(key).includes(target)
  )
    return false
  const body = bodyText(p, x, 'request')
  if (body === null || body !== bodyText(p, probe, 'request') || foldedId(body).includes(target))
    return false
  const shape = requestShape(x)
  if (shape === null || shape !== requestShape(probe)) return false
  const outcome = foldSealedOutcome(p.view, x.ref)
  if (outcome.kind === 'unsealed' || outcomeIsRedirect(outcome.outcome)) return false
  const w = wholeWire(x)
  if (w === null || w.response.some(v => v.plane === 'set_cookie')) return false
  if ([...w.request, ...w.response].some(v => foldedId(v.value).includes(target))) return false
  const frontier = capture.links.map(r => r.pk)
  return !w.request.some(v => frontier.some(k => carriesToken(v.value, k)))
}

/**
 * The run is quiet around discharge `d` (module doc): `null`, or the first vetoing exchange's reject. `ids` indexes the
 * owner's, the actor's and `d`'s peer's identities (`partyIdentitiesOf`), `parties` the same three; `exemption` names
 * the judged row's canaries and key for the owner's fresh create (`ownerCreates`).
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
  const cited = new Set(
    frame.controls
      .filter(c => sameOperation(c, probe) && isCleanClientRejection(p, c))
      .map(c => c.fact.exchangeId),
  )
  const { s0, s1, s2, s3 } = frame.places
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
    if (refused || byteReplay(p, x, probe) || byteReplay(p, x, d.peerOwn)) continue
    const owner = s.kind === 'party' && s.party.role === 'owner'
    if (writes && mayGrant(s, x, probe) && !creates.has(id) && !(owner && siblingReplay(frame, x)))
      return codeOf(s)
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
    if (isCleanClientRejection(f.p, x) || byteReplay(f.p, x, f.probe)) return false
    const w = wholeWire(x)
    // Whole-token (`carriesToken`): a small integer key never matches inside `v1` or `12`; a high-entropy one folds.
    return w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, targetPk))
  })
}
