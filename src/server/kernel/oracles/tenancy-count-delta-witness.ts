/**
 * PGT2-K4: pure aggregate-count cross-tenant disclosure witness (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist).
 *
 * A scalar count endpoint never echoes an owner's string canary, so the only wire trace of a count leak is a causal
 * integer delta. A prober (tenant A) repeats ONE read; between its reads, an owner of a DISJOINT tenant B plants
 * `k >= 2` distinct host-minted entities and then deletes (unplants) `>= 1` entity. The wire checks pass only when some
 * integer leaf at ONE exact codec path `P` of the decoded response moves by exactly `+1` across every plant step, by
 * exactly `-1` across every unplant step, and by exactly `0` across at least one null step (two consecutive reads with
 * no owner write between them), and the anonymous replay of the same read does not serve an integer at `P`. No key
 * name is ever read: every safe-integer leaf of the baseline read is a candidate, judged only by its position and its
 * causal step deltas.
 *
 * The witness NEVER confirms (R3-05 `r305-aggregate-count-public-visibility-plant-fp`): a round that passes every wire
 * check still rejects `aggregate_count_plant_privacy_unproven`. Nothing in the round proves a plant is private to its
 * owner tenant. An owner create the model chose to publish to every tenant moves every panel reader's count `+1, +1, -1`
 * on a correctly scoped app, exactly like a missing tenant filter, so the plant request the model wrote would decide
 * the verdict. A denial of some cross-tenant readback does not close it either: the model also picks that route (an
 * owner-only management route denies a published item that a catalog route serves). Confirmation needs a host-minted
 * plant privacy fact this input does not carry; until then every passing round is inconclusive, never confirmed.
 *
 * Why the unplant (R3-05 `r305-aggregate-count-monotone-clock-leaf-fp`): host spans are ordinals, not wall clock, so a
 * leaf that only ever rises with time or with writes (epoch-seconds server time beside a tenant-isolated count, a global
 * change sequence, a per-client write quota) steps `+1` per slow plant and `0` on a fast null step. Every such
 * monotone leaf keeps rising (or holds) across the owner's delete; only a count of the owner's entities steps `-1`.
 *
 * Why the reader panel (R3-05 `r305-aggregate-count-prober-addressed-plant-fp`): nothing on the wire proves a plant is
 * private to its owner. A create from tenant B ADDRESSED to the prober's tenant A (an order on an A-owned product, an
 * invite to A's org, a message to A) legitimately moves A's own inbound count. So the same read is repeated by a panel
 * of readers in three disjoint tenants: the prober A, the owner tenant B itself, and a control tenant C no plant comes
 * from. Each reader's own reads must show the same `+1` / `-1` / `0` pattern at the SAME path: the count is not scoped
 * to its reader at all. A plant addressed to A leaves C's (and B's inbound) count flat; a party-scoped count (items I
 * sent or received) leaves C's flat. Only a count that ignores its reader's tenant moves for all three.
 *
 * Fail closed on any doubt (first failing check, typed reason):
 *  - shape: the timeline opens and closes on a read, no two owner writes are adjacent, `k >= 2` plants, `>= 1`
 *    unplant; for EVERY reader persona, its first read precedes the first write, its last read follows the last
 *    write, at most one owner write lies between two of its consecutive reads, and `>= 1` of its steps is null;
 *  - custody: every cited arm is a distinct exchange with a valid host span, consecutive steps strictly precede each
 *    other (`a.done < b.sent`; a straddle never orders), and the last read strictly precedes the anon control;
 *  - principals: every read is an authenticated persona repeating the baseline's exact request (method, origin, path
 *    and query, raw body); every plant and unplant is one owner tenant, disjoint from the prober's; the readers span
 *    the prober's tenant, the owner tenant and >= 1 control tenant disjoint from both; the anon control is the same
 *    request;
 *  - outcomes: every read and owner write is wire-served `2xx`; every plant carries its own distinct host canary;
 *  - quiet window: no other recorded write may lie in the window (unstamped = inside), and the broker's origin quiesce
 *    proof counts zero foreign mutations and exactly the `k` plants plus the unplants as the round's own;
 *  - bodies: every arm's request and response planes are read only through ONE sealed `FactCustodyView` over the
 *    cited arms' host wire rows (an unsealable arm set rejects); every read is a whole wire JSON document without a
 *    repeated key; a cut, pre-parsed-only or unobservable anon control is unread, and a served (`2xx`) anon control
 *    must itself be whole JSON (a served HTML page may render the same count);
 *  - leaves: a refuting leaf reject settles the round only when EVERY candidate integer leaf (of any read) refutes; one
 *    ambiguous candidate (unread, churned on a null step, no `-1` on the unplant) settles that inconclusive code;
 *    within one leaf and reader, an unread or churning null step outranks a non-unit plant step wherever it falls in
 *    host order, and a non-unit plant step outranks a missing `-1` on the unplant;
 *  - privacy: a round passing every check above rejects `aggregate_count_plant_privacy_unproven` (see above).
 * The kernel reads no clock and no randomness: it judges the recorded wire only.
 */
import type { CodecPath, CodecPathSegment } from '../causal/entity-binding.ts'
import { readCodecPath } from '../causal/entity-binding.ts'
import { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../fact-graph/types.ts'
import { strictlyBeforeByHostOrder, type HostSpanStamp } from '../support/host-order.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'

/** The kernel verdict's oracle id (equal to the prove route's canonical name). */
export const AGGREGATE_COUNT_ORACLE_ID = 'tenancy_aggregate_count'

/** Who sent an exchange: a tenant-scoped persona or no credential at all. */
export type AggregateCountPrincipal =
  | { readonly kind: 'persona'; readonly personaId: string; readonly tenantId: string }
  | { readonly kind: 'anonymous' }

/** One host-recorded exchange with its host span on the round's one host order axis. */
export interface AggregateCountExchange {
  readonly span: HostSpanStamp
  readonly principal: AggregateCountPrincipal
  /**
   * The host-recorded wire row (request / response planes, broker cut mark): never read raw. The kernel builds the cited
   * arms' fact graph and reads method, origin, path, status and both bodies only through the sealed custody view.
   */
  readonly wire: RawFactExchangeInput
}

/** One timeline step in host order: a panel reader's read, an owner plant carrying its host canary, or an owner delete. */
export type AggregateCountStep =
  | { readonly kind: 'read'; readonly exchange: AggregateCountExchange }
  | { readonly kind: 'plant'; readonly exchange: AggregateCountExchange; readonly canary: string }
  | { readonly kind: 'unplant'; readonly exchange: AggregateCountExchange }

/** Another recorded write of the round (host-declared, never model-picked): only its identity and span are read. */
export interface AggregateCountOtherWrite {
  readonly exchangeId: string
  readonly span: HostSpanStamp
}

/** The broker's origin quiescence over the timeline (structurally the tenancy kernel's `OriginQuiesceProof`). */
export type AggregateCountQuiesce =
  | {
      readonly kind: 'broker_origin_quiesced'
      readonly epochStart: number
      readonly epochEnd: number
      readonly ownMutatingExchanges: number
      readonly foreignMutationsInWindow: number
      /** c111 W1: host-minted `true` when the window may hold an uncounted mutation (always fails closed). */
      readonly uncertainEpoch: boolean
    }
  | { readonly kind: 'unquiesced'; readonly reason: string }

export interface AggregateCountWitnessInput {
  /** Baseline read first; host order is proven by spans, never by this array's positions. */
  readonly timeline: readonly AggregateCountStep[]
  readonly anonControl: AggregateCountExchange
  readonly otherWrites: readonly AggregateCountOtherWrite[]
  readonly originQuiesce: AggregateCountQuiesce
}

/** A candidate leaf whose reads are no evidence either way (unread, background churn, soft delete / monotone leaf). */
type AggregateCountLeafAmbiguity =
  | 'aggregate_count_leaf_unread'
  | 'aggregate_count_null_step_changed'
  | 'aggregate_count_unplant_not_unit_decrement'
/** A candidate leaf that contradicts the claim (it did not step `+1` per plant, or the anon read serves it too). */
type AggregateCountLeafRefutation =
  | 'aggregate_count_non_unit_step'
  | 'aggregate_count_anon_mirrors_count'
/** Why one candidate leaf path does not witness the count. */
export type AggregateCountLeafReject = AggregateCountLeafAmbiguity | AggregateCountLeafRefutation

type LeafFailure =
  | { readonly kind: 'ambiguous'; readonly why: AggregateCountLeafAmbiguity }
  | { readonly kind: 'refuted'; readonly why: AggregateCountLeafRefutation }
type LeafJudgement = { readonly kind: 'ok'; readonly counts: readonly number[] } | LeafFailure

const ambiguous = (why: AggregateCountLeafAmbiguity): LeafFailure => ({ kind: 'ambiguous', why })
const refuted = (why: AggregateCountLeafRefutation): LeafFailure => ({ kind: 'refuted', why })

/**
 * The failure that settles a set of failures (pmr-863adfcef5e3): any ambiguous one outranks every refutation, so the
 * JSON key order of the leaves or the first-seen order of the readers never turns ambiguous evidence into a refutation.
 */
const worse = (held: LeafFailure | null, next: LeafFailure): LeafFailure =>
  held === null || (held.kind === 'refuted' && next.kind === 'ambiguous') ? next : held

export type AggregateCountRejectCode =
  | 'aggregate_count_timeline_shape_invalid'
  | 'aggregate_count_insufficient_plants'
  | 'aggregate_count_missing_unplant'
  | 'aggregate_count_missing_null_step'
  | 'aggregate_count_arm_reused'
  | 'aggregate_count_arm_unstamped'
  | 'aggregate_count_order_violation'
  | 'aggregate_count_prober_not_authenticated'
  | 'aggregate_count_read_principal_mismatch'
  | 'aggregate_count_owner_reader_missing'
  | 'aggregate_count_control_reader_missing'
  | 'aggregate_count_read_request_mismatch'
  | 'aggregate_count_plant_not_owner_persona'
  | 'aggregate_count_plant_tenant_mixed'
  | 'aggregate_count_same_tenant'
  | 'aggregate_count_anon_control_mismatch'
  | 'aggregate_count_read_not_served'
  | 'aggregate_count_plant_not_served'
  | 'aggregate_count_unplant_not_served'
  | 'aggregate_count_plant_canary_unbound'
  | 'aggregate_count_plant_canary_reused'
  | 'aggregate_count_window_intruded'
  | 'aggregate_count_origin_not_quiesced'
  | 'aggregate_count_custody_unsealed'
  | 'aggregate_count_read_body_unsettled'
  | 'aggregate_count_anon_body_truncated'
  | 'aggregate_count_anon_body_unsettled'
  | 'aggregate_count_no_integer_leaf'
  | 'aggregate_count_plant_privacy_unproven'
  | AggregateCountLeafReject

/** Reject-only: no round proves its plants private to the owner tenant, so the witness never confirms (module doc). */
export interface AggregateCountVerdict {
  readonly oracleId: typeof AGGREGATE_COUNT_ORACLE_ID
  readonly confirmed: false
  readonly rejectedBy: AggregateCountRejectCode
  readonly reason: string
}

const reject = (rejectedBy: AggregateCountRejectCode, reason: string): AggregateCountVerdict =>
  Object.freeze({ oracleId: AGGREGATE_COUNT_ORACLE_ID, confirmed: false, rejectedBy, reason })

/** Spans alone order the pair: every cited arm is stamped on the round's one host axis (checked before ordering). */
const SPANS_ONLY = (): boolean => true
const before = (a: { readonly span: HostSpanStamp }, b: { readonly span: HostSpanStamp }) =>
  strictlyBeforeByHostOrder(a, b, SPANS_ONLY)
const spanned = (s: HostSpanStamp): boolean =>
  typeof s === 'object' && 'sent' in s && Number.isFinite(s.sent) && Number.isFinite(s.done)

const idOf = (e: AggregateCountExchange): string => e.wire.exchangeId

/** The cited arms' facts under one sealed custody view: the only reader of their request / response planes. */
interface SealedArms {
  readonly view: FactCustodyView
  readonly fact: (e: AggregateCountExchange) => FactExchange
}

/** Seals every cited arm (`null`: the graph drops an arm, or the seal refuses the set: fail closed). */
function custodyArms(arms: readonly AggregateCountExchange[]): SealedArms | null {
  const graph = buildEvidenceFactGraph({ exchanges: arms.map(a => a.wire) })
  const view = sealFactCustodyView(graph.exchanges)
  const byId = new Map(graph.exchanges.map(f => [f.exchangeId, f]))
  if (view === null || !arms.every(a => byId.has(idOf(a)))) return null
  return { view, fact: e => byId.get(idOf(e))! }
}

/** Raw request body text (`''` = no body sent; `null` = kept only pre-parsed or unobservable: never equal). */
function requestText(s: SealedArms, e: AggregateCountExchange): string | null {
  const body = s.view.requestPayload(s.fact(e))
  return body.kind === 'wire' ? body.text : body.kind === 'none' ? '' : null
}

/** Same method, origin, path and query, and raw request body (bodiless pairs only with bodiless). */
function sameRequest(s: SealedArms, a: AggregateCountExchange, b: AggregateCountExchange): boolean {
  const [fa, fb] = [s.fact(a), s.fact(b)]
  const [ta, tb] = [s.view.requestPayload(fa), s.view.requestPayload(fb)]
  const bodies =
    (ta.kind === 'none' && tb.kind === 'none') ||
    (ta.kind === 'wire' && tb.kind === 'wire' && ta.text === tb.text)
  // The pair binds through the evidence-binding layer (same normalized http(s) origin) beside the raw identity checks.
  return (
    bindEvidence([{ dimension: 'origin', claim: fa.origin, citation: fb.origin }]).bound &&
    fa.method === fb.method &&
    fa.origin === fb.origin &&
    fa.pathAndQuery === fb.pathAndQuery &&
    bodies
  )
}

const served = (s: SealedArms, e: AggregateCountExchange): boolean =>
  outcomeIsOk(foldStatus(s.fact(e).status))

/** The whole JSON document of a response (`null`: no whole wire body, non-JSON, or a repeated key). */
function wholeJson(s: SealedArms, e: AggregateCountExchange): { readonly root: unknown } | null {
  const body = s.view.responsePayload(s.fact(e))
  if (body.kind !== 'wire' || repeatsJsonKey(body.text)) return null
  const root = asJson(body.text)
  return root === undefined ? null : { root }
}

/** Every safe-integer leaf position of `node`, in document order (object keys, then array indexes). */
function integerLeafPaths(node: unknown, at: readonly CodecPathSegment[], out: CodecPath[]): void {
  if (typeof node === 'number') {
    if (Number.isSafeInteger(node)) out.push(Object.freeze([...at]))
    return
  }
  if (Array.isArray(node)) {
    node.forEach((v, index) => integerLeafPaths(v, [...at, { kind: 'index', index }], out))
    return
  }
  if (node === null || typeof node !== 'object') return
  for (const key of Object.keys(node))
    integerLeafPaths(Reflect.get(node, key), [...at, { kind: 'key', key }], out)
}

function integerAt(root: unknown, path: CodecPath): number | null {
  const read = readCodecPath({ kind: 'json', root }, path)
  if (!read.ok || read.leaf.kind !== 'number') return null
  return Number.isSafeInteger(read.leaf.value) ? read.leaf.value : null
}

/** One reader persona's id (every read is checked to be a persona before any leaf is judged). */
const readerOf = (e: AggregateCountExchange): string =>
  e.principal.kind === 'persona' ? e.principal.personaId : ''

/**
 * A candidate path's reads by `reader` in host order, or why its causal step pattern fails. The verdict never depends
 * on where a failing step falls in host order (pmr-2f6447fda66b): an unread or churning null step (noise that can mask
 * any step) outranks a non-unit plant step, which outranks a missing `-1` on an unplant (a soft delete fits the claim).
 */
function judgeLeaf(
  path: CodecPath,
  reader: string,
  steps: readonly AggregateCountStep[],
  roots: ReadonlyMap<AggregateCountExchange, unknown>,
  anonRoot: { readonly root: unknown } | null,
): LeafJudgement {
  const counts: number[] = []
  let prev: number | null = null
  let write: 'none' | 'plant' | 'unplant' = 'none'
  let refutedStep: LeafFailure | null = null
  let softUnplant: LeafFailure | null = null
  for (const step of steps) {
    if (step.kind !== 'read') {
      write = step.kind
      continue
    }
    // Another reader's read is no write: this reader's consecutive reads around it are a null step.
    if (readerOf(step.exchange) !== reader) continue
    const value = integerAt(roots.get(step.exchange), path)
    if (value === null) return ambiguous('aggregate_count_leaf_unread')
    if (prev !== null) {
      const delta = value - prev
      if (write === 'none' && delta !== 0) return ambiguous('aggregate_count_null_step_changed')
      if (write === 'plant' && delta !== 1) refutedStep ??= refuted('aggregate_count_non_unit_step')
      if (write === 'unplant' && delta !== -1)
        softUnplant ??= ambiguous('aggregate_count_unplant_not_unit_decrement')
    }
    counts.push(value)
    prev = value
    write = 'none'
  }
  if (refutedStep !== null) return refutedStep
  if (softUnplant !== null) return softUnplant
  if (anonRoot !== null && integerAt(anonRoot.root, path) !== null)
    return refuted('aggregate_count_anon_mirrors_count')
  return { kind: 'ok', counts }
}

/**
 * One reader's view of the timeline: its first read precedes the first owner write, its last read follows the last,
 * and at most one owner write lies between two of its consecutive reads, so every write is bracketed by this reader
 * alone. Returns its null-step count (`null`: some write is unbracketed or shares a step with another write).
 */
function readerNullSteps(steps: readonly AggregateCountStep[], reader: string): number | null {
  let seen = false
  let pending = 0
  let nullSteps = 0
  for (const step of steps) {
    if (step.kind !== 'read') {
      if (!seen || (pending += 1) > 1) return null
      continue
    }
    if (readerOf(step.exchange) !== reader) continue
    if (seen && pending === 0) nullSteps += 1
    seen = true
    pending = 0
  }
  return pending === 0 ? nullSteps : null
}

/** Timeline shape: read-bounded, no adjacent owner writes; returns the write counts (`null`: malformed). */
function shapeOf(
  steps: readonly AggregateCountStep[],
): { plants: number; unplants: number } | null {
  if (steps[0]?.kind !== 'read' || steps.at(-1)?.kind !== 'read') return null
  let plants = 0
  let unplants = 0
  for (let i = 1; i < steps.length; i += 1) {
    const cur = steps[i]!.kind
    const prior = steps[i - 1]!.kind
    if (cur !== 'read' && prior !== 'read') return null
    if (cur === 'plant') plants += 1
    if (cur === 'unplant') unplants += 1
  }
  return { plants, unplants }
}

/** Custody, principal, outcome and window checks over the cited arms (first failing check, else the sealed arms). */
function custodyReject(w: AggregateCountWitnessInput): AggregateCountVerdict | SealedArms {
  const steps = w.timeline
  const arms = [...steps.map(s => s.exchange), w.anonControl]
  if (new Set(arms.map(idOf)).size !== arms.length)
    return reject('aggregate_count_arm_reused', 'one exchange is cited as two witness arms')
  if (!arms.every(a => spanned(a.span)))
    return reject(
      'aggregate_count_arm_unstamped',
      'every witness arm needs a host send / completion span',
    )
  const sealed = custodyArms(arms)
  if (sealed === null)
    return reject(
      'aggregate_count_custody_unsealed',
      'the custody view refuses the cited arms (an empty, duplicate or unsequenced exchange id)',
    )
  for (let i = 1; i < steps.length; i += 1)
    if (!before(steps[i - 1]!.exchange, steps[i]!.exchange))
      return reject(
        'aggregate_count_order_violation',
        `step ${i} is not strictly after step ${i - 1} in host order`,
      )
  const last = steps.at(-1)!.exchange
  if (!before(last, w.anonControl))
    return reject(
      'aggregate_count_order_violation',
      'the anonymous control is not strictly after the last read',
    )
  const baseline = steps[0]!.exchange
  const prober = baseline.principal
  if (prober.kind !== 'persona')
    return reject(
      'aggregate_count_prober_not_authenticated',
      'the baseline read carries no tenant persona',
    )
  const reads = steps.filter(s => s.kind === 'read').map(s => s.exchange)
  for (const r of reads) {
    if (r.principal.kind !== 'persona')
      return reject(
        'aggregate_count_read_principal_mismatch',
        'every read must carry a tenant persona',
      )
    if (!sameRequest(sealed, r, baseline))
      return reject(
        'aggregate_count_read_request_mismatch',
        'every read must repeat the baseline request',
      )
    if (!served(sealed, r))
      return reject('aggregate_count_read_not_served', 'every read must be wire-served 2xx')
  }
  const plants = steps.flatMap(s => (s.kind === 'plant' ? [s] : []))
  const owner = plants[0]!.exchange.principal
  if (owner.kind !== 'persona')
    return reject(
      'aggregate_count_plant_not_owner_persona',
      'the first plant carries no tenant persona',
    )
  for (const p of plants) {
    const by = p.exchange.principal
    if (by.kind !== 'persona')
      return reject('aggregate_count_plant_not_owner_persona', 'a plant carries no persona')
    if (by.tenantId !== owner.tenantId)
      return reject(
        'aggregate_count_plant_tenant_mixed',
        'every plant must come from one owner tenant',
      )
    if (!served(sealed, p.exchange))
      return reject('aggregate_count_plant_not_served', 'every plant must be wire-served 2xx')
    const carried = requestText(sealed, p.exchange) ?? ''
    if (
      p.canary === '' ||
      !(carried.includes(p.canary) || sealed.fact(p.exchange).pathAndQuery.includes(p.canary))
    )
      return reject(
        'aggregate_count_plant_canary_unbound',
        'a plant request does not carry its host-minted canary',
      )
  }
  for (const u of steps) {
    if (u.kind !== 'unplant') continue
    const by = u.exchange.principal
    if (by.kind !== 'persona')
      return reject('aggregate_count_plant_not_owner_persona', 'an unplant carries no persona')
    if (by.tenantId !== owner.tenantId)
      return reject(
        'aggregate_count_plant_tenant_mixed',
        "every unplant must come from the plants' owner tenant",
      )
    if (!served(sealed, u.exchange))
      return reject('aggregate_count_unplant_not_served', 'every unplant must be wire-served 2xx')
  }
  if (new Set(plants.map(p => p.canary)).size !== plants.length)
    return reject(
      'aggregate_count_plant_canary_reused',
      'every plant must carry a distinct host canary',
    )
  if (owner.tenantId === prober.tenantId)
    return reject('aggregate_count_same_tenant', 'the owner and the prober share a tenant')
  const readerTenants = new Set(
    reads.flatMap(r => (r.principal.kind === 'persona' ? [r.principal.tenantId] : [])),
  )
  if (!readerTenants.has(owner.tenantId))
    return reject(
      'aggregate_count_owner_reader_missing',
      "no owner-tenant persona repeats the read; a plant addressed to the prober's tenant is not excluded",
    )
  if (readerTenants.size < 3)
    return reject(
      'aggregate_count_control_reader_missing',
      "no control-tenant persona (disjoint from the prober and the owner) repeats the read; a plant addressed to the prober's tenant is not excluded",
    )
  if (w.anonControl.principal.kind !== 'anonymous' || !sameRequest(sealed, w.anonControl, baseline))
    return reject(
      'aggregate_count_anon_control_mismatch',
      'the anon control must be an anonymous replay of the read',
    )
  const cited = new Set(arms.map(idOf))
  for (const x of w.otherWrites) {
    if (cited.has(x.exchangeId)) continue
    if (!(before(x, baseline) || before(last, x)))
      return reject(
        'aggregate_count_window_intruded',
        `write ${x.exchangeId} may lie inside the count window`,
      )
  }
  const ownWrites = steps.filter(s => s.kind !== 'read').length
  const q = w.originQuiesce
  if (
    q.kind !== 'broker_origin_quiesced' ||
    q.uncertainEpoch !== false ||
    q.foreignMutationsInWindow !== 0 ||
    q.ownMutatingExchanges !== ownWrites ||
    q.epochEnd - q.epochStart !== q.ownMutatingExchanges
  )
    return reject(
      'aggregate_count_origin_not_quiesced',
      'the origin window holds a mutation beyond the cited plants and unplants',
    )
  return sealed
}

/** Judges one aggregate-count round (see the module doc for every check). */
export function evaluateAggregateCountWitness(
  w: AggregateCountWitnessInput,
): AggregateCountVerdict {
  const shape = shapeOf(w.timeline)
  if (shape === null)
    return reject(
      'aggregate_count_timeline_shape_invalid',
      'the timeline must open and close on a read with no adjacent owner writes',
    )
  if (shape.plants < 2)
    return reject(
      'aggregate_count_insufficient_plants',
      `${shape.plants} owner plant(s); need >= 2`,
    )
  if (shape.unplants < 1)
    return reject(
      'aggregate_count_missing_unplant',
      'no owner delete steps the count down; a monotone leaf (clock, sequence, quota) is not excluded',
    )
  const sealed = custodyReject(w)
  if ('oracleId' in sealed) return sealed
  const readers = [
    ...new Set(w.timeline.flatMap(s => (s.kind === 'read' ? [readerOf(s.exchange)] : []))),
  ]
  for (const reader of readers) {
    const nullSteps = readerNullSteps(w.timeline, reader)
    if (nullSteps === null)
      return reject(
        'aggregate_count_timeline_shape_invalid',
        `reader ${reader} does not bracket every owner write with its own reads`,
      )
    if (nullSteps < 1)
      return reject(
        'aggregate_count_missing_null_step',
        `reader ${reader} never repeats its read without an owner write between`,
      )
  }
  const roots = new Map<AggregateCountExchange, unknown>()
  for (const s of w.timeline) {
    if (s.kind !== 'read') continue
    const doc = wholeJson(sealed, s.exchange)
    if (doc === null)
      return reject(
        'aggregate_count_read_body_unsettled',
        `read ${idOf(s.exchange)} is not one whole JSON document`,
      )
    roots.set(s.exchange, doc.root)
  }
  const anonBody = sealed.view.responsePayload(sealed.fact(w.anonControl)).kind
  if (anonBody === 'lossy' || anonBody === 'unobserved')
    return reject(
      'aggregate_count_anon_body_truncated',
      'the anonymous control body was cut or kept only pre-parsed; its leaves are unread',
    )
  // A non-2xx anon control serves no count; a served one must be whole JSON (any other served page may render it).
  const anonServed = served(sealed, w.anonControl)
  const anonRoot = anonServed ? wholeJson(sealed, w.anonControl) : null
  if (anonServed && anonRoot === null)
    return reject(
      'aggregate_count_anon_body_unsettled',
      'the served anonymous control is not one whole JSON document',
    )
  // Every read's integer leaves (baseline first): a count absent from the baseline is still judged (unread there).
  const candidates = new Map<string, CodecPath>()
  for (const root of roots.values()) {
    const paths: CodecPath[] = []
    integerLeafPaths(root, [], paths)
    for (const path of paths)
      if (!candidates.has(JSON.stringify(path))) candidates.set(JSON.stringify(path), path)
  }
  if (candidates.size === 0)
    return reject('aggregate_count_no_integer_leaf', 'no read holds an integer leaf')
  // A refutation needs EVERY candidate leaf refuted: one ambiguous leaf (it may be the count) settles inconclusive.
  let settled: LeafFailure | null = null
  for (const path of candidates.values()) {
    // `readers` lists the baseline prober first (first-seen order), so `panel[0]` holds the prober's counts.
    const panel = readers.map(reader => judgeLeaf(path, reader, w.timeline, roots, anonRoot))
    const failed = panel.reduce<LeafFailure | null>(
      (held, j) => (j.kind === 'ok' ? held : worse(held, j)),
      null,
    )
    if (failed !== null) {
      settled = worse(settled, failed)
      continue
    }
    const counts = panel[0]!.kind === 'ok' ? panel[0]!.counts : []
    const tenants = new Set(
      w.timeline.flatMap(s =>
        s.kind === 'read' && s.exchange.principal.kind === 'persona'
          ? [s.exchange.principal.tenantId]
          : [],
      ),
    ).size
    return reject(
      'aggregate_count_plant_privacy_unproven',
      `every wire check passed at ${JSON.stringify(path)} (prober counts ${counts.join(',')}; ` +
        `${shape.plants} plants, ${shape.unplants} unplants, ${tenants} reader tenants), but nothing in the round ` +
        `proves a plant is private to its owner tenant: a plant published to every tenant moves every reader's ` +
        `count the same way, so a count-only round is never confirmed`,
    )
  }
  return reject(
    settled!.why,
    `no integer leaf of ${candidates.size} witnesses the causal count (${settled!.kind}: ${settled!.why})`,
  )
}
