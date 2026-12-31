/**
 * P2-2D-4a2 prereq: the `observational_quotient` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It settles one host-sealed differential round on the `observational_quotient` effect
 * (`../effects/observational-quotient-effect.ts`): the round is a ledger of sealed arms (host order stamp on the
 * round's one counter, the host's single-pass `QuotientRequest` decode `decoded | contradicted | truncated`, the
 * whole-or-truncated response) plus either one citation per six-arm name (`base_1 < base_2 < t1 < f1 < f2 < t2`, or
 * the mirror; an arm the host never recorded is `missing`) and the round's observation plane, a first-order
 * host-randomized schedule citing its two baselines and `2K` injected arms (`RandomizedQuotientRound`), or a
 * `stored_trigger_abba` schedule citing every store and trigger read of its `2 + 2K` host-randomized steps from the
 * same ledger (`StoredQuotientRound`). Stored pairs are ADJACENT (Space 2, `O_K`; sync with the effect's module doc):
 * pair `k` is `[injected[2k], injected[2k + 1]]`, one true and one false step in the orientation the host drew by
 * CSPRNG after every pre-window exchange committed; the effect judges the shape (`K >= STORED_SCHEDULE_PAIR_FLOOR`,
 * balance, never globally alternating), the adapter only cites and custodies.
 *
 * The adapter only resolves citations and checks custody; every ordering, request, response and plane rule is the
 * effect's. It adds:
 *  - citation custody: every arm name cites exactly one ledger arm (`arm_missing`, `arm_uncited`, `ledger_duplicate`);
 *  - clock custody: every cited arm carries a host order stamp (`arm_unstamped`: an arm the round's host never
 *    dispatched has no place on the counter, so no ordering can be read from it);
 *  - operand custody (QA-C60-D6BF58B14D): every operand word the plane credits is a host-minted canary; a
 *    model-supplied one never controls the dimension (`operand_not_host_fresh`), whatever else the round shows.
 *
 * `settleQueryDifferentialRound` is the one authoritative `query_differential` settlement (`sqli_boolean` / `nosqli`;
 * `sqli_error` never confirms on this plane; a six-arm round is the screen that never confirms, a `RandomizedQueryDiffRound`
 * the first-order proof). The first-order plane is read off the sealed statuses (`firstOrderPlaneOf`), never claimed by the
 * host. The host's recorded arms are sealed through one
 * `EvidenceView` (raw wire text wins over pre-parsed records), each decoded once into its `QuotientRequest` over the
 * whole request plane (`sealedQuotientRequest`: the recorded origin rides the route, so an arm sent to another origin is
 * `route_mismatch`; every path segment, sealed query pair, body leaf and slotted header is a leaf, so no request byte
 * outside the slot escapes `slot_variance`; `unslottedHeaders`, `pathSpelling`), the slot resolved as the one leaf splitting `true_1` from
 * `false_1`, then settled above. A repeated response JSON key (`response_duplicate_key`) rejects before the effect; an
 * error outcome (`foldOutcome`: also a GraphQL / JSON-RPC error under `200`) rejects only once custody, order and the
 * request plane hold, in the effect's baseline / true / false group order.
 */
import {
  evaluateObservationalQuotientEffect,
  isLookupDenialStatus,
  locationPathOf,
  triggerSlotOf,
  type FirstOrderPlaneKind,
  type ObservationPlane,
  type ObservationalQuotientInput,
  type ObservationalQuotientResult,
  type OrderSpan,
  type QuotientArm,
  type QuotientArmName,
  type QuotientCanary,
  type QuotientLeaf,
  type QuotientRequest,
  type QuotientResponse,
  type RandomizedPlane,
  type RandomizedSchedule,
  type RoundCanaries,
  type StoredInjectedStep,
  type StoredPolarity,
  type StoredSchedule,
  type StoredStep,
} from '../effects/observational-quotient-effect.ts'
import {
  evaluateSqlContainment,
  sqlContainmentProofText,
  type SqlBreakoutCanary,
  type SqlStatementJournal,
} from '../effects/sql-containment.ts'
import { unicodeTokens } from '../../../core/text/unicode-tokens.ts'
import { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import type { EvidenceView } from '../../evidence-view/types.ts'
import {
  exchangeNamesCreatedLocation,
  foldOutcome,
  foldSealedOutcome,
  outcomeIsOk,
  type OutcomeExchange,
} from '../../support/typed-outcome.ts'
import { requestBodyLeaves } from '../../support/wire-body-identity.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  settleSqlCanaryRound,
  sqlCanaryProbeOf,
  sqlCanaryProofText,
  type SealedCanaryArm,
  type SqlCanaryRound,
} from './sql-canary-adapter.ts'

/** A host exchange id of the round's sealed ledger (the adapter resolves it to the arm the host sealed). */
type ArmId = string

/** The arm's place on the round's one host order counter (`unstamped`: never dispatched by the round's host). */
export type QuotientArmStamp =
  | { readonly kind: 'stamped'; readonly span: OrderSpan }
  | { readonly kind: 'unstamped' }
export interface SealedQuotientArm {
  readonly exchangeId: ArmId
  readonly stamp: QuotientArmStamp
  readonly request: QuotientRequest
  readonly response: QuotientResponse
}
export type CitedQuotientArm =
  | { readonly kind: 'observed'; readonly arm: ArmId }
  | { readonly kind: 'missing' }
/** One host-sealed six-arm differential round. */
export interface ObservationalQuotientRound {
  /** Every sealed arm the round cites, each exchange id once. */
  readonly ledger: readonly SealedQuotientArm[]
  /** The claim's probe: one injected ABBA arm. */
  readonly probe: ArmId
  /** The decoded leaf path every arm fills. */
  readonly slot: string
  readonly arms: Readonly<Record<QuotientArmName, CitedQuotientArm>>
  readonly plane: ObservationPlane
}
/**
 * The effect's stored plane with every store and trigger read cited from the round ledger (the adapter resolves and
 * custody-checks each like a six-arm arm, never a caller-built arm).
 */
export interface QuotientRoundPlane extends StoredSchedule<CitedQuotientArm> {
  readonly kind: 'stored_trigger_abba'
  readonly pairCanaries: readonly QuotientCanary[]
  /** Each store's created `Location` path, by store id (`StoredSchedulePlane.createdLocations`). */
  readonly createdLocations: ReadonlyMap<ArmId, readonly string[]>
}
/** One host-sealed `2 + 2K`-step stored schedule round; the probe is one injected store. */
export interface StoredQuotientRound {
  readonly ledger: readonly SealedQuotientArm[]
  readonly probe: ArmId
  readonly slot: string
  readonly plane: QuotientRoundPlane
}
/** One host-sealed first-order randomized schedule round; the probe is one injected arm. */
export interface RandomizedQuotientRound {
  readonly ledger: readonly SealedQuotientArm[]
  readonly probe: ArmId
  readonly slot: string
  readonly plane: RandomizedPlane<CitedQuotientArm>
}
type SealedQuotientRound =
  | ObservationalQuotientRound
  | RandomizedQuotientRound
  | StoredQuotientRound
const isStoredRound = (r: SealedQuotientRound): r is StoredQuotientRound =>
  r.plane.kind === 'stored_trigger_abba'

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]

type Fail = Extract<ObservationalQuotientResult, { readonly ok: false }>
type Code = Fail['rejectCode']
const NEXT_MOVE: Readonly<Record<Code, Fail['unsat']['nextMove']>> = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const fail = (rejectCode: Code, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'observational_quotient',
      reason,
      nextMove: NEXT_MOVE[rejectCode],
    }),
  })

/**
 * Every operand canary the plane credits (the two round canaries). A cast plane of any other kind credits none; the
 * effect then rejects it `plane_unsupported`.
 */
const planeCanaries = (p: ObservationPlane): readonly QuotientCanary[] =>
  p.kind === 'http_abba' || p.kind === 'status_abba'
    ? [p.operandCanaries.round_1, p.operandCanaries.round_2]
    : []

/** Resolves, custody-checks and settles one sealed six-arm, randomized or stored-schedule round (module doc); pure. */
export function settleObservationalQuotientRound(
  round: SealedQuotientRound,
): ObservationalQuotientResult {
  const ledger = new Map<ArmId, SealedQuotientArm>()
  for (const arm of round.ledger) {
    if (ledger.has(arm.exchangeId))
      return fail('causal_spec_malformed', `ledger_duplicate:${arm.exchangeId}`)
    ledger.set(arm.exchangeId, arm)
  }
  const resolveArm = (c: CitedQuotientArm, label: string): Fail | QuotientArm => {
    if (c.kind === 'missing') return fail('causal_spec_malformed', `arm_missing:${label}`)
    const sealed = ledger.get(c.arm)
    if (sealed === undefined) return fail('causal_spec_malformed', `arm_uncited:${label}`)
    if (sealed.stamp.kind === 'unstamped')
      return fail('causal_boundary_uncontrolled', `arm_unstamped:${label}`)
    return {
      exchangeId: sealed.exchangeId,
      span: sealed.stamp.span,
      request: sealed.request,
      response: sealed.response,
    }
  }
  if (isStoredRound(round)) return settleStoredRound(round, resolveArm)
  if (!('arms' in round)) return settleRandomizedRound(round, resolveArm)
  const arms = new Map<QuotientArmName, QuotientArm>()
  for (const name of ARM_NAMES) {
    const arm = resolveArm(round.arms[name], name)
    if ('ok' in arm) return arm
    arms.set(name, arm)
  }
  if (planeCanaries(round.plane).some(c => c.kind !== 'host_minted'))
    return fail('causal_boundary_uncontrolled', 'operand_not_host_fresh')
  const input: ObservationalQuotientInput = {
    slot: round.slot,
    arms: Object.fromEntries(arms) as Record<QuotientArmName, QuotientArm>,
    plane: round.plane,
  }
  return evaluateObservationalQuotientEffect(round.probe, input)
}

/** The first-order randomized leg: both baselines, then every injected arm, resolved in host send order. */
function settleRandomizedRound(
  { probe, slot, plane: p }: RandomizedQuotientRound,
  resolveArm: (c: CitedQuotientArm, label: string) => Fail | QuotientArm,
): ObservationalQuotientResult {
  const arms: QuotientArm[] = []
  for (const [k, c] of [...p.baselines, ...p.injected.map(s => s.arm)].entries()) {
    const arm = resolveArm(c, k < 2 ? `base_${k + 1}` : storedStepName(k - 2))
    if ('ok' in arm) return arm
    arms.push(arm)
  }
  if (p.pairCanaries.some(c => c.kind !== 'host_minted'))
    return fail('causal_boundary_uncontrolled', 'operand_not_host_fresh')
  const injected = p.injected.map((s, k) => ({ polarity: s.polarity, arm: arms[k + 2]! }))
  return evaluateObservationalQuotientEffect(probe, {
    slot,
    plane: { ...p, baselines: [arms[0]!, arms[1]!], injected },
  })
}

/** The stored-schedule leg: every step's store, then its trigger, resolved in host send order. */
function settleStoredRound(
  round: StoredQuotientRound,
  resolveArm: (c: CitedQuotientArm, label: string) => Fail | QuotientArm,
): ObservationalQuotientResult {
  const p = round.plane
  const step = (s: StoredStep<CitedQuotientArm>, name: string): Fail | StoredStep => {
    const store = resolveArm(s.store, name)
    if ('ok' in store) return store
    const trigger = resolveArm(s.trigger, `trigger:${name}`)
    return 'ok' in trigger ? trigger : { store, trigger }
  }
  const b1 = step(p.baselines[0], 'base_1')
  if ('ok' in b1) return b1
  const b2 = step(p.baselines[1], 'base_2')
  if ('ok' in b2) return b2
  const injected: StoredInjectedStep[] = []
  for (const [k, s] of p.injected.entries()) {
    const r = step(s, storedStepName(k))
    if ('ok' in r) return r
    injected.push({ ...r, polarity: s.polarity })
  }
  if (p.pairCanaries.some(c => c.kind !== 'host_minted'))
    return fail('causal_boundary_uncontrolled', 'operand_not_host_fresh')
  return evaluateObservationalQuotientEffect(round.probe, {
    slot: round.slot,
    plane: {
      kind: 'stored_trigger_abba',
      scheduleCustody: p.scheduleCustody,
      triggerBinding: p.triggerBinding,
      baselines: [b1, b2],
      injected,
      pairCanaries: p.pairCanaries,
      createdLocations: p.createdLocations,
    },
  })
}
/** The `k`-th (0-based) injected step's name in reject reasons (`step_1` is the first after the baselines). */
const storedStepName = (k: number): string => `step_${k + 1}`

export type QueryDiffVulnClass = 'sqli_boolean' | 'sqli_error' | 'nosqli'
/** One recorded arm: its raw wire planes plus its host order stamp. */
export interface QueryDiffExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly method: string
  readonly pathAndQuery: string
  readonly stamp: QuotientArmStamp
}
/** One six-arm first-order screen (`false_2` is the claim's probe): it names a defect, and never confirms. */
export interface FirstOrderQueryDiffRound {
  readonly vulnClass: QueryDiffVulnClass
  readonly arms: Readonly<Record<QuotientArmName, QueryDiffExchange>>
  /** QA-C60-D6BF58B14D: the host-minted operand words of each ABBA round (`round_1` = `true_1 / false_1`). */
  readonly roundCanaries: RoundCanaries
}
/** One first-order host-randomized schedule in send order; the last injected false arm is the probe. */
export interface RandomizedQueryDiffRound extends RandomizedSchedule<QueryDiffExchange> {
  readonly vulnClass: QueryDiffVulnClass
  readonly order: 'randomized_pairs'
  /** Pair `k`'s host-minted operand words. */
  readonly pairCanaries: readonly QuotientCanary[]
}
/**
 * A two-step stored round (`stored_trigger_abba`): `2 + 2K` host steps in send order, each a STORE request (the slot
 * rides it) and the trigger read the host sent right after it, identical across steps but for the created id its
 * `triggerBinding` names; the last injected false store is the probe.
 */
export interface StoredQueryDiffRound extends StoredSchedule<QueryDiffExchange> {
  readonly vulnClass: QueryDiffVulnClass
  readonly order: 'store_then_trigger'
  /** Pair `k`'s host-minted operand words (the adjacent `injected[2k]` / `injected[2k + 1]` true and false stores). */
  readonly pairCanaries: readonly QuotientCanary[]
}
/**
 * Council 2 M2: one 1-request SQL Token-Containment round (`sql-containment.ts`): the probe carrying the host's
 * breakout canary, every other exchange the host dispatched from the mint through the probe's completion, and the
 * cloned server's statement journal. The probe decodes over the whole request plane (every header a leaf), so a quote
 * any request byte outside the slot carries is the client's own.
 */
export interface SqlContainmentRound {
  readonly kind: 'sql_containment'
  readonly vulnClass: 'sqli_boolean'
  readonly probe: QueryDiffExchange
  readonly others: readonly QueryDiffExchange[]
  readonly canary: SqlBreakoutCanary
  readonly journal: SqlStatementJournal
}
export type QueryDiffRound =
  | FirstOrderQueryDiffRound
  | RandomizedQueryDiffRound
  | StoredQueryDiffRound
  | SqlContainmentRound
  | SqlCanaryRound<QueryDiffExchange>
type QuotientQueryDiffRound = Exclude<QueryDiffRound, { readonly kind: string }>
const isStored = (r: QueryDiffRound): r is StoredQueryDiffRound =>
  'order' in r && r.order === 'store_then_trigger'
export interface QueryDiffVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'query_differential'
  readonly vulnClass: QueryDiffVulnClass
  /** `confirmed`, or the reject reason's code (`slot_unresolved`, `operand_not_host_fresh`, ...). */
  readonly reasonCode: string
  readonly reason: string
  /** The offending arm of an arm-level reject (repeated response key, envelope error), else the probe (`false_2`). */
  readonly witnessExchangeId: string
  /** A confirmed round's computed proof entropy in bits (schedule draw, or breakout canary); `0` when rejected. */
  readonly entropyBits: number
}

const headerName = (k: string): string => k.trim().toLowerCase()
const headerValues = (e: QueryDiffExchange): Map<string, string> =>
  new Map(Object.entries(e.requestHeaders ?? {}).map(([k, v]) => [headerName(k), String(v).trim()]))

/** One recorded request of the round with its polarity group (`base`, or the injected arm's polarity). */
interface PolarExchange {
  readonly name: string
  readonly group: 'base' | StoredPolarity
  readonly ex: QueryDiffExchange
}

/**
 * Request headers that never ride the slot plane: `content-length` (the body's framing, whose bytes are already leaves)
 * and per-request nonces. A nonce is credited only when its value is witnessed uncorrelated with polarity
 * (c60-a69af2433d), all three of:
 *  - sent on every arm, both baselines included: a header the baselines never carry rides only the injected arms, so
 *    its very presence tracks the injection;
 *  - fresh on each injected arm: pairwise distinct values, none a baseline's, so no value repeats within or across
 *    polarities;
 *  - no word-token splits the true arms from the false arms (none rides two arms of one polarity and no arm of the
 *    other): a value carrying a fresh host handle beside constant polarity-bearing text stays a leaf.
 * Every other header is a `header:` leaf, so a header that varies with polarity fails `slot_unresolved` /
 * `slot_variance`.
 */
function unslottedHeaders(arms: readonly PolarExchange[]): Set<string> {
  const maps = arms.map(a => [a.group, headerValues(a.ex)] as const)
  const names = new Set(maps.flatMap(([, m]) => [...m.keys()]))
  const out = new Set(['content-length'])
  for (const h of names) {
    const base = maps.filter(([g]) => g === 'base').map(([, m]) => m.get(h))
    const injected = maps.filter(([g]) => g !== 'base').map(([g, m]) => [g, m.get(h)] as const)
    const values = injected.map(([, v]) => v)
    const fresh = values.every(v => v !== undefined && !base.includes(v))
    if (base.includes(undefined) || !fresh || new Set(values).size !== values.length) continue
    const tokens = (g: StoredPolarity): ReadonlySet<string>[] =>
      injected.filter(([x]) => x === g).map(([, v]) => new Set(unicodeTokens(v!)))
    const [ts, fs] = [tokens('true'), tokens('false')]
    const splits = (a: ReadonlySet<string>[], b: ReadonlySet<string>[]) =>
      a.some((x, i) =>
        [...x].some(w => a.some((y, j) => j !== i && y.has(w)) && !b.some(z => z.has(w))),
      )
    if (!splits(ts, fs) && !splits(fs, ts)) out.add(h)
  }
  return out
}

const requestUrl = (e: QueryDiffExchange): URL => new URL(e.pathAndQuery, 'http://round.invalid')
const pathSegments = (url: URL): readonly string[] => url.pathname.slice(1).split('/')

/** Each path segment decoded once as its `path:<i>` leaf, or `null` when any segment holds a malformed escape. */
function pathLeaves(url: URL): readonly QuotientLeaf[] | null {
  const leaves: QuotientLeaf[] = []
  for (const [i, raw] of pathSegments(url).entries()) {
    const value = decodeComponentOrNull(raw)
    if (value === null) return null
    leaves.push({ path: `path:${i}`, value })
  }
  return leaves
}

/**
 * The raw spelling of every path segment but the slot's own: `/it%65ms/1` and `/items/1` decode alike yet a router may
 * serve them apart, so an arm spelled differently outside the slot is `slot_variance`.
 */
const pathSpelling = (e: QueryDiffExchange, slot: string | null): QuotientLeaf => ({
  path: 'path#raw',
  value: JSON.stringify(
    pathSegments(requestUrl(e)).map((raw, i) => (`path:${i}` === slot ? null : raw)),
  ),
})

/**
 * The request plane as the sealed view reads it (raw wire text; a contradiction — bad escape, second `?`, repeated
 * query or JSON key — or a lossy body never decodes). Every request byte outside the slot binds (C-BIND-2): the route
 * carries the recorded origin and the URL's own origin (an arm sent elsewhere on one path never matches), `path:<i>`
 * leaves are the decoded path segments (a malformed escape is `contradicted`), `query:` leaves are the sealed query pairs themselves (never a merged decode a body key could shadow, nor a non-REST decode
 * that drops a GraphQL document), then `requestBodyLeaves` and every slotted `header:` leaf.
 */
function sealedQuotientRequest(
  view: EvidenceView,
  e: QueryDiffExchange,
  unslotted: ReadonlySet<string>,
): QuotientRequest {
  const ref = view.ref(e.exchangeId)
  if ('kind' in ref) return { kind: 'truncated' }
  // A repeated query key has two readings (a decoder keeps one value, the server may read another): never decoded.
  const pairs = view.queryPairs(ref)
  if (!pairs.ok || new Set(pairs.value.map(([k]) => k)).size !== pairs.value.length)
    return { kind: 'contradicted' }
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return { kind: 'contradicted' }
  const raw = view.rawBodyText(ref, 'request')
  if ('kind' in raw && raw.suffix !== 'envelope_absent') return { kind: 'truncated' }
  const headers = e.requestHeaders ?? {}
  const body = 'kind' in raw ? undefined : view.read(raw)
  const url = requestUrl(e)
  const path = pathLeaves(url)
  if (path === null) return { kind: 'contradicted' }
  const bodyPlane = requestBodyLeaves(headerValues(e).get('content-type'), body)
  if (typeof bodyPlane === 'string') return { kind: bodyPlane }
  const d = decodeProtocolRequest({ method: e.method, path: e.pathAndQuery, headers, body })
  return {
    kind: 'decoded',
    method: e.method.trim().toUpperCase(),
    route: JSON.stringify([e.origin ?? '', url.origin]),
    operation: d.transport === 'rest' ? '' : d.opId,
    leaves: [
      ...path,
      ...pairs.value.map(([k, value]) => ({ path: `query:${k}`, value })),
      ...bodyPlane,
      ...[...headerValues(e)]
        .filter(([k]) => !unslotted.has(k))
        .map(([k, value]) => ({ path: `header:${k}`, value })),
    ],
  }
}

/** The sealed response plane: `whole` raw text, `truncated` when lossy / cut, `contradicted` on a repeated JSON key. */
function sealedQuotientResponse(
  view: EvidenceView,
  e: QueryDiffExchange,
): QuotientResponse | 'contradicted' {
  const ref = view.ref(e.exchangeId)
  if ('kind' in ref) return { kind: 'truncated' }
  const raw = view.rawBodyText(ref, 'response')
  if ('kind' in raw || typeof e.status !== 'number') return { kind: 'truncated' }
  const walk = view.walkPayload(ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return 'contradicted'
  return { kind: 'whole', status: e.status, text: view.read(raw) }
}

const QD_EPOCH = Object.freeze({ id: 'query-differential-round' })
const NO_UNSLOTTED_HEADERS: ReadonlySet<string> = new Set<string>()
const UNREAD_RESPONSE: QuotientResponse = Object.freeze({ kind: 'truncated' })
/** The effect's response-plane groups, judged in this order (`true_arm_error` before `false_arm_error`). */
const OUTCOME_GROUPS: readonly (readonly [string, PolarExchange['group']])[] = [
  ['baseline_error', 'base'],
  ['true_arm_error', 'true'],
  ['false_arm_error', 'false'],
]
const SIX_ARM_GROUP: Readonly<Record<QuotientArmName, PolarExchange['group']>> = Object.freeze({
  base_1: 'base',
  base_2: 'base',
  true_1: 'true',
  false_1: 'false',
  true_2: 'true',
  false_2: 'false',
})
/** The round's store (or six-arm) requests and, for a stored round, its trigger reads, each in host send order. */
function polarExchanges(input: QuotientQueryDiffRound): {
  readonly stores: readonly PolarExchange[]
  readonly triggers: readonly PolarExchange[]
} {
  if ('arms' in input)
    return {
      stores: ARM_NAMES.map(name => ({ name, group: SIX_ARM_GROUP[name], ex: input.arms[name] })),
      triggers: [],
    }
  if (!isStored(input))
    return {
      stores: [
        ...input.baselines.map((ex, k) => ({ name: `base_${k + 1}`, group: 'base' as const, ex })),
        ...input.injected.map((s, k) => ({
          name: storedStepName(k),
          group: s.polarity,
          ex: s.arm,
        })),
      ],
      triggers: [],
    }
  const steps = [
    ...input.baselines.map((s, k) => ({ ...s, name: `base_${k + 1}`, group: 'base' as const })),
    ...input.injected.map((s, k) => ({ ...s, name: storedStepName(k), group: s.polarity })),
  ]
  return {
    stores: steps.map(s => ({ name: s.name, group: s.group, ex: s.store })),
    triggers: steps.map(s => ({ name: s.name, group: s.group, ex: s.trigger })),
  }
}

/** The path of the created `Location` each store answer names (`exchangeNamesCreatedLocation`), by store id. */
const createdLocationsOf = (
  stores: readonly PolarExchange[],
): ReadonlyMap<ArmId, readonly string[]> =>
  new Map(
    stores.flatMap(({ ex }) => {
      const named = exchangeNamesCreatedLocation(ex)
      const path = named === null ? null : locationPathOf(named.target)
      return path === null ? [] : [[ex.exchangeId, path] as const]
    }),
  )

/** The first-order plane the sealed statuses show: `status_abba` when every false arm is a lookup denial. */
const firstOrderPlaneOf = (arms: readonly PolarExchange[]): FirstOrderPlaneKind =>
  arms.every(a => a.group !== 'false' || isLookupDenialStatus(a.ex.status ?? 0))
    ? 'status_abba'
    : 'http_abba'

/** The verdict / reject constructors of one round whose probe is `probe`. */
function verdictsOf(vulnClass: QueryDiffVulnClass, probe: string) {
  const verdict = (
    reasonCode: string,
    reason: string,
    witness = probe,
    entropyBits = 0,
  ): QueryDiffVerdict =>
    Object.freeze({
      confirmed: reasonCode === 'confirmed',
      oracleId: 'query_differential',
      vulnClass,
      reasonCode,
      reason,
      witnessExchangeId: witness,
      entropyBits,
    })
  const reject = (
    r: { readonly rejectCode: Code; readonly unsat: { readonly reason: string } },
    witness = probe,
  ): QueryDiffVerdict =>
    verdict(r.unsat.reason.split(':', 1)[0]!, `${r.rejectCode}: ${r.unsat.reason}`, witness)
  return { verdict, reject }
}

const spanOf = (e: QueryDiffExchange): OrderSpan | null =>
  e.stamp.kind === 'stamped' ? e.stamp.span : null
/** The exchanges as one sealed view, or `null` when the seal refuses one of them. */
function viewOf(exchanges: readonly QueryDiffExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: QD_EPOCH,
      custody: 'legacy_host_window',
      // `seq` is only the seal's slot: every order question reads the arms' host stamps.
      exchanges: exchanges.map((e, seq) => ({ ...e, seq })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

/** Seals the probe's request plane once and settles one SQL Token-Containment round (`SqlContainmentRound`); pure. */
function settleSqlContainmentRound(input: SqlContainmentRound): QueryDiffVerdict {
  const probe = input.probe
  const { verdict, reject } = verdictsOf(input.vulnClass, probe.exchangeId)
  const view = viewOf([probe])
  if (view === null) return reject(fail('causal_spec_malformed', 'arm_unsealable'))
  const result = evaluateSqlContainment({
    probe: {
      exchangeId: probe.exchangeId,
      span: spanOf(probe),
      // Every header is a leaf (framing included: a digit-only value never carries a quote).
      request: sealedQuotientRequest(view, probe, NO_UNSLOTTED_HEADERS),
    },
    others: input.others.map(e => ({ exchangeId: e.exchangeId, span: spanOf(e) })),
    canary: input.canary,
    journal: input.journal,
  })
  if (!result.ok) return reject(result)
  return verdict(
    'confirmed',
    sqlContainmentProofText(input.canary),
    probe.exchangeId,
    result.entropyBits,
  )
}

/** One canary exchange's response beside its sealed outcome; one with two readings is credited with neither. */
function sealedCanaryResponse(
  view: EvidenceView,
  e: QueryDiffExchange,
): SealedCanaryArm['response'] {
  const response = sealedQuotientResponse(view, e)
  const ref = view.ref(e.exchangeId)
  return response === 'contradicted' || response.kind === 'truncated' || 'kind' in ref
    ? { kind: 'truncated' }
    : { ...response, outcome: foldSealedOutcome(view, ref) }
}

/** Settles one out-of-scope SQL canary round (`sql-canary-adapter.ts`), each exchange sealed on its own. */
function settleCanary(input: SqlCanaryRound<QueryDiffExchange>): QueryDiffVerdict {
  const { verdict, reject } = verdictsOf(input.vulnClass, sqlCanaryProbeOf(input).exchangeId)
  const r = settleSqlCanaryRound(input, e => {
    const view = viewOf([e])
    if (view === null) return null
    return {
      exchangeId: e.exchangeId,
      span: spanOf(e),
      request: sealedQuotientRequest(view, e, NO_UNSLOTTED_HEADERS),
      response: sealedCanaryResponse(view, e),
    }
  })
  if (!r.ok) return reject(r)
  return verdict('confirmed', sqlCanaryProofText(input), undefined, r.entropyBits)
}

/** Seals, decodes and settles one host-recorded round of any shape (module doc); pure. */
export function settleQueryDifferentialRound(input: QueryDiffRound): QueryDiffVerdict {
  if ('kind' in input)
    return input.kind === 'sql_canary' ? settleCanary(input) : settleSqlContainmentRound(input)
  const round: QuotientQueryDiffRound = input
  const { vulnClass } = round
  const { stores, triggers } = polarExchanges(round)
  const probe = (stores.findLast(a => a.group === 'false') ?? stores.at(-1))?.ex.exchangeId ?? ''
  const { verdict, reject } = verdictsOf(vulnClass, probe)
  const exchanges = [...stores, ...triggers].map(a => a.ex)
  if (new Set(exchanges.map(e => e.exchangeId)).size !== exchanges.length)
    return reject(fail('causal_spec_malformed', 'duplicate_exchange'))
  const view = viewOf(exchanges)
  if (view === null) return reject(fail('causal_spec_malformed', 'arm_unsealable'))
  // A trigger's per-request nonces are judged over the triggers themselves (the same polarity-blind rule).
  const unslotted = unslottedHeaders(stores)
  const triggerUnslotted = unslottedHeaders(triggers)
  const sealed = new Map<string, SealedQuotientArm>()
  for (const [role, arms, slotless] of [
    ['', stores, unslotted],
    ['trigger:', triggers, triggerUnslotted],
  ] as const)
    for (const { name, ex: e } of arms) {
      const response = sealedQuotientResponse(view, e)
      if (response === 'contradicted')
        return reject(
          fail('causal_effect_unwitnessed', `response_duplicate_key:${role}${name}`),
          e.exchangeId,
        )
      sealed.set(e.exchangeId, {
        exchangeId: e.exchangeId,
        stamp: e.stamp,
        request: sealedQuotientRequest(view, e, slotless),
        response,
      })
    }
  const requestOf = (g: StoredPolarity): QuotientRequest | undefined => {
    const a = stores.find(x => x.group === g)
    return a === undefined ? undefined : sealed.get(a.ex.exchangeId)!.request
  }
  const [rt, rf] = [requestOf('true'), requestOf('false')]
  const valueAt = (r: Extract<QuotientRequest, { kind: 'decoded' }>, path: string) =>
    r.leaves.find(l => l.path === path)?.value
  const split =
    rt?.kind === 'decoded' && rf?.kind === 'decoded'
      ? [...new Set([...rt.leaves, ...rf.leaves].map(l => l.path))].filter(
          p => valueAt(rt, p) !== valueAt(rf, p),
        )
      : []
  if (rt?.kind === 'decoded' && rf?.kind === 'decoded' && split.length !== 1)
    return reject(fail('causal_spec_malformed', `slot_unresolved:${split.length}`))
  const slot = split[0] ?? ''
  // A trigger never carries the operand slot: its whole path is bound but for its created-id leaf.
  const triggerSlot = isStored(round) ? triggerSlotOf(round.triggerBinding) : null
  const ledger = [
    ...stores.map(a => ({ ex: a.ex, blank: slot })),
    ...triggers.map(a => ({ ex: a.ex, blank: triggerSlot })),
  ].map(({ ex, blank }): SealedQuotientArm => {
    const arm = sealed.get(ex.exchangeId)!
    const { request } = arm
    if (request.kind !== 'decoded') return arm
    return {
      ...arm,
      request: { ...request, leaves: [...request.leaves, pathSpelling(ex, blank)] },
    }
  })
  const observed = (e: QueryDiffExchange): CitedQuotientArm => ({
    kind: 'observed',
    arm: e.exchangeId,
  })
  const kind = firstOrderPlaneOf(stores)
  const settle = (arms: readonly SealedQuotientArm[]) =>
    isStored(round)
      ? settleObservationalQuotientRound({
          ledger: arms,
          probe,
          slot,
          plane: {
            kind: 'stored_trigger_abba',
            scheduleCustody: round.scheduleCustody,
            triggerBinding: round.triggerBinding,
            createdLocations: createdLocationsOf(stores),
            baselines: [
              {
                store: observed(round.baselines[0].store),
                trigger: observed(round.baselines[0].trigger),
              },
              {
                store: observed(round.baselines[1].store),
                trigger: observed(round.baselines[1].trigger),
              },
            ],
            injected: round.injected.map(s => ({
              polarity: s.polarity,
              store: observed(s.store),
              trigger: observed(s.trigger),
            })),
            pairCanaries: round.pairCanaries,
          },
        })
      : settleObservationalQuotientRound({
          ledger: arms,
          probe,
          slot,
          ...('arms' in round
            ? {
                arms: Object.fromEntries(
                  ARM_NAMES.map(n => [n, observed(round.arms[n])] as const),
                ) as Record<QuotientArmName, CitedQuotientArm>,
                plane: { kind, operandCanaries: round.roundCanaries },
              }
            : {
                plane: {
                  kind,
                  scheduleCustody: round.scheduleCustody,
                  baselines: [observed(round.baselines[0]), observed(round.baselines[1])],
                  injected: round.injected.map(s => ({
                    polarity: s.polarity,
                    arm: observed(s.arm),
                  })),
                  pairCanaries: round.pairCanaries,
                },
              }),
        })
  // Custody, order and the request plane judge before any response (the effect's own precedence): the round settled
  // with every response unread stops at its first earlier miss, else at `response_truncated`. A response-plane error
  // read first would refute a round whose arms the host never stamped or whose request is lossy / contradicted.
  const unread = settle(ledger.map(arm => ({ ...arm, response: UNREAD_RESPONSE })))
  if (!unread.ok && unread.unsat.reason !== 'response_truncated') return reject(unread)
  // Then the folded outcome, in the effect's group order (baseline, true, false): an envelope-level error (`200`
  // carrying a GraphQL / JSON-RPC error) is no observable predicate result. A cut response is the effect's to judge.
  // A stored round folds its stores' outcomes, then its triggers' (the trigger read is the observation).
  if (ledger.every(arm => arm.response.kind === 'whole')) {
    for (const [role, arms] of [
      ['', stores],
      ['trigger:', triggers],
    ] as const)
      for (const [code, group] of OUTCOME_GROUPS) {
        // The status plane's false arms are lookup denials by construction (`firstOrderPlaneOf`).
        if (group === 'false' && !isStored(round) && kind === 'status_abba') continue
        const errored = arms.find(a => a.group === group && !outcomeIsOk(foldOutcome(a.ex)))
        if (errored !== undefined)
          return reject(
            fail('causal_effect_unwitnessed', `${code}:${role}${errored.name}`),
            errored.ex.exchangeId,
          )
      }
  }
  const result = settle(ledger)
  if (!result.ok) return reject(result)
  if (vulnClass === 'sqli_error')
    return verdict('error_only_evidence', 'sqli_error is never confirmed by a boolean quotient')
  return verdict(
    'confirmed',
    isStored(round)
      ? `stored base ≈ true ≠ false on the trigger reads outside repeat-drift noise across ${round.pairCanaries.length} ` +
          'host-fresh pairs in a host-randomized schedule'
      : `base ≈ true ≠ false ${kind === 'status_abba' ? 'by lookup status' : 'outside repeat-drift noise'} across ` +
          `${stores.length / 2 - 1} host-fresh pairs in a host-randomized schedule`,
    probe,
    result.entropyBits,
  )
}
