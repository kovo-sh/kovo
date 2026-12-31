/**
 * `query_differential` Kernel-Input Snapshot codec: the exact host-sealed round (`QueryDiffRound`: six-arm
 * screen, `randomized_pairs`, `store_then_trigger`, SQL containment or SQL canary) `settleQueryDifferentialRound` judged, carried verbatim as the `scenario` capsule of its own
 * family, so an offline replay re-derives the live verdict and reject code.
 *
 * The kernel's round names no actor, so the capsule records who sent each arm beside it ({@link ArmSender}), never inside
 * it. An arm whose sender is `unrecorded` (a capsule older than the record) is marked `actorless_capsule`
 * ({@link queryDiffFactOf}): it never reads as an anonymous serve, and its capsule can neither open a lead, refute one,
 * nor mark its operation attempted (`lead-admission.ts`).
 */
import type {
  QueryDiffExchange,
  QueryDiffRound,
  QueryDiffVerdict,
  QueryDiffVulnClass,
} from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type { SqlCanaryRound } from '../../kernel/causal/adapters/sql-canary-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
} from '../../kernel/causal/effects/observational-quotient-effect.ts'
import { settleQueryDifferentialRound } from '../../kernel/index.ts'
import { isRec, isStrList, mapQueryDiffExchanges, sqlCanaryAttacksOf } from './kis-capsule-arms.ts'
import type { KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import type {
  KisCanary,
  KisCaptureMeta,
  KisFact,
  KisKernelResult,
} from './kernel-input-snapshot.ts'
import { kisArmIdentityOf } from './kis-arm-identity.ts'
import type { ArmIdentitySchema } from '../../core/ports/arm-identity-port.ts'
import type { ArmSender, ArmSenders } from './kis-arm-sender.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The actor fields of an arm's fact. */
function actorFieldsOf(
  sender: ArmSender,
): Pick<KisFact, 'actorPersona' | 'actorTenant' | 'isAnonymous' | 'anonServeEligibility'> {
  switch (sender.kind) {
    case 'persona':
      return { actorPersona: sender.handle, actorTenant: sender.tenant }
    case 'anonymous':
      return { actorPersona: null, actorTenant: null, isAnonymous: true }
    case 'unrecorded':
      return { actorPersona: null, actorTenant: null, anonServeEligibility: 'actorless_capsule' }
    default:
      return assertNever(sender, 'ArmSender')
  }
}

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]
const isVulnClass = (v: unknown): v is QueryDiffVulnClass =>
  v === 'sqli_boolean' || v === 'sqli_error' || v === 'nosqli'

/**
 * Every recorded exchange of the round, in window order (a stored round: each store, then its trigger; a SQL
 * containment round: its probe, then every other exchange the host dispatched in the mint-to-probe window).
 */
export function queryDiffExchangesOf(round: QueryDiffRound): readonly QueryDiffExchange[] {
  const out: QueryDiffExchange[] = []
  mapQueryDiffExchanges(round, e => (out.push(e), e))
  return out
}

/** One sealed arm as a fact under its recorded sender; `null`: no origin, status or absolute path (`line`) was recorded. */
export function queryDiffFactOf(
  e: QueryDiffExchange,
  line: Pick<KisFact, 'path' | 'query' | 'queryPairs'> | null,
  schema: ArmIdentitySchema,
  sender: ArmSender,
): KisFact | null {
  if (!e.origin || line === null || typeof e.status !== 'number') return null
  const requestBody = e.requestBody ?? e.requestJson
  return {
    exchangeId: e.exchangeId,
    seq: null,
    origin: e.origin,
    method: e.method,
    ...line,
    ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
    ...(requestBody !== undefined && requestBody !== null ? { requestBody } : {}),
    status: e.status,
    ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    ...actorFieldsOf(sender),
    ...kisArmIdentityOf(e, schema),
    ...(e.stamp.kind === 'stamped'
      ? { sentOrder: e.stamp.span.startOrder, doneOrder: e.stamp.span.endOrder }
      : {}),
  }
}

/** The round's host-minted operand words: each rides the wire on its own, so each is its own shielded canary. */
function canariesOf(round: QueryDiffRound): KisCanary[] {
  // A SQL containment round's breakout canary rides the wire whole (its host-placed quote or operator included): one canary.
  if ('kind' in round && round.kind === 'sql_canary') return sqlCanaryValuesOf(round)
  if ('kind' in round)
    return round.canary.kind === 'model_supplied' ? [] : [operandCanary(round.canary.value)]
  const minted: readonly QuotientCanary[] =
    'arms' in round
      ? [round.roundCanaries.round_1, round.roundCanaries.round_2]
      : round.pairCanaries
  const words = minted.flatMap(c => (c.kind === 'host_minted' ? c.value.split(' ') : []))
  return [...new Set(words)].map(operandCanary)
}
/** A canary round's planted secret, or its planted cell value and the operands each draw sent. */
function sqlCanaryValuesOf(round: SqlCanaryRound<QueryDiffExchange>): KisCanary[] {
  const planted = round.mode === 'sql_canary_read' ? round.secret : round.initialValue
  const operands =
    round.mode === 'sql_canary_read'
      ? []
      : round.draws.flatMap(({ operands: o }) =>
          o.kind === 'host_minted' ? [o.left, o.right] : [],
        )
  const values = [...(planted.kind === 'host_minted' ? [planted.value] : []), ...operands]
  return [...new Set(values)].map(operandCanary)
}
const operandCanary = (value: string): KisCanary => ({
  value,
  purpose: 'query_differential_operand',
  ownerPersona: 'host',
  ownerTenant: null,
  mintedInExchangeId: null,
  mintedSeq: null,
})
const kernelResultOf = (v: QueryDiffVerdict): KisKernelResult => {
  const reasonCode = v.confirmed ? null : v.reasonCode
  return { confirmed: v.confirmed, reasonCode, rejectedBy: reasonCode, reason: v.reason }
}

/** The ids of the round's host-stamped baselines and of its probe (the last injected false arm / store). */
function claimIdsOf(round: QueryDiffRound): { probe: string; controls: string[] } {
  if ('arms' in round) {
    const { base_1, base_2, false_2 } = round.arms
    return { probe: false_2.exchangeId, controls: [base_1.exchangeId, base_2.exchangeId] }
  }
  if ('kind' in round && round.kind === 'sql_canary')
    return {
      probe: sqlCanaryAttacksOf(round).at(-1)!.exchangeId,
      controls: [round.control.exchangeId],
    }
  // A 1-request containment round has no baseline arm: its control is the statement journal itself.
  if ('kind' in round) return { probe: round.probe.exchangeId, controls: [] }
  if (round.order === 'randomized_pairs') {
    const controls = round.baselines.map(e => e.exchangeId)
    const probe = round.injected.findLast(s => s.polarity === 'false') ?? round.injected.at(-1)
    return { probe: probe?.arm.exchangeId ?? controls[0]!, controls }
  }
  const controls = round.baselines.map(s => s.store.exchangeId)
  const probe = round.injected.findLast(s => s.polarity === 'false') ?? round.injected.at(-1)
  return { probe: probe?.store.exchangeId ?? controls[0]!, controls }
}

/** One `settleQueryDifferentialRound` evaluation (the exact sealed round) + its verdict, as a replayable capsule. */
export function captureQueryDifferentialSnapshot(
  round: QueryDiffRound,
  verdict: QueryDiffVerdict,
  senders: ArmSenders,
  meta: KisCaptureMeta = {},
): KisScenarioSnapshotV1 {
  const result = kernelResultOf(verdict)
  return {
    schemaVersion: 1,
    oracle: 'query_differential',
    opId: meta.opId ?? null,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode: result.reasonCode,
    failedStage: meta.failedStage ?? null,
    facts: [],
    personas: [...(meta.personas ?? [])],
    claims: {
      mode: round.vulnClass,
      ...claimIdsOf(round),
      anonControls: [],
      transcript: queryDiffExchangesOf(round).map(e => e.exchangeId),
    },
    canaries: canariesOf(round),
    policyPremise: null,
    verdict: result,
    scenario: { family: 'query_differential', input: round, senders },
  }
}

/**
 * A stored round captured before its trigger binding was recorded was judged under one identical trigger request, which
 * is exactly `fixed`.
 */
const withTriggerBinding = (round: QueryDiffRound): QueryDiffRound =>
  'order' in round &&
  round.order === 'store_then_trigger' &&
  !Object.hasOwn(round, 'triggerBinding')
    ? { ...round, triggerBinding: { kind: 'fixed' } }
    : round

/** Re-evaluate a captured round against the unchanged kernel. */
export const replayQueryDifferentialRound = (round: QueryDiffRound): KisKernelResult =>
  kernelResultOf(settleQueryDifferentialRound(withTriggerBinding(round)))

// ------------------------------------------------------------------------------------------------
// Parse gate
// ------------------------------------------------------------------------------------------------

const isStamp = (s: unknown): boolean =>
  isRec(s) && (s.kind === 'unstamped' || (s.kind === 'stamped' && isRec(s.span)))
const isExchange = (e: unknown): boolean =>
  isRec(e) &&
  typeof e.exchangeId === 'string' &&
  typeof e.method === 'string' &&
  typeof e.pathAndQuery === 'string' &&
  isStamp(e.stamp)
const isStep = (s: unknown): s is Record<string, unknown> =>
  isRec(s) && isExchange(s.store) && isExchange(s.trigger)
const isCanary = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'model_supplied' ||
    (c.kind === 'host_minted' && typeof c.value === 'string' && typeof c.entropyBits === 'number'))
/** A stored round's trigger binding (absent: a capsule older than the record, `withTriggerBinding`). */
const triggerBindingParses = (b: unknown): boolean =>
  b === undefined ||
  (isRec(b) &&
    (b.kind === 'fixed' ||
      (b.kind === 'created_object' &&
        typeof b.slot === 'string' &&
        isRec(b.source) &&
        ((b.source.kind === 'json_pointer' && typeof b.source.path === 'string') ||
          (b.source.kind === 'location_segment' && Number.isSafeInteger(b.source.index))))))

const isSender = (s: unknown): boolean =>
  isRec(s) &&
  (s.kind === 'anonymous' ||
    s.kind === 'unrecorded' ||
    (s.kind === 'persona' &&
      typeof s.handle === 'string' &&
      !isUnauthenticatedPersonaId(s.handle) &&
      (s.tenant === null || typeof s.tenant === 'string')))
/** Whether a persisted `scenario.senders` is well formed (absent: a capsule older than the record). */
export const armSendersParse = (v: unknown): boolean =>
  v === undefined || (isRec(v) && Object.values(v).every(isSender))

/** Whether a persisted `scenario.input` is one whole round of any shape; a malformed one is refused, never coerced. */
export function queryDiffRoundParses(v: Readonly<Record<string, unknown>>): boolean {
  if (!isVulnClass(v.vulnClass)) return false
  if (v.kind === 'sql_canary') return sqlCanaryRoundParses(v)
  if (v.kind !== undefined) return sqlContainmentRoundParses(v)
  if (v.order === undefined) {
    const { arms, roundCanaries: rc } = v
    return (
      isRec(arms) &&
      Object.keys(arms).length === ARM_NAMES.length &&
      ARM_NAMES.every(n => isExchange(arms[n])) &&
      isRec(rc) &&
      isCanary(rc.round_1) &&
      isCanary(rc.round_2)
    )
  }
  const randomized = v.order === 'randomized_pairs'
  const isUnit = randomized ? isExchange : isStep
  return (
    (randomized || v.order === 'store_then_trigger') &&
    v.arms === undefined &&
    (randomized ? v.triggerBinding === undefined : triggerBindingParses(v.triggerBinding)) &&
    (v.scheduleCustody === 'host_randomized' || v.scheduleCustody === 'unattested') &&
    Array.isArray(v.baselines) &&
    v.baselines.length === 2 &&
    v.baselines.every(isUnit) &&
    Array.isArray(v.injected) &&
    v.injected.every(
      s =>
        isRec(s) &&
        isUnit(randomized ? s.arm : s) &&
        (s.polarity === 'true' || s.polarity === 'false'),
    ) &&
    Array.isArray(v.pairCanaries) &&
    v.pairCanaries.every(isCanary)
  )
}

/** A persisted `sql_containment` round: probe, other exchanges, breakout canary and statement journal all present. */
function sqlContainmentRoundParses(v: Readonly<Record<string, unknown>>): boolean {
  const { canary: c, journal: j } = v
  return (
    v.kind === 'sql_containment' &&
    v.vulnClass === 'sqli_boolean' &&
    v.arms === undefined &&
    v.order === undefined &&
    isExchange(v.probe) &&
    Array.isArray(v.others) &&
    v.others.every(isExchange) &&
    isRec(c) &&
    (c.kind === 'model_supplied' ||
      (((c.kind === 'host_minted' && typeof c.quoteOffset === 'number') ||
        (c.kind === 'host_minted_unquoted' && typeof c.operatorOffset === 'number')) &&
        typeof c.value === 'string' &&
        typeof c.entropyBits === 'number' &&
        typeof c.mintedOrder === 'number')) &&
    isRec(j) &&
    (j.kind === 'truncated' ||
      (j.kind === 'complete' && typeof j.orderEpochId === 'string' && Array.isArray(j.entries)))
  )
}

const isCell = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'sql_null' ||
    c.kind === 'unread' ||
    (c.kind === 'text' && typeof c.text === 'string'))
const isSnapshot = (s: unknown): boolean =>
  isRec(s) &&
  [s.snapshotId, s.hostSignature, s.epochId, s.catalogDigest].every(x => typeof x === 'string') &&
  isRec(s.span)
const isDraw = (d: unknown): boolean =>
  isRec(d) &&
  isExchange(d.exchange) &&
  isRec(d.operands) &&
  (d.operands.kind === 'model_supplied' ||
    (d.operands.kind === 'host_minted' &&
      typeof d.operands.left === 'string' &&
      typeof d.operands.right === 'string')) &&
  isCell(d.postCanaryCell) &&
  typeof d.snapshotOrder === 'number'
const isCanaryActor = (a: unknown): boolean =>
  isRec(a) &&
  (a.actor === 'anon' ||
    a.actor === 'low' ||
    a.actor === 'undeclared' ||
    (a.actor === 'privileged' &&
      isRec(a.lower) &&
      (a.lower.kind === 'not_observed' ||
        (a.lower.kind === 'observed' && isExchange(a.lower.exchange)))))

/** A persisted `sql_canary` round of either mode, with every exchange, cell and snapshot its mode names. */
function sqlCanaryRoundParses(v: Readonly<Record<string, unknown>>): boolean {
  const { framing: f } = v
  const scoped =
    v.vulnClass === 'sqli_boolean' &&
    v.arms === undefined &&
    v.order === undefined &&
    typeof v.table === 'string' &&
    isStrList(v.s0Tables) &&
    isRec(f) &&
    f.kind === 'single_host_quote' &&
    (f.quote === "'" || f.quote === '"') &&
    typeof f.offset === 'number' &&
    isExchange(v.control) &&
    isCanaryActor(v.actor)
  if (v.mode === 'sql_canary_read')
    return (
      scoped &&
      isCanary(v.secret) &&
      isExchange(v.probe) &&
      [v.preControlSnapshot, v.postControlSnapshot, v.postProbeSnapshot].every(isSnapshot)
    )
  return (
    scoped &&
    v.mode === 'sql_canary_write' &&
    isCanary(v.initialValue) &&
    isCell(v.preControlCanaryCell) &&
    isCell(v.postControlCanaryCell) &&
    Array.isArray(v.draws) &&
    v.draws.length === 4 &&
    v.draws.every(isDraw)
  )
}
