/**
 * `query_differential` Kernel-Input Snapshot codec: the exact host-sealed round (`QueryDiffRound`, six-arm or
 * `store_then_trigger`) `settleQueryDifferentialRound` judged, carried verbatim as the `scenario` capsule of its own
 * family, so an offline replay re-derives the live verdict and reject code.
 *
 * Tier 1 replay and diagnosis only. The kernel's round names no actor, so the capsule projects NO fact view
 * (`capsuleFactViewOf` -> `[]`): an actor-less arm would read as an anonymous serve, and a row without its probe fact
 * can neither open a lead, refute one, nor mark its operation attempted (`lead-admission.ts`).
 */
import type {
  QueryDiffExchange,
  QueryDiffRound,
  QueryDiffVerdict,
  QueryDiffVulnClass,
} from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
  StoredStep,
} from '../../kernel/causal/effects/observational-quotient-effect.ts'
import { settleQueryDifferentialRound } from '../../kernel/index.ts'
import type { KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import type { KisCanary, KisCaptureMeta, KisKernelResult } from './kernel-input-snapshot.ts'

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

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

type Step = StoredStep<QueryDiffExchange>

/** `round` with every recorded exchange mapped through `f` (the sanitizer's one entry into the round). */
export function mapQueryDiffExchanges(
  round: QueryDiffRound,
  f: (e: QueryDiffExchange) => QueryDiffExchange,
): QueryDiffRound {
  if ('arms' in round) {
    const { arms } = round
    return {
      ...round,
      arms: {
        base_1: f(arms.base_1),
        base_2: f(arms.base_2),
        true_1: f(arms.true_1),
        false_1: f(arms.false_1),
        true_2: f(arms.true_2),
        false_2: f(arms.false_2),
      },
    }
  }
  if ('kind' in round) return { ...round, probe: f(round.probe), others: round.others.map(f) }
  const step = <S extends Step>(s: S): S => ({ ...s, store: f(s.store), trigger: f(s.trigger) })
  const [b1, b2] = round.baselines
  return { ...round, baselines: [step(b1), step(b2)], injected: round.injected.map(step) }
}

/**
 * Every recorded exchange of the round, in window order (a stored round: each store, then its trigger; a SQL
 * containment round: its probe, then every other exchange the host dispatched in the mint-to-probe window).
 */
export const queryDiffExchangesOf = (round: QueryDiffRound): readonly QueryDiffExchange[] =>
  'arms' in round
    ? ARM_NAMES.map(n => round.arms[n])
    : 'kind' in round
      ? [round.probe, ...round.others]
      : [...round.baselines, ...round.injected].flatMap(s => [s.store, s.trigger])

/** The round's host-minted operand words: each rides the wire on its own, so each is its own shielded canary. */
function canariesOf(round: QueryDiffRound): KisCanary[] {
  // A SQL containment round's breakout canary rides the wire whole (its host-placed quote included): one canary.
  if ('kind' in round)
    return round.canary.kind === 'host_minted' ? [operandCanary(round.canary.value)] : []
  const minted: readonly QuotientCanary[] =
    'arms' in round
      ? [round.roundCanaries.round_1, round.roundCanaries.round_2]
      : round.pairCanaries
  const words = minted.flatMap(c => (c.kind === 'host_minted' ? c.value.split(' ') : []))
  return [...new Set(words)].map(operandCanary)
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
  // A 1-request containment round has no baseline arm: its control is the statement journal itself.
  if ('kind' in round) return { probe: round.probe.exchangeId, controls: [] }
  const controls = round.baselines.map(s => s.store.exchangeId)
  const probe = round.injected.findLast(s => s.polarity === 'false') ?? round.injected.at(-1)
  return { probe: probe?.store.exchangeId ?? controls[0]!, controls }
}

/** One `settleQueryDifferentialRound` evaluation (the exact sealed round) + its verdict, as a replayable capsule. */
export function captureQueryDifferentialSnapshot(
  round: QueryDiffRound,
  verdict: QueryDiffVerdict,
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
    scenario: { family: 'query_differential', input: round },
  }
}

/** Re-evaluate a captured round against the unchanged kernel. */
export const replayQueryDifferentialRound = (round: QueryDiffRound): KisKernelResult =>
  kernelResultOf(settleQueryDifferentialRound(round))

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

/** Whether a persisted `scenario.input` is one whole round of either order; a malformed one is refused, never coerced. */
export function queryDiffRoundParses(v: Readonly<Record<string, unknown>>): boolean {
  if (!isVulnClass(v.vulnClass)) return false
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
  return (
    v.order === 'store_then_trigger' &&
    v.arms === undefined &&
    (v.scheduleCustody === 'host_randomized' || v.scheduleCustody === 'unattested') &&
    Array.isArray(v.baselines) &&
    v.baselines.length === 2 &&
    v.baselines.every(isStep) &&
    Array.isArray(v.injected) &&
    v.injected.every(s => isStep(s) && (s.polarity === 'true' || s.polarity === 'false')) &&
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
      (c.kind === 'host_minted' &&
        typeof c.value === 'string' &&
        typeof c.quoteOffset === 'number' &&
        typeof c.entropyBits === 'number' &&
        typeof c.mintedOrder === 'number')) &&
    isRec(j) &&
    (j.kind === 'truncated' ||
      (j.kind === 'complete' && typeof j.orderEpochId === 'string' && Array.isArray(j.entries)))
  )
}
