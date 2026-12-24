/**
 * `custody: 'host_gap'` Kernel-Input Snapshot codec: a proof round the HOST rejected before any kernel oracle ran (an
 * unarmed write, a missing arm). It seals the round's recorded wire facts under the route's oracle name and the host's
 * own reject code, and carries no kernel input: `evaluateSnapshot` answers `null` for it and `check-kis-flips` counts it
 * apart, so a host gap can never read as a kernel veto shift.
 *
 * One constructor for both directions: the reader rebuilds a persisted row through {@link captureHostGapSnapshot}, so a
 * row in any other shape (a confirmation, a kernel body beside the tag, an uncited probe) is refused, never coerced.
 */
import type {
  KisCanary,
  KisCaptureMeta,
  KisClaims,
  KisFact,
  KisSnapshotEnvelope,
} from './kernel-input-snapshot.ts'

const KIS_HOST_GAP_CUSTODY = 'host_gap' as const

/** A rejected round with no kernel evaluation: never confirmed, never replayable, never carrying a kernel input. */
export interface KisHostGapSnapshotV1 extends KisSnapshotEnvelope {
  readonly custody: typeof KIS_HOST_GAP_CUSTODY
  readonly outcome: 'rejected'
  readonly reasonCode: string
  readonly headerContract?: never
  readonly causal?: never
  readonly scenario?: never
}

/** What the host holds of a rejected round that reached no kernel. */
export interface HostGapRound {
  /** The prove route's oracle. */
  readonly oracle: string
  /** The host's own reject code (`causal_write_unarmed`, ...). */
  readonly reasonCode: string
  readonly reason: string
  readonly missingFact: string | null
  /** The round's recorded exchanges in host order; `claims.probe` cites one of them. */
  readonly facts: readonly KisFact[]
  readonly claims: KisClaims
  readonly canaries: readonly KisCanary[]
}

export function captureHostGapSnapshot(
  round: HostGapRound,
  meta: KisCaptureMeta = {},
): KisHostGapSnapshotV1 {
  const { oracle, reasonCode, reason, missingFact, facts, claims, canaries } = round
  return {
    schemaVersion: 1,
    custody: KIS_HOST_GAP_CUSTODY,
    oracle,
    opId: meta.opId ?? null,
    outcome: 'rejected',
    reasonCode,
    failedStage: meta.failedStage ?? null,
    facts,
    personas: [...(meta.personas ?? [])],
    claims,
    canaries,
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason, missingFact },
  }
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isText = (v: unknown): v is string => typeof v === 'string' && v !== ''
const isNullableText = (v: unknown): v is string | null => v === null || typeof v === 'string'

/** The exact top-level fields {@link captureHostGapSnapshot} writes: any other one would be dropped by the rebuild. */
const FIELDS: Readonly<Record<string, true>> = {
  schemaVersion: true,
  custody: true,
  oracle: true,
  opId: true,
  outcome: true,
  reasonCode: true,
  failedStage: true,
  facts: true,
  personas: true,
  claims: true,
  canaries: true,
  policyPremise: true,
  verdict: true,
} satisfies Readonly<
  Record<Exclude<keyof KisHostGapSnapshotV1, 'headerContract' | 'causal' | 'scenario' | 'bindingLedger' | 'runGrantCustody'>, true>
>

/** A persisted `custody: 'host_gap'` row back as its capsule; `null` when it is not exactly one. */
export function parseHostGapCapsule(
  v: Readonly<Record<string, unknown>>,
): KisHostGapSnapshotV1 | null {
  if (v.custody !== KIS_HOST_GAP_CUSTODY || v.schemaVersion !== 1) return null
  if (!Object.keys(v).every(k => Object.hasOwn(FIELDS, k))) return null
  const { oracle, opId, reasonCode, failedStage, facts, personas, claims, canaries, verdict } = v
  if (v.outcome !== 'rejected' || v.policyPremise !== null) return null
  if (!isText(oracle) || !isText(reasonCode) || !isNullableText(opId) || !isNullableText(failedStage))
    return null
  if (!isRec(verdict) || verdict.confirmed !== false || typeof verdict.reason !== 'string') return null
  if (verdict.reasonCode !== reasonCode || verdict.rejectedBy !== reasonCode) return null
  const missingFact = verdict.missingFact
  if (!isNullableText(missingFact)) return null
  if (!Array.isArray(facts) || !Array.isArray(personas) || !Array.isArray(canaries)) return null
  if (!isRec(claims) || !facts.some(f => isRec(f) && f.exchangeId === claims.probe)) return null
  return captureHostGapSnapshot(
    {
      oracle,
      reasonCode,
      reason: verdict.reason,
      missingFact,
      facts,
      claims: claims as unknown as KisClaims,
      canaries,
    },
    { opId, failedStage, personas },
  )
}
