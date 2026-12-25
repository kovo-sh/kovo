/**
 * `custody: 'host_gap'` Kernel-Input Snapshot codec: a proof round the HOST rejected before any kernel oracle ran (an
 * unarmed write, a missing arm). It seals the round's recorded wire facts under the route's oracle name and the host's
 * own reject code, and carries no kernel input: `evaluateSnapshot` answers `null` for it and `check-kis-flips` counts it
 * apart, so a host gap can never read as a kernel veto shift. A codec-less kernel's rejection that can still carry a
 * review lead has no replayable input either and is sealed the same way (`seam-role-witness-port.ts`).
 *
 * One constructor for both directions: the reader rebuilds a persisted row through {@link captureHostGapSnapshot}, so a
 * row in any other shape (a confirmation, a kernel body beside the tag, an uncited probe) is refused, never coerced.
 */
import { isDeepStrictEqual } from 'node:util'
import { isRec, isStr } from './kis-capsule-arms.ts'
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

const isText = (v: unknown): v is string => isStr(v) && v !== ''
const isNullableText = (v: unknown): v is string | null => v === null || isStr(v)

const isClaims = (v: unknown): v is KisClaims =>
  isRec(v) &&
  isText(v.probe) &&
  Array.isArray(v.anonControls) &&
  Array.isArray(v.controls) &&
  (v.transcript === null || Array.isArray(v.transcript))

/** A persisted `custody: 'host_gap'` row back as its capsule; `null` unless it is exactly what the constructor writes. */
export function parseHostGapCapsule(
  v: Readonly<Record<string, unknown>>,
): KisHostGapSnapshotV1 | null {
  const { oracle, opId, reasonCode, failedStage, facts, personas, claims, canaries, verdict } = v
  if (!isText(oracle) || !isText(reasonCode)) return null
  if (!isNullableText(opId) || !isNullableText(failedStage)) return null
  if (!isRec(verdict) || typeof verdict.reason !== 'string') return null
  const { reason, missingFact } = verdict
  if (!isNullableText(missingFact)) return null
  if (!Array.isArray(facts) || !Array.isArray(personas) || !Array.isArray(canaries)) return null
  if (!isClaims(claims) || !facts.some(f => isRec(f) && f.exchangeId === claims.probe)) return null
  const gap = captureHostGapSnapshot(
    { oracle, reasonCode, reason, missingFact, facts, claims, canaries },
    { opId, failedStage, personas },
  )
  return isDeepStrictEqual(gap, v) ? gap : null
}
