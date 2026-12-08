/**
 * C39-W0-E (re-exported by `domain.ts`): the plain host `RunCoverageSummary` persisted inside
 * `ReportBody.coverageSummary` (`reports.body` JSON, zero schema migrations). It reports what the run actually
 * inspected and settled — routes/modules, obligation outcomes by class, settlement tier, stop reason and a black-box
 * Good-Turing coverage estimate — and never a composite score.
 */

/** Settled obligation outcome classes plus `open` (unsettled frontier work). */
export const RUN_COVERAGE_OUTCOME_CLASSES = [
  'confirmed',
  'enforced_control',
  'not_applicable',
  'blocked_missing_prereq',
  'transient_error',
  'open',
] as const
export type RunCoverageOutcomeClass = (typeof RUN_COVERAGE_OUTCOME_CLASSES)[number]

/** Settlement tier attested by the settling stage: 0 static, 1 deterministic runtime, 2 agentic. */
export type RunCoverageSettlementTier = 0 | 1 | 2

/** One open frontier obligation, saved so a resumed run can hydrate it without re-probing settled work. */
export interface RunCoverageOpenObligation {
  readonly itemKey: string
  readonly lane: string
  readonly protocol: string
  readonly origin: string
  readonly classSig: string
  readonly status: string
  readonly score: number
  readonly tieKey: string
  readonly features: Readonly<Record<string, string | number | boolean>>
  /** Secret-redacted engine payload as JSON text; `null` when redaction could not round-trip it (fail closed, never raw). */
  readonly payloadJson: string | null
  readonly attempts: number
}

export interface RunCoverageSummary {
  readonly schemaVersion: 1
  /** Known Phase-0 routes, and those with at least one recorded live exchange. */
  readonly routes: { readonly known: number; readonly inspected: number }
  /** White-box declaring modules (route IR source files), and those with at least one inspected route. */
  readonly modules: { readonly known: number; readonly inspected: number }
  /** Settled frontier obligations per attested tier; settled rows without an attested tier stay `unattributed`. */
  readonly settledByTier: {
    readonly tier0: number
    readonly tier1: number
    readonly tier2: number
    readonly unattributed: number
  }
  readonly outcomes: Readonly<Record<RunCoverageOutcomeClass, number>>
  readonly stopReason: string
  /** Good-Turing sample coverage `1 - f1/n` over black-box operation observations; `null` when nothing was observed. */
  readonly gtC: number | null
  readonly hasUninspectedModules: boolean
  /** Open obligations at close, for `--resume-run` hydration (stripped from portable exports). */
  readonly openFrontierSnapshot?: readonly RunCoverageOpenObligation[]
}

const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function isOpenObligation(v: unknown): v is RunCoverageOpenObligation {
  if (!isRecord(v)) return false
  const strings = ['itemKey', 'lane', 'protocol', 'origin', 'classSig', 'status', 'tieKey'] as const
  return (
    strings.every(k => typeof v[k] === 'string') &&
    typeof v.score === 'number' &&
    Number.isFinite(v.score) &&
    isCount(v.attempts) &&
    isRecord(v.features) &&
    (v.payloadJson === null || typeof v.payloadJson === 'string')
  )
}

/**
 * Read a persisted `coverageSummary` from a report body. Legacy reports (written before C39) carry none and yield
 * `null`; a malformed summary also yields `null` so a resumed run never hydrates from a corrupt snapshot.
 */
export function readRunCoverageSummary(body: unknown): RunCoverageSummary | null {
  if (!isRecord(body) || !isRecord(body.coverageSummary)) return null
  const s = body.coverageSummary
  if (
    s.schemaVersion !== 1 ||
    typeof s.stopReason !== 'string' ||
    typeof s.hasUninspectedModules !== 'boolean'
  )
    return null
  const routes = readPair(s.routes)
  const modules = readPair(s.modules)
  const tiers = s.settledByTier
  const outcomes = s.outcomes
  if (!routes || !modules || !isRecord(tiers) || !isRecord(outcomes)) return null
  const { tier0, tier1, tier2, unattributed } = tiers
  if (!isCount(tier0) || !isCount(tier1) || !isCount(tier2) || !isCount(unattributed)) return null
  const outcomeCounts: Partial<Record<RunCoverageOutcomeClass, number>> = {}
  for (const k of RUN_COVERAGE_OUTCOME_CLASSES) {
    const n = outcomes[k]
    if (!isCount(n)) return null
    outcomeCounts[k] = n
  }
  const gtC =
    s.gtC === null
      ? null
      : typeof s.gtC === 'number' && s.gtC >= 0 && s.gtC <= 1
        ? s.gtC
        : undefined
  if (gtC === undefined) return null
  const snapshot = s.openFrontierSnapshot
  const openFrontierSnapshot: RunCoverageOpenObligation[] = []
  if (snapshot !== undefined) {
    if (!Array.isArray(snapshot)) return null
    for (const item of snapshot) {
      if (!isOpenObligation(item)) return null
      openFrontierSnapshot.push(item)
    }
  }
  return {
    schemaVersion: 1,
    routes,
    modules,
    settledByTier: { tier0, tier1, tier2, unattributed },
    outcomes: { ...ZERO_OUTCOMES, ...outcomeCounts },
    stopReason: s.stopReason,
    gtC,
    hasUninspectedModules: s.hasUninspectedModules,
    ...(snapshot !== undefined ? { openFrontierSnapshot } : {}),
  }
}

function readPair(v: unknown): { known: number; inspected: number } | null {
  return isRecord(v) && isCount(v.known) && isCount(v.inspected)
    ? { known: v.known, inspected: v.inspected }
    : null
}

/** All-zero outcome tally (every class present, so readers never see a missing key). */
export const ZERO_OUTCOMES: Readonly<Record<RunCoverageOutcomeClass, number>> = {
  confirmed: 0,
  enforced_control: 0,
  not_applicable: 0,
  blocked_missing_prereq: 0,
  transient_error: 0,
  open: 0,
}
