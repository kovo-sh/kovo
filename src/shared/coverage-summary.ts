/**
 * C39-W0-E (re-exported by `domain.ts`): the plain host `RunCoverageSummary` persisted inside
 * `ReportBody.coverageSummary` (`reports.body` JSON, zero schema migrations). It reports what the run actually
 * inspected and settled — routes/modules, obligation outcomes by class, settlement tier, stop reason and a black-box
 * Good-Turing coverage estimate — and never a composite score.
 *
 * Versioned: `RunCoverageSummaryV1 | RunCoverageSummaryV2`, told apart by `schemaVersion`. `readRunCoverageSummary` is
 * the one reader of persisted bodies and refuses a summary that breaks an integrity invariant:
 *   1. every count is a safe integer;          2. no count is negative;
 *   3. observed <= known in every stratum;     4. the stored completeness flag equals the one its counts derive;
 *   5. stratum labels are distinct;               6. proved <= requested <= found, and the surface lists each route left;
 *   7. the degraded sensor planes listed are the ones marked degraded.
 */

import { assertNever } from './run-status.ts'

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

/** Record kind of a durable frontier row: obligation `lead`s, retained `observation`s, `meta` resume checkpoints. */
export const FRONTIER_LANES = ['lead', 'observation', 'meta'] as const
export type FrontierLane = (typeof FRONTIER_LANES)[number]

/** One open frontier obligation, saved so a resumed run can hydrate it without re-probing settled work. */
export interface RunCoverageOpenObligation {
  readonly itemKey: string
  readonly lane: FrontierLane
  readonly origin: string
  readonly classSig: string
  readonly status: string
  readonly tieKey: string
  readonly features: Readonly<Record<string, string | number | boolean>>
  /** Secret-redacted engine payload as JSON text; `null` when redaction could not round-trip it (fail closed, never raw). */
  readonly payloadJson: string | null
  readonly attempts: number
}

/**
 * The routes the run found, and what it did with them. `found`: a spec, the source or the browser named the route, so this
 * is no count of every route in the app. `requested`: this run itself sent a request there. `proved`: a proof of this run
 * came to a judgment there, whatever it was. `not_recorded`: the run saved no route list, or its report predates this
 * field; never the same as zero.
 */
export type RunCoverageSurface =
  | { readonly kind: 'not_recorded' }
  | {
      readonly kind: 'recorded'
      readonly found: number
      readonly requested: number
      readonly proved: number
      /** Every found route no request was sent to, secrets removed (`GET /billing/export`): all `found - requested`. */
      readonly notRequested: readonly string[]
    }

/** The host's proof sensors, each watching one kind of effect the HTTP transcript cannot show. */
export const HOST_SENSOR_PLANES = [
  'oob',
  'browser_exec',
  'fs_sentinel',
  'db_diff',
  'statement_journal',
] as const
export type HostSensorPlane = (typeof HOST_SENSOR_PLANES)[number]

export interface HostSensorPlaneHealth {
  /** The run had this sensor: its port was bound, or a proof armed it. */
  readonly provisioned: boolean
  /** Readings that show the sensor worked. */
  readonly hits: number
  /** Times a proof needed the sensor and it gave no reading. */
  readonly unavailable: number
  /** Provisioned, and either `unavailable` at least once or exercised without one hit. */
  readonly degraded: boolean
}

/** `not_recorded`: the run left no engine counters, or its report predates this field; never the same as healthy. */
export type RunSensorHealth =
  | { readonly kind: 'not_recorded' }
  | {
      readonly kind: 'recorded'
      readonly planes: Readonly<Record<HostSensorPlane, HostSensorPlaneHealth>>
      readonly degradedPlanes: readonly HostSensorPlane[]
    }

/** What both versions record about the run's obligations and its stop. */
interface RunCoverageSettlement {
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
  /** Open obligations at close, for `--resume-run` hydration (never in a `PortableCoverageSummary`). */
  readonly openFrontierSnapshot?: readonly RunCoverageOpenObligation[]
  /** Route names of the app, so never in a `PortableCoverageSummary` either. */
  readonly surface: RunCoverageSurface
  /** Which host proof sensors worked; about the host, so never in a `PortableCoverageSummary`. */
  readonly sensorHealth: RunSensorHealth
}

export interface RunCoverageSummaryV1 extends RunCoverageSettlement {
  readonly schemaVersion: 1
  /** Known Phase-0 routes, and those with at least one recorded live exchange. */
  readonly routes: { readonly known: number; readonly inspected: number }
  /** White-box declaring modules (route IR source files), and those with at least one inspected route. */
  readonly modules: { readonly known: number; readonly inspected: number }
  readonly hasUninspectedModules: boolean
}

/** What a stratum counts; closed, so a portable summary can never carry a route, file or host name as a label. */
export const RUN_COVERAGE_STRATUM_LABELS = ['routes', 'modules'] as const
export type RunCoverageStratumLabel = (typeof RUN_COVERAGE_STRATUM_LABELS)[number]

export interface RunCoverageStratum {
  readonly label: RunCoverageStratumLabel
  readonly known: number
  readonly observed: number
}

export interface RunCoverageSummaryV2 extends RunCoverageSettlement {
  readonly schemaVersion: 2
  readonly strata: readonly RunCoverageStratum[]
  /** `coverageStrataComplete(strata)`: stored for readers, recomputed on every read. */
  readonly complete: boolean
}

export type RunCoverageSummary = RunCoverageSummaryV1 | RunCoverageSummaryV2

/** Why a persisted summary was refused: an unreadable shape, or the integrity invariant it breaks. */
export type CoverageSummaryViolation =
  | 'unsupported_version'
  | 'malformed'
  | 'unsafe_count'
  | 'negative_count'
  | 'observed_exceeds_known'
  | 'completeness_mismatch'
  | 'duplicate_label'

export type CoverageSummaryRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly violation: CoverageSummaryViolation }
  | { readonly kind: 'valid'; readonly summary: RunCoverageSummary }

/** Every stratum fully observed; a summary that measured nothing is never complete. */
export function coverageStrataComplete(strata: readonly RunCoverageStratum[]): boolean {
  return strata.length > 0 && strata.every(s => s.observed === s.known)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const memberOf = <const T extends string>(members: readonly T[], v: unknown): T | undefined =>
  members.find(m => m === v)

/** Carries the violation out of the nested field readers; never leaves `readRunCoverageSummary`. */
class Refusal extends Error {
  readonly violation: CoverageSummaryViolation
  constructor(violation: CoverageSummaryViolation) {
    super(violation)
    this.violation = violation
  }
}
function refuse(violation: CoverageSummaryViolation): never {
  throw new Refusal(violation)
}

function recordOf(v: unknown): Record<string, unknown> {
  return isRecord(v) ? v : refuse('malformed')
}
function textOf(v: unknown): string {
  return typeof v === 'string' ? v : refuse('malformed')
}
function countOf(v: unknown): number {
  if (typeof v !== 'number') return refuse('malformed')
  if (!Number.isSafeInteger(v)) return refuse('unsafe_count')
  return v < 0 ? refuse('negative_count') : v
}
function observedWithin(known: number, observed: number): void {
  if (observed > known) refuse('observed_exceeds_known')
}

function readInspected(v: unknown): { known: number; inspected: number } {
  const pair = recordOf(v)
  const known = countOf(pair.known)
  const inspected = countOf(pair.inspected)
  observedWithin(known, inspected)
  return { known, inspected }
}

function readStrata(v: unknown): RunCoverageStratum[] {
  if (!Array.isArray(v)) return refuse('malformed')
  const strata = v.map((raw: unknown): RunCoverageStratum => {
    const row = recordOf(raw)
    const label = memberOf(RUN_COVERAGE_STRATUM_LABELS, row.label) ?? refuse('malformed')
    const known = countOf(row.known)
    const observed = countOf(row.observed)
    observedWithin(known, observed)
    return { label, known, observed }
  })
  if (new Set(strata.map(s => s.label)).size !== strata.length) refuse('duplicate_label')
  return strata
}

function readFeatures(v: unknown): RunCoverageOpenObligation['features'] {
  const out: Record<string, string | number | boolean> = {}
  for (const [key, value] of Object.entries(recordOf(v))) {
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean')
      return refuse('malformed')
    out[key] = value
  }
  return out
}

function readOpenObligation(v: unknown): RunCoverageOpenObligation {
  const row = recordOf(v)
  return {
    itemKey: textOf(row.itemKey),
    lane: memberOf(FRONTIER_LANES, row.lane) ?? refuse('malformed'),
    origin: textOf(row.origin),
    classSig: textOf(row.classSig),
    status: textOf(row.status),
    tieKey: textOf(row.tieKey),
    features: readFeatures(row.features),
    payloadJson: row.payloadJson === null ? null : textOf(row.payloadJson),
    attempts: countOf(row.attempts),
  }
}

function readGtC(v: unknown): number | null {
  if (v === null) return null
  return typeof v === 'number' && v >= 0 && v <= 1 ? v : refuse('malformed')
}

/** A report saved before the field existed has none: its routes are not recorded, never zero. */
function readSurface(v: unknown): RunCoverageSurface {
  if (v === undefined) return { kind: 'not_recorded' }
  const row = recordOf(v)
  if (row.kind === 'not_recorded') return { kind: 'not_recorded' }
  if (row.kind !== 'recorded' || !Array.isArray(row.notRequested)) return refuse('malformed')
  const found = countOf(row.found)
  const requested = countOf(row.requested)
  const proved = countOf(row.proved)
  observedWithin(found, requested)
  observedWithin(requested, proved)
  const notRequested = row.notRequested.map(textOf)
  if (notRequested.length !== found - requested) return refuse('completeness_mismatch')
  return { kind: 'recorded', found, requested, proved, notRequested }
}

function flagOf(v: unknown): boolean {
  return typeof v === 'boolean' ? v : refuse('malformed')
}

function readPlaneHealth(v: unknown): HostSensorPlaneHealth {
  const row = recordOf(v)
  return {
    provisioned: flagOf(row.provisioned),
    hits: countOf(row.hits),
    unavailable: countOf(row.unavailable),
    degraded: flagOf(row.degraded),
  }
}

/** A report saved before the field existed recorded no sensor health, which is never the same as healthy. */
function readSensorHealth(v: unknown): RunSensorHealth {
  if (v === undefined) return { kind: 'not_recorded' }
  const row = recordOf(v)
  if (row.kind === 'not_recorded') return { kind: 'not_recorded' }
  if (row.kind !== 'recorded' || !Array.isArray(row.degradedPlanes)) return refuse('malformed')
  const saved = recordOf(row.planes)
  const planes = {
    oob: readPlaneHealth(saved.oob),
    browser_exec: readPlaneHealth(saved.browser_exec),
    fs_sentinel: readPlaneHealth(saved.fs_sentinel),
    db_diff: readPlaneHealth(saved.db_diff),
    statement_journal: readPlaneHealth(saved.statement_journal),
  }
  const degradedPlanes = HOST_SENSOR_PLANES.filter(p => planes[p].degraded)
  const listed = row.degradedPlanes.map(textOf)
  if (listed.join() !== degradedPlanes.join()) return refuse('completeness_mismatch')
  return { kind: 'recorded', planes, degradedPlanes }
}

function readSettlement(s: Record<string, unknown>): RunCoverageSettlement {
  const tiers = recordOf(s.settledByTier)
  const counts = recordOf(s.outcomes)
  const outcomes: Record<RunCoverageOutcomeClass, number> = { ...ZERO_OUTCOMES }
  for (const k of RUN_COVERAGE_OUTCOME_CLASSES) outcomes[k] = countOf(counts[k])
  const snapshot = s.openFrontierSnapshot
  if (snapshot !== undefined && !Array.isArray(snapshot)) return refuse('malformed')
  return {
    settledByTier: {
      tier0: countOf(tiers.tier0),
      tier1: countOf(tiers.tier1),
      tier2: countOf(tiers.tier2),
      unattributed: countOf(tiers.unattributed),
    },
    outcomes,
    stopReason: textOf(s.stopReason),
    gtC: readGtC(s.gtC),
    ...(snapshot !== undefined ? { openFrontierSnapshot: snapshot.map(readOpenObligation) } : {}),
    surface: readSurface(s.surface),
    sensorHealth: readSensorHealth(s.sensorHealth),
  }
}

function readVersioned(s: Record<string, unknown>): RunCoverageSummary {
  switch (s.schemaVersion) {
    case 1: {
      const routes = readInspected(s.routes)
      const modules = readInspected(s.modules)
      const hasUninspectedModules = modules.inspected < modules.known
      if (typeof s.hasUninspectedModules !== 'boolean') return refuse('malformed')
      if (s.hasUninspectedModules !== hasUninspectedModules) return refuse('completeness_mismatch')
      return { schemaVersion: 1, routes, modules, ...readSettlement(s), hasUninspectedModules }
    }
    case 2: {
      const strata = readStrata(s.strata)
      const complete = coverageStrataComplete(strata)
      if (typeof s.complete !== 'boolean') return refuse('malformed')
      if (s.complete !== complete) return refuse('completeness_mismatch')
      return { schemaVersion: 2, strata, complete, ...readSettlement(s) }
    }
    default:
      return refuse('unsupported_version')
  }
}

/**
 * Read a persisted `coverageSummary` from a report body. Legacy reports (written before C39) carry none (`absent`); a
 * summary that is malformed or breaks an invariant is `invalid`, so a resumed run never hydrates from a corrupt snapshot.
 */
export function readRunCoverageSummary(body: unknown): CoverageSummaryRead {
  if (!isRecord(body) || body.coverageSummary === undefined || body.coverageSummary === null)
    return { kind: 'absent' }
  try {
    return { kind: 'valid', summary: readVersioned(recordOf(body.coverageSummary)) }
  } catch (err) {
    if (err instanceof Refusal) return { kind: 'invalid', violation: err.violation }
    throw err
  }
}

type PortableSettlement = Pick<
  RunCoverageSettlement,
  'settledByTier' | 'outcomes' | 'stopReason' | 'gtC'
>
/** The summary a signed bundle carries: an explicit field list, so a field added later stays home until listed here. */
export type PortableCoverageSummary =
  | (Pick<RunCoverageSummaryV1, 'schemaVersion' | 'routes' | 'modules' | 'hasUninspectedModules'> &
      PortableSettlement)
  | (Pick<RunCoverageSummaryV2, 'schemaVersion' | 'strata' | 'complete'> & PortableSettlement)

/** Project a summary onto its portable field list (counts only; no open obligation, payload, item key or route name). */
export function portableCoverageSummary(s: RunCoverageSummary): PortableCoverageSummary {
  const settlement: PortableSettlement = {
    settledByTier: {
      tier0: s.settledByTier.tier0,
      tier1: s.settledByTier.tier1,
      tier2: s.settledByTier.tier2,
      unattributed: s.settledByTier.unattributed,
    },
    outcomes: {
      confirmed: s.outcomes.confirmed,
      enforced_control: s.outcomes.enforced_control,
      not_applicable: s.outcomes.not_applicable,
      blocked_missing_prereq: s.outcomes.blocked_missing_prereq,
      transient_error: s.outcomes.transient_error,
      open: s.outcomes.open,
    },
    stopReason: s.stopReason,
    gtC: s.gtC,
  }
  switch (s.schemaVersion) {
    case 1:
      return {
        schemaVersion: 1,
        routes: { known: s.routes.known, inspected: s.routes.inspected },
        modules: { known: s.modules.known, inspected: s.modules.inspected },
        hasUninspectedModules: s.hasUninspectedModules,
        ...settlement,
      }
    case 2:
      return {
        schemaVersion: 2,
        strata: s.strata.map(({ label, known, observed }) => ({ label, known, observed })),
        complete: s.complete,
        ...settlement,
      }
    default:
      return assertNever(s, 'run coverage summary version')
  }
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
