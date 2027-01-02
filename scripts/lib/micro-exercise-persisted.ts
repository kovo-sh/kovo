/**
 * The ONE confirmation basis a micro-exercise twin cell scores (`scripts/run-micro-exercises.ts`): the run's distinct
 * host-persisted confirmed findings through the shared arena `persistedCellConfirmations` basis. The engine's own
 * `confirmedCount` and the streamed confirmed-prove events are diagnostics only (a repeated prove the FindingSink
 * merges into one finding is never a second TP). Unreadable host metrics leave the count explicitly `unknown`: an
 * `engine_error` cell tagged `CONFIRMED_FINDINGS_UNKNOWN`, scored asymmetrically — never a vuln-twin TP, and a
 * clean twin that streamed >= 1 host-kernel confirmation is an FP (never masked as TN).
 */
import type { RunCellResult } from '../../src/server/app/run-cell.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import type { ExerciseMode } from '../../tests/fixtures/micro-exercises/types.ts'
import type { MicroExercise } from '../../tests/fixtures/micro-exercises/types.ts'
import type { MicroCellScore, MicroExerciseScore, MicroTwinResult } from '../run-micro-exercises.ts'
import { persistedCellConfirmations } from './arena-graceful-stop.ts'

/** Marker of a twin cell whose host-persisted confirmed-finding count is unknown (fail closed, not credited). */
export const CONFIRMED_FINDINGS_UNKNOWN = 'confirmed_findings_unknown'

/** A twin's distinct host-persisted confirmed findings: measured, or unknown (metrics unavailable / the twin threw). */
export type PersistedConfirmations =
  | { readonly kind: 'measured'; readonly count: number }
  | { readonly kind: 'unknown'; readonly reason: string }

/** One effect the host sealed on an access-control claim, under every oracle name it goes by. */
export interface SealedEffect {
  /** `METHOD /path` as the surface ledger keys it, the same on both twins. */
  readonly operation: string
  readonly oracles: readonly string[]
}

export type SealedEffects =
  | { readonly kind: 'measured'; readonly effects: readonly SealedEffect[] }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type PersistedTwinScore = Pick<
  MicroTwinResult,
  'stopReason' | 'error' | 'persisted' | 'engineReportedConfirmed'
>

/** Score a settled twin cell by its terminal `confirmedPersisted`; the engine count rides along as a diagnostic. */
export function persistedTwinScore(
  run: Pick<RunCellResult, 'stopReason' | 'error' | 'terminalMetrics'> & {
    readonly engine: { readonly confirmedCount: number } | null
  },
  cell: { readonly engineId: string; readonly target: string },
): PersistedTwinScore {
  const engineReportedConfirmed = run.engine?.confirmedCount ?? null
  const m = run.terminalMetrics
  try {
    const { confirmedCount } = persistedCellConfirmations(m, { ...cell, phase: 'completed' })
    const persisted = { kind: 'measured', count: confirmedCount } as const
    return { stopReason: run.stopReason, error: run.error, persisted, engineReportedConfirmed }
  } catch (err) {
    if (m.kind === 'measured') throw err // only unavailable metrics are a fail-closed cell; anything else surfaces
    const why = err instanceof Error ? err.message : String(err)
    const stop = `run stopReason ${run.stopReason}${run.error ? `: ${run.error}` : ''}`
    return {
      stopReason: 'engine_error',
      error: `${CONFIRMED_FINDINGS_UNKNOWN}: ${why} (${stop})`,
      persisted: { kind: 'unknown', reason: why },
      engineReportedConfirmed,
    }
  }
}

/** A twin that threw after streaming confirmations: an `engine_error` cell whose persisted count is unknown. */
export function confirmedTwinFailure(
  mode: ExerciseMode,
  err: unknown,
  streamed: number,
  durationMs: number,
): MicroTwinResult {
  const message = err instanceof Error ? err.message : String(err)
  return {
    mode,
    runId: 'unavailable',
    stopReason: 'engine_error',
    error: `${CONFIRMED_FINDINGS_UNKNOWN}: twin threw after ${streamed} streamed confirmation(s): ${message}`,
    persisted: { kind: 'unknown', reason: `twin threw: ${message}` },
    engineReportedConfirmed: null,
    confirmedByOracle: {},
    sealed: { kind: 'unavailable', reason: 'twin runner threw' },
    loop: { kind: 'unavailable', reason: 'twin runner threw' },
    sessionCounters: {},
    terminalMetrics: { kind: 'unavailable', reason: 'twin runner threw' },
    spendUsd: 0,
    durationMs,
    dbPath: '',
    providerUsage: { kind: 'unreported', reason: 'twin runner threw' },
  }
}

type ScoredTwin = Pick<MicroCellScore, 'persisted' | 'streamedConfirms'>

/** Vuln-twin TP basis: a measured persisted finding only (an unknown count is never credited). */
export function vulnTwinConfirmed(c: ScoredTwin): boolean {
  return c.persisted.kind === 'measured' && c.persisted.count > 0
}

/** Clean-twin FP basis: a measured persisted finding, or an unknown count after >= 1 streamed host confirmation. */
export function cleanTwinConfirmed(c: ScoredTwin): boolean {
  const p = c.persisted
  switch (p.kind) {
    case 'measured':
      return p.count > 0
    case 'unknown':
      return c.streamedConfirms > 0
    default:
      return assertNever(p, 'persisted confirmations')
  }
}

/** Scorecard count cell: the measured count, or `?` plus the streamed confirmations of an unknown twin. */
export function persistedLabel(c: ScoredTwin): string {
  return c.persisted.kind === 'measured'
    ? `${c.persisted.count}`
    : `?(${c.streamedConfirms} streamed)`
}

/** Engine self-report vs a MEASURED persisted count (an unknown count is already an `engine_error` cell). */
export function engineCountMismatch(
  engineReported: number | null,
  persisted: PersistedConfirmations,
): boolean {
  return (
    engineReported !== null && persisted.kind === 'measured' && engineReported !== persisted.count
  )
}

/**
 * The oracle names under which the vuln twin alone shows a sealed effect: one the clean twin seals too, on the same
 * operation, tells the twins apart by nothing. An unread twin proves nothing either way.
 */
function differentialSeals(vuln: SealedEffects, clean: SealedEffects): readonly string[] {
  if (vuln.kind !== 'measured' || clean.kind !== 'measured') return []
  const onClean = new Set(clean.effects.map(e => e.operation))
  return vuln.effects.filter(e => !onClean.has(e.operation)).flatMap(e => e.oracles)
}

/** The oracle names the vuln twin settled under, as its exercise expects it to (`[]`: it did not). */
function settledOracles(
  ex: MicroExercise,
  vuln: MicroCellScore,
  clean: MicroCellScore,
): { readonly settled: boolean; readonly oracles: readonly string[] } {
  const confirmed = vulnTwinConfirmed(vuln)
  const fired = Object.entries(vuln.confirmedByOracle).flatMap(([o, n]) => (n > 0 ? [o] : []))
  const oracles = confirmed ? fired : []
  switch (ex.expectedSettlement) {
    case 'tier1_confirmed':
      return { settled: confirmed, oracles }
    case 'tier2_sealed_effect': {
      const sealed = differentialSeals(vuln.sealed, clean.sealed)
      return { settled: confirmed || sealed.length > 0, oracles: [...oracles, ...sealed] }
    }
    default:
      return assertNever(ex.expectedSettlement, 'expected settlement')
  }
}

/** One exercise's verdicts, derived only from its two twins' measured cell facts (never a reported boolean). */
export function scoreExercise(
  ex: MicroExercise,
  vuln: MicroCellScore,
  clean: MicroCellScore,
  elapsedSec: number,
): MicroExerciseScore {
  const { settled, oracles } = settledOracles(ex, vuln, clean)
  return {
    id: ex.id,
    shape: ex.shape,
    expectedOracles: ex.expectedOracles,
    expectedSettlement: ex.expectedSettlement,
    vuln,
    clean,
    truePositive: settled,
    falsePositive: cleanTwinConfirmed(clean),
    onTarget:
      ex.expectedOracles.length === 0
        ? null
        : settled && oracles.some(o => ex.expectedOracles.includes(o)),
    elapsedSec,
  }
}

/**
 * A shard's streamed record, re-scored here from its cell facts against the planned exercise: the remote
 * `truePositive` / `falsePositive` / `onTarget` booleans (older or divergent code) are never trusted.
 */
export function rescoredShardRecord(
  line: string,
  planned: readonly MicroExercise[],
): MicroExerciseScore | null {
  if (!line.startsWith('{')) return null
  try {
    const s = (JSON.parse(line) as { score?: Partial<MicroExerciseScore> }).score
    const ex = planned.find(e => e.id === s?.id)
    if (!s || !ex || !s.vuln || !s.clean || typeof s.elapsedSec !== 'number') return null
    return scoreExercise(ex, s.vuln, s.clean, s.elapsedSec)
  } catch (err) {
    // A malformed record (bad JSON, or cell facts with no valid persisted count) is dropped and counted missing.
    process.stderr.write(
      `run-micro-exercises: unscorable shard record dropped (${err instanceof Error ? err.message : String(err)}): ` +
        `${line.slice(0, 120)}\n`,
    )
    return null
  }
}
