/**
 * The ONE confirmation basis a micro-exercise twin cell scores (`scripts/run-micro-exercises.ts`): the run's distinct
 * host-persisted confirmed findings through the shared arena `persistedCellConfirmations` basis. The engine's own
 * `confirmedCount` and the streamed confirmed-prove events are diagnostics only (a repeated prove the FindingSink
 * merges into one finding is never a second TP). Unreadable host metrics fail the cell closed: an `engine_error` cell
 * tagged `CONFIRMED_FINDINGS_UNKNOWN`, never credited and never a completed clean twin.
 */
import type { RunCellResult } from '../../src/server/app/run-cell.ts'
import type { ExerciseMode } from '../../tests/fixtures/micro-exercises/types.ts'
import type { MicroTwinResult } from '../run-micro-exercises.ts'
import { persistedCellConfirmations } from './arena-graceful-stop.ts'

/** Marker of a twin cell whose host-persisted confirmed-finding count is unknown (fail closed, not credited). */
export const CONFIRMED_FINDINGS_UNKNOWN = 'confirmed_findings_unknown'

export type PersistedTwinScore = Pick<
  MicroTwinResult,
  'stopReason' | 'error' | 'confirmedCount' | 'engineReportedConfirmed'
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
    return { stopReason: run.stopReason, error: run.error, confirmedCount, engineReportedConfirmed }
  } catch (err) {
    if (m.kind === 'measured') throw err // only unavailable metrics are a fail-closed cell; anything else surfaces
    const why = err instanceof Error ? err.message : String(err)
    const stop = `run stopReason ${run.stopReason}${run.error ? `: ${run.error}` : ''}`
    return {
      stopReason: 'engine_error',
      error: `${CONFIRMED_FINDINGS_UNKNOWN}: ${why} (${stop})`,
      confirmedCount: 0,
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
    confirmedCount: 0, // fail closed: streamed prove events are never credited as persisted findings
    engineReportedConfirmed: null,
    confirmedByOracle: {},
    terminalMetrics: { kind: 'unavailable', reason: 'twin runner threw' },
    spendUsd: 0,
    durationMs,
    dbPath: '',
    providerUsage: { kind: 'unreported', reason: 'twin runner threw' },
  }
}
