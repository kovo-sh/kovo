import assert from 'node:assert/strict'
import {
  lookupRunTokenTelemetry,
  runLlmTelemetryCounters,
  type RunTokenTelemetrySummary,
} from '../../src/server/runtime/llm/token-telemetry.ts'

/** The run's `measured` telemetry summary; fails the test when the lookup is `unavailable`. */
export function measuredRunTelemetry(runId: string): RunTokenTelemetrySummary {
  const lookup = lookupRunTokenTelemetry(runId)
  if (lookup.kind !== 'measured')
    assert.fail(`run ${runId} telemetry unavailable (${lookup.reason})`)
  return lookup.summary
}

/** The run's non-zero canonical LLM telemetry counters (`runLlmTelemetryCounters` over its measured summary). */
export function nonZeroRunLlmCounters(runId: string): Record<string, number> {
  const counters = runLlmTelemetryCounters(measuredRunTelemetry(runId))
  return Object.fromEntries(Object.entries(counters).filter(([, n]) => n > 0))
}
