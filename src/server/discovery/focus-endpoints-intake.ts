/**
 * Dev / diagnostic `kovo scan --focus-endpoint <spec>` intake: the operator names one or more endpoints (e.g.
 * `GET /api/records/:id`) and the Root's Turn-0 brief asks it to explore and verify those endpoints and their
 * authorization / controller / service / policy code paths first. The specs are opaque operator text: the host
 * never parses, matches or classifies them (the LLM resolves them against source and the live surface).
 *
 * Benchmark firewall: `stampFocusEndpointsIntake` writes the durable `run.focus_endpoints_intake` run event carrying
 * `scoredBenchmarkEligible: false` before the run starts, so a focused run is permanently marked in its own
 * `kovo.sqlite`; graded harnesses assert `readFocusEndpointsIntake(...).length === 0`. A run without the flag writes
 * no event and its Root brief is byte-identical to an unfocused one.
 */
import { hiddenText, type RunEventWriter } from '../core/redact/hidden-text.ts'
import type { StorePart } from '../store.ts'

export const FOCUS_ENDPOINTS_INTAKE_EVENT = 'run.focus_endpoints_intake'

/**
 * Normalize the repeatable `--focus-endpoint` values: each value may hold comma-separated specs; every spec is trimmed
 * and exact duplicates are dropped (first occurrence order kept). An empty or whitespace-only spec throws.
 */
export function normalizeFocusEndpoints(values: readonly string[]): readonly string[] {
  const out: string[] = []
  for (const value of values) {
    for (const part of value.split(',')) {
      const spec = part.trim()
      if (spec === '') {
        throw new Error(
          `Invalid --focus-endpoint value "${value}": empty endpoint spec (expected e.g. "GET /api/records/:id").`,
        )
      }
      if (!out.includes(spec)) out.push(spec)
    }
  }
  return out
}

/** Durably stamp the run's focused endpoints (`scoredBenchmarkEligible: false`); no event when none were given. */
export function stampFocusEndpointsIntake(
  storage: RunEventWriter,
  runId: string,
  focusEndpoints: readonly string[],
): void {
  if (focusEndpoints.length === 0) return
  storage.event(
    runId,
    FOCUS_ENDPOINTS_INTAKE_EVENT,
    hiddenText`Dev focus on ${focusEndpoints.length} endpoint(s) (--focus-endpoint); this run is not benchmark-eligible.`,
    { focusEndpoints: [...focusEndpoints], scoredBenchmarkEligible: false },
  )
}

/** The run's stamped focused endpoints (`[]` when unfocused); a malformed stamp throws (fail closed). */
export function readFocusEndpointsIntake(
  storage: StorePart<'client'>,
  runId: string,
): readonly string[] {
  const row = storage.client
    .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`)
    .get(runId, FOCUS_ENDPOINTS_INTAKE_EVENT) as { detail?: string } | undefined
  if (row === undefined) return []
  const malformed = () =>
    new Error(`${FOCUS_ENDPOINTS_INTAKE_EVENT}: malformed stamp for run ${runId}`)
  let d: { focusEndpoints?: unknown; scoredBenchmarkEligible?: unknown } | null
  try {
    d = JSON.parse(row.detail ?? 'null') as typeof d
  } catch (err) {
    throw Object.assign(malformed(), { cause: err })
  }
  const endpoints = d?.focusEndpoints
  if (
    !d ||
    d.scoredBenchmarkEligible !== false ||
    !Array.isArray(endpoints) ||
    endpoints.length === 0 ||
    !endpoints.every(e => typeof e === 'string' && e.trim() === e && e !== '')
  ) {
    throw malformed()
  }
  return endpoints as string[]
}
