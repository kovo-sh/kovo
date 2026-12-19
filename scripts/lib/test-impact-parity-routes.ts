/**
 * Scoped data routes for per-item parity registries under `tests/parity/**` (C103-W1-A, M4 / seam edge E1).
 *
 * Kept beside `scripts/lib/test-impact.ts` (which spreads these rows into its `DATA_PATTERN_ROUTES`) so the selector
 * hub does not grow. A TP scenario record (`tests/parity/tp-scenarios/<file>.json`, flat only) routes strictly to the
 * scenario gate suite + the zero-contention registry suite; nested paths and every other `tests/parity/**` file keep
 * their existing routing (corpus/pin-signatures kernel metadata, otherwise FULL). Gate tooling such as
 * `scripts/check-tp-scenarios.ts` is code, not data, so it never matches here and stays FULL via the selector's
 * gate-tooling trigger.
 *
 * The row is structurally a `ScriptsJsonRoute` scoped row; it is declared without importing `test-impact.ts` so the
 * helper adds no import cycle.
 */

interface ParityScopedRoute {
  readonly mode: 'scoped'
  readonly tests: readonly [string, ...string[]]
  readonly preEnqueueChecker: string | null
}

/** Flat TP scenario records only: a nested path is not a scenario and keeps the parity-corpus FULL routing. */
const TP_SCENARIO_RECORD_RE = /^tests\/parity\/tp-scenarios\/[^/]+\.json$/

/** Guard suites for a TP scenario record edit: the scenario gate (R1-R4) and the zero-contention registry suite. */
const TP_SCENARIO_DATA_ROUTE: ParityScopedRoute = {
  mode: 'scoped',
  tests: ['tests/check-tp-scenarios.test.ts', 'tests/check-zero-contention-registries.test.ts'],
  preEnqueueChecker: null,
}

export const PARITY_DATA_PATTERN_ROUTES: ReadonlyArray<readonly [RegExp, ParityScopedRoute]> = [
  [TP_SCENARIO_RECORD_RE, TP_SCENARIO_DATA_ROUTE],
]
