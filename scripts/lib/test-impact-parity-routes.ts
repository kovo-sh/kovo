/**
 * Scoped data routes for per-item parity registries under `tests/parity/**` (C103-W1-A, M4 / seam edge E1).
 *
 * Kept beside `scripts/lib/test-impact-routes.mts` (whose `dataFileRoute` consults these rows) so the selector
 * hub does not grow. A TP scenario record (`tests/parity/tp-scenarios/<file>.json`, flat only) routes strictly to the
 * scenario floor suite (the R4 active floor through both the scenario gate and the zero-contention registry gate);
 * nested paths and every other `tests/parity/**` file keep
 * their existing routing (corpus/pin-signatures kernel metadata, otherwise FULL). Gate tooling such as
 * `scripts/check-tp-scenarios.ts` is code, not data, so it never matches here and stays FULL via the selector's
 * gate-tooling trigger.
 *
 * The row is structurally a `ScriptsJsonRoute` scoped row; it is declared without importing `test-impact-routes.mts` so the
 * helper adds no import cycle.
 */

interface ParityScopedRoute {
  readonly mode: 'scoped'
  readonly tests: readonly [string, ...string[]]
}

/** Flat TP scenario records only: a nested path is not a scenario and keeps the parity-corpus FULL routing. */
const TP_SCENARIO_RECORD_RE = /^tests\/parity\/tp-scenarios\/[^/]+\.json$/

/** Guard suite for a TP scenario record edit: the active-floor negative controls of both composing gates. */
const TP_SCENARIO_DATA_ROUTE: ParityScopedRoute = {
  mode: 'scoped',
  tests: ['tests/check-tp-scenarios-floor.test.ts'],
}

export const PARITY_DATA_PATTERN_ROUTES: ReadonlyArray<readonly [RegExp, ParityScopedRoute]> = [
  [TP_SCENARIO_RECORD_RE, TP_SCENARIO_DATA_ROUTE],
]
