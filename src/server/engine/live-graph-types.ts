/**
 * Engine-neutral home for the live run-session graph contracts (`LiveRunGraph`, finding-sink slot,
 * coverage recorder, prior-quarantine view) and the pure `effectiveV9DurationMs` helper. Composition roots (`compose-run.ts`) import these from here instead of the engine-specific
 * `live-adapters.ts`.
 */
export {
  effectiveV9DurationMs,
  type LiveRunGraph,
  type RunFindingSinkSlot,
  type RunOobCustodySink,
} from './live-bootstrap.ts'
export type { V9CoverageRecorder, V9PriorQuarantine } from './live-seam-helpers.ts'
