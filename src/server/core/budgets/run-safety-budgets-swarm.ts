/**
 * `coding-swarm-minimal` facts & leads board: per-entry text ceiling (bytes). Board entries are a terse bulletin appended
 * to every sibling worker's history (full evidence stays in the poster's spill files). Never silent: each cut is counted
 * (`coding_swarm_minimal.board.text_truncated` + omitted bytes) and the entry carries an explicit omitted-bytes marker.
 */
export const SWARM_BOARD_ENTRY_TEXT_MAX_BYTES = 2_048

/**
 * Witness replay Plane-1 captured readback fallback: newest captured read templates scored when the logged trace offers
 * no same-family readback. Never silent: a clip emits `verify.witness_replay.captured_readback_candidates_truncated`.
 * Captured frames are only request templates — the replayer re-executes the winner live in each isolated round.
 */
export const WITNESS_CAPTURED_READBACK_MAX_CANDIDATES = 128

/**
 * Template sink hypothesis code-slice header line ceilings (`renderHypothesisCodeSlice`): own declared prolog (XML lead
 * lines + trailing pre-body lines, or the first non-empty lines of a plain template), the nearest enclosing block opener
 * and the multi-hop entry document's prolog. Never silent: a clipped header is counted per hypothesis under
 * `sliceHeadersTruncated` and reported on `session.sink_compiler.hypotheses_bound`.
 */
export const TEMPLATE_SLICE_HEADER_BUDGETS = {
  prolog: 6,
  prologLead: 2,
  plainProlog: 4,
  opener: 1,
  entry: 3,
} as const

/**
 * Fair hunter-slot scheduling between streamed `bp/*` blueprints and compiled Tier-0 `hyp/*` units
 * (`swarm-unit-admission.ts` `admitNextSwarmWorker`). Never silent: every slot handed to a `hyp/*` unit ahead of a
 * queued blueprint emits `swarm.scheduler.fair_hyp_interleaved` (reason, unit tier, queued blueprints, best rank).
 *   - `maxConsecutiveBlueprintPreempts`: consecutive `bp/*` launches allowed while a live-bound `hyp/*` unit waits.
 *   - `highPriorityHypMinSpt`: `structuralPriorityTier` floor of crawled-space concrete `k=v` guarded `hyp/*` units
 *     (`same_space` 14..15, `exact` 16..17), which outrank repeat-class / repeat-endpoint blueprints (rank >= 1).
 *   - `liveBoundHypMinSpt`: `structuralPriorityTier` floor of crawled-space `hyp/*` units (8..17); speculative
 *     cross-space projections (4..7) and offline unrouted leads (0..3) never throttle blueprints.
 */
export const SWARM_FAIR_SCHEDULING_BUDGETS = Object.freeze({
  maxConsecutiveBlueprintPreempts: 1,
  highPriorityHypMinSpt: 14,
  liveBoundHypMinSpt: 8,
})

export interface SwarmCrudUnitTurnCapInput {
  /** The swarm's shared global turn budget (`maxTotalTurns`). */
  readonly runMaxTurns?: number
  /** Discovered operations on the app knowledge index. */
  readonly discoveredOps?: number
}

export interface SwarmCrudUnitTurnCap {
  readonly cap: number
  /** Unclamped surface-scaled turns. */
  readonly scaled: number
  /** Which ceiling bound the cap (`null` when the scaled value fit). */
  readonly clampedBy: 'run_fraction' | 'max' | null
}

/**
 * C26 W0: surface-density-scaled swarm worker slots. `base + floor(effectiveOps / opsPerSlot)` where
 * `effectiveOps = endpoints + sdlOperations + serverActions`, capped at `singleOriginMax` for single-origin loopback /
 * local-lab runs and `multiOriginMax` for multi-origin or explicitly overridden runs. `hardMax` is the absolute pool
 * ceiling; the result is further clamped by the caller's engine ceiling and the clamp is reported (`clampedBy`).
 */
export const SWARM_SURFACE_SCALED_CONCURRENCY = Object.freeze({
  base: 6,
  opsPerSlot: 40,
  singleOriginMax: 24,
  multiOriginMax: 32,
  hardMax: 32,
} as const)

export interface SurfaceScaledConcurrencyInput {
  readonly endpoints: number
  readonly sdlOperations: number
  readonly serverActions: number
  /** Distinct approved origins the run may reach. */
  readonly origins: number
  /** Operator explicitly asked for a wider pool (lifts the single-origin cap to `multiOriginMax`). */
  readonly explicitOverride?: boolean
  /** Engine-side hard ceiling (e.g. `maxWorkerConcurrency`); defaults to `hardMax`. */
  readonly engineCeiling?: number
}

export interface SurfaceScaledConcurrency {
  readonly slots: number
  /** Uncapped `base + floor(effectiveOps / opsPerSlot)`. */
  readonly scaled: number
  readonly effectiveOps: number
  readonly cap: number
  /** Which ceiling bound the result (`null` when the scaled value fit). */
  readonly clampedBy: 'surface_cap' | 'engine_ceiling' | null
}

const nonNegInt = (n: number): number => (Number.isFinite(n) && n > 0 ? Math.floor(n) : 0)

/** Surface-density-scaled worker slots (see `SWARM_SURFACE_SCALED_CONCURRENCY`). Pure. */
export function resolveSurfaceScaledConcurrency(
  input: SurfaceScaledConcurrencyInput,
): SurfaceScaledConcurrency {
  const b = SWARM_SURFACE_SCALED_CONCURRENCY
  const effectiveOps =
    nonNegInt(input.endpoints) + nonNegInt(input.sdlOperations) + nonNegInt(input.serverActions)
  const scaled = b.base + Math.floor(effectiveOps / b.opsPerSlot)
  const surfaceCap =
    input.explicitOverride === true || nonNegInt(input.origins) > 1
      ? b.multiOriginMax
      : b.singleOriginMax
  const engine = Math.max(
    1,
    Math.min(b.hardMax, nonNegInt(input.engineCeiling ?? b.hardMax) || b.hardMax),
  )
  const cap = Math.min(surfaceCap, engine)
  const slots = Math.max(1, Math.min(scaled, cap))
  const clampedBy = scaled <= cap ? null : engine < surfaceCap ? 'engine_ceiling' : 'surface_cap'
  return { slots, scaled, effectiveOps, cap, clampedBy }
}

/**
 * C27 W1: agentic runs launch the swarm at `T=0` and stream the `$0` pre-swarm Autorize stage CONCURRENTLY
 * (`startAsyncPreSwarmStream`). Its sweep/replay slot stop trips once it has spent this fraction of the run window
 * that remained at launch; kernel confirmation of already-found anomalies honours only the run stop. Never silent: the
 * trip emits `pre_swarm.wallclock_ceiling_reached` (ceiling, window, elapsed) and the stage reports
 * `PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON` as its `stopReason`. `--no-llm` (sole driver) never applies it.
 */
export const PRE_SWARM_MAX_WALLCLOCK_FRACTION = 0.2
export const PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON = 'pre_swarm_wallclock_ceiling'

export interface PreSwarmWallclockCeiling {
  /** Wall-clock ms the concurrent pre-swarm sweep/replay may spend (`Infinity` for an unbounded run window). */
  readonly ceilingMs: number
  /** Run window (ms to the run deadline) the ceiling was scaled from. */
  readonly windowMs: number
}

/** Concurrent pre-swarm wall-clock ceiling scaled to the remaining run window (see above). Pure. */
export function resolvePreSwarmWallclockCeiling(windowMs: number): PreSwarmWallclockCeiling {
  if (!Number.isFinite(windowMs)) return { ceilingMs: Number.POSITIVE_INFINITY, windowMs }
  const window = Math.max(0, Math.floor(windowMs))
  return { ceilingMs: Math.floor(window * PRE_SWARM_MAX_WALLCLOCK_FRACTION), windowMs: window }
}

/**
 * C32 W1: hard Plane-1 pre-swarm deadlines, enforced by a real child `AbortSignal` (never only a polled slot stop), so
 * a tarpit / slow origin can never hold the concurrent stage (sweep, replay AND kernel confirmation) past
 * `stageMaxMs`; the coverage-gap seed sweep gets its own shorter child signal. On a trip the stage reports
 * `PRE_SWARM_STAGE_DEADLINE_STOP_REASON`; a clean settle emits `pre_swarm.stage_settled_within_ceiling`.
 */
export const PRE_SWARM_STAGE_DEADLINES = Object.freeze({
  stageMaxMs: 120_000, // kovo-cap: physical:PRE_SWARM_STAGE_HARD_DEADLINE (stopReason pre_swarm_stage_deadline)
  seedSweepMaxMs: 45_000, // kovo-cap: physical:PRE_SWARM_SEED_SWEEP_DEADLINE (stopReason pre_swarm_stage_deadline)
} as const)
export const PRE_SWARM_STAGE_DEADLINE_STOP_REASON = 'pre_swarm_stage_deadline'

export interface PreSwarmStageDeadlines {
  /** Hard stage deadline (ms from stage start; `Infinity` = only the run signal bounds it). */
  readonly stageMs: number
  /** Seed-sweep child deadline (ms from stage start, never above `stageMs`). */
  readonly seedSweepMs: number
}

/**
 * Stage + seed-sweep deadlines from the stage's wall-clock ceiling: the concurrent (agentic) stage is clamped to
 * `stageMaxMs`; the `--no-llm` sole-driver stage keeps its run window (`ceilingMs` = ms to the run deadline). Pure.
 */
export function resolvePreSwarmStageDeadlines(
  ceilingMs: number,
  concurrent: boolean,
): PreSwarmStageDeadlines {
  const base = Number.isFinite(ceilingMs)
    ? Math.max(0, Math.floor(ceilingMs))
    : Number.POSITIVE_INFINITY
  const stageMs = concurrent ? Math.min(base, PRE_SWARM_STAGE_DEADLINES.stageMaxMs) : base
  return { stageMs, seedSweepMs: Math.min(stageMs, PRE_SWARM_STAGE_DEADLINES.seedSweepMaxMs) }
}

/**
 * C29 W0A finite work-class turn leases (`engine/swarm-turn-leases.ts`, replacing the CRUD-only unit turn cap and the
 * open-ended hunter lease). Every unit gets its work class's base lease plus at most ONE `progressRenewalTurns` renewal
 * (on the first kernel confirmation); `maxConsecutiveNonConfirmingVerify` non-confirming
 * `verify_finding` verdicts in a row trip the unit-wide circuit breaker. C30 tightens the `hyp` / `scout` leases so one
 * speculative unit cannot hold a hunter slot for long. Never silent: every yield is counted on
 * `swarm.worker.lease_yielded`.
 */
export const SWARM_WORK_CLASS_LEASES = Object.freeze({
  hypHighSpt: 22,
  hyp: 16,
  bp: 20,
  scout: 16,
  autorize: 16,
  proto: 18,
  rest: 14,
  siblingSweep: 12,
  progressRenewalTurns: 10,
  maxConsecutiveNonConfirmingVerify: 5,
} as const)

/**
 * C29 W0A resource-grouped Autorize unit coalescing (`planAutorizeWorkUnits`): single-op Tier-0 dossiers group by
 * `(origin, transport, resourcePrefix)` (the first `resourcePrefixDepth` static path segments) into units of
 * `[minOpsPerUnit, maxOpsPerUnit]` operations; sparse resource groups of one origin x transport pool together. Never
 * lossy: every operation keeps its full dossier block in exactly one unit brief.
 */
export const SWARM_AUTORIZE_COALESCE = Object.freeze({
  minOpsPerUnit: 4,
  maxOpsPerUnit: 8,
  resourcePrefixDepth: 2,
} as const) // kovo-cap: physical:TURN0_RECIPE_TIMEOUT
