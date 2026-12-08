import {
  CODE_AUDITOR_REASONING_USD_FRACTION,
  resolveCodeAuditorReasoningShardTurnCap,
  type CodeAuditorReasoningShardTurnCap,
} from '../core/budgets/run-safety-budgets-llm.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'

/** High-impact scheduling tracks (Crit/High sink work); every other track is a CRUD sweep. */
export type HighImpactTrack = 'high_impact_sink' | 'blueprint'
export type CrudSweepTrack = 'autorize' | 'policy-lead' | 'proto' | 'rest'
export type ImpactTrack = HighImpactTrack | CrudSweepTrack

/** Distinct reasoning profiles: enabled `reasoning`-affinity profiles not already serving the tactical pool. */
export function resolveDistinctReasoningPool(
  profiles: readonly ResolvedModelProfile[],
  tacticalPool: readonly ResolvedModelProfile[],
): ResolvedModelProfile[] {
  const tactical = new Set(tacticalPool.map(p => p.id))
  return profiles
    .filter(p => p.enabled && p.roleAffinity === 'reasoning' && !tactical.has(p.id))
    .sort((a, b) => b.priority - a.priority)
}

export type ReasoningTruncationReason = 'turn_cap' | 'usd_fraction'

export interface ReasoningTruncation {
  readonly shardId: string
  readonly reason: ReasoningTruncationReason
  readonly shardTurns: number
  readonly maxTurnsPerShard: number
  /** Shard size the cap scaled with (`null` when the request carried none). */
  readonly shardOps: number | null
  /** Unclamped workload-scaled shard turns, and which ceiling bound them. */
  readonly capScaled: number
  readonly capClampedBy: CodeAuditorReasoningShardTurnCap['clampedBy']
  readonly reasoningSpendUsd: number
  readonly usdCeiling: number | null
}

/** Structured run-event sink (`kind`, human message, secret-free detail). */
export type ReasoningPoolEmit = (
  kind: string,
  message: string,
  detail: Record<string, unknown>,
) => void

/** A turn request the governor routes (`shardOps`: the Code Auditor shard's size, scaling its turn cap). */
export interface GovernedTurnRequest {
  readonly role?: 'tactical' | 'reasoning'
  readonly branchId: string
  readonly shardOps?: number
}

export const REASONING_POOL_BOUND_EVENT = 'swarm.code_auditor.reasoning_pool_bound'
export const REASONING_POOL_TRUNCATED_EVENT = 'swarm.code_auditor.reasoning_pool_truncated'

export interface ReasoningPoolGovernorOptions {
  /** The distinct reasoning pool (empty => every turn rides the tactical pool untouched). */
  readonly reasoningPool: readonly ResolvedModelProfile[]
  readonly tacticalProfiles: number
  /** Run USD budget (`null` / non-positive => only the per-shard turn cap applies). */
  readonly budgetUsd: number | null
  /** Live run spend (USD) so far. */
  readonly spentUsd: () => number
  readonly usdFraction?: number
  /** Run wall-clock window: scales every shard's reasoning turn cap (`resolveCodeAuditorReasoningShardTurnCap`). */
  readonly runDurationMs?: number
  /** Explicit per-shard turn override (tests / operators); default: workload-scaled per shard. */
  readonly maxTurnsPerShard?: number
}

/**
 * Per-run reasoning-pool ceilings. Reasoning spend is an upper bound: all run spend observed while at least one
 * reasoning turn is in flight (overlapping reasoning turns count once), so the USD fraction never under-counts.
 */
export class ReasoningPoolGovernor {
  readonly usdCeiling: number | null
  /** Cap of a shard whose size is unknown (reported on the binding event). */
  readonly maxTurnsPerShard: number
  private readonly opts: ReasoningPoolGovernorOptions
  private readonly shardTurns = new Map<string, number>()
  private readonly shardCaps = new Map<string, CodeAuditorReasoningShardTurnCap>()
  private readonly reported = new Set<string>()
  private boundReported = false
  private inFlight = 0
  private windowStart = 0
  private settledSpend = 0
  reasoningTurns = 0
  demotedTurns = 0

  constructor(opts: ReasoningPoolGovernorOptions) {
    this.opts = opts
    const fraction = opts.usdFraction ?? CODE_AUDITOR_REASONING_USD_FRACTION
    const budget = opts.budgetUsd
    this.usdCeiling =
      budget !== null && Number.isFinite(budget) && budget > 0 ? budget * fraction : null
    this.maxTurnsPerShard = this.resolveCap().cap
  }

  private resolveCap(shardOps?: number): CodeAuditorReasoningShardTurnCap {
    const fixed = this.opts.maxTurnsPerShard
    if (fixed !== undefined) return { cap: fixed, scaled: fixed, clampedBy: null }
    const { runDurationMs } = this.opts
    return resolveCodeAuditorReasoningShardTurnCap({
      ...(shardOps !== undefined ? { shardOps } : {}),
      ...(runDurationMs !== undefined ? { runDurationMs } : {}),
    })
  }

  /** A shard's workload-scaled cap, resolved on its first turn (`shardOps` from the shard's turn requests). */
  shardCap(shardId: string, shardOps?: number): CodeAuditorReasoningShardTurnCap {
    let cap = this.shardCaps.get(shardId)
    if (!cap) this.shardCaps.set(shardId, (cap = this.resolveCap(shardOps)))
    return cap
  }

  get bound(): boolean {
    return this.opts.reasoningPool.length > 0
  }

  /** `createV9TurnDriver` deps: the distinct reasoning pool when bound (absent => the driver's tactical fallback). */
  get driverDeps(): { readonly reasoningPool?: readonly ResolvedModelProfile[] } {
    return this.bound ? { reasoningPool: this.opts.reasoningPool } : {}
  }

  /** Reasoning spend so far (upper bound, including the open in-flight window). */
  reasoningSpendUsd(): number {
    const open = this.inFlight > 0 ? Math.max(0, this.opts.spentUsd() - this.windowStart) : 0
    return this.settledSpend + open
  }

  /** Route one turn: `reasoning` while under both ceilings, else `tactical` (reporting each shard demotion once). */
  admit(shardId: string, emit?: ReasoningPoolEmit, shardOps?: number): 'reasoning' | 'tactical' {
    if (!this.bound) return 'tactical'
    const turns = this.shardTurns.get(shardId) ?? 0
    const spend = this.reasoningSpendUsd()
    const shardCap = this.shardCap(shardId, shardOps)
    const reason: ReasoningTruncationReason | null =
      turns >= shardCap.cap
        ? 'turn_cap'
        : this.usdCeiling !== null && spend >= this.usdCeiling
          ? 'usd_fraction'
          : null
    if (reason !== null) {
      this.demotedTurns += 1
      const key = `${shardId}\u0000${reason}`
      if (!this.reported.has(key)) {
        this.reported.add(key)
        const detail: ReasoningTruncation = {
          shardId,
          reason,
          shardTurns: turns,
          maxTurnsPerShard: shardCap.cap,
          shardOps: shardOps ?? null,
          capScaled: shardCap.scaled,
          capClampedBy: shardCap.clampedBy,
          reasoningSpendUsd: spend,
          usdCeiling: this.usdCeiling,
        }
        const note = `Code Auditor shard ${shardId} demoted to the tactical pool (${reason}).`
        emit?.(REASONING_POOL_TRUNCATED_EVENT, note, { ...detail })
      }
      return 'tactical'
    }
    this.shardTurns.set(shardId, turns + 1)
    this.reasoningTurns += 1
    if (this.inFlight === 0) this.windowStart = this.opts.spentUsd()
    this.inFlight += 1
    return 'reasoning'
  }

  /** A reasoning turn admitted by `admit` finished (served, failed, or aborted). */
  settle(): void {
    if (this.inFlight === 0) return
    this.inFlight -= 1
    if (this.inFlight === 0)
      this.settledSpend += Math.max(0, this.opts.spentUsd() - this.windowStart)
  }

  /** One-shot binding report on the first Code Auditor turn (bound pool, or the clean tactical fallback). */
  private reportBinding(emit: ReasoningPoolEmit | undefined): void {
    if (this.boundReported || !emit) return
    this.boundReported = true
    const reasoningProfiles = this.opts.reasoningPool.length
    const note = this.bound
      ? `Code Auditor reasoning pool bound (${reasoningProfiles} profile(s)).`
      : 'No distinct reasoning profile; the Code Auditor rides the tactical pool.'
    emit(REASONING_POOL_BOUND_EVENT, note, {
      bound: this.bound,
      reasoningProfiles,
      tacticalProfiles: this.opts.tacticalProfiles,
      usdCeiling: this.usdCeiling,
      maxTurnsPerShard: this.maxTurnsPerShard,
    })
  }

  /**
   * Drive one turn request through the governor: only `role: 'reasoning'` (Code Auditor shard) turns are governed; a
   * demoted turn is re-sent as `tactical` so it rides the Flash pool. `emit` receives the binding / truncation events.
   */
  async drive<R extends GovernedTurnRequest, T>(
    req: R,
    driver: (req: R) => Promise<T>,
    emit?: ReasoningPoolEmit,
  ): Promise<T> {
    if (req.role !== 'reasoning') return driver(req)
    this.reportBinding(emit)
    if (!this.bound) return driver(req)
    if (this.admit(req.branchId, emit, req.shardOps) === 'tactical')
      return driver({ ...req, role: 'tactical' })
    try {
      return await driver(req)
    } finally {
      this.settle()
    }
  }

  /** `driver` behind the governor (`emit` is resolved per call, so it may close over a sink declared later). */
  wrap<R extends GovernedTurnRequest, T>(
    emit: ReasoningPoolEmit,
    driver: (req: R) => Promise<T>,
  ): (req: R) => Promise<T> {
    return req => this.drive(req, driver, emit)
  }
}

/**
 * The run's tactical pool plus its Code Auditor reasoning governor (`buildV9LiveSeam`). `resolvePool` is the shared
 * role resolver (`resolveProfilePoolForRole`); the reasoning pool is the distinct reasoning profiles only.
 */
export function bindCodeAuditorReasoningPool(
  profiles: readonly ResolvedModelProfile[],
  run: { readonly budgetUsd?: unknown },
  runDurationMs: number | undefined,
  metrics: { readonly costUsd: number },
  resolvePool: (
    role: 'tactical',
    profiles: readonly ResolvedModelProfile[],
  ) => ResolvedModelProfile[],
): { readonly pool: ResolvedModelProfile[]; readonly reasoningGov: ReasoningPoolGovernor } {
  const pool = resolvePool('tactical', profiles)
  const budget = Number(run.budgetUsd)
  const reasoningGov = new ReasoningPoolGovernor({
    reasoningPool: resolveDistinctReasoningPool(profiles, pool),
    tacticalProfiles: pool.length,
    budgetUsd: Number.isFinite(budget) ? budget : null,
    spentUsd: () => metrics.costUsd,
    ...(runDurationMs !== undefined ? { runDurationMs } : {}),
  })
  return { pool, reasoningGov }
}
