/**
 * Workload-scaled run wall clock, worker concurrency, global turn ceiling, and the pre-investigator request share
 * (C2-B / SPEEDUP-DYAD(d) / v9 / v10 Wave 5). This module owns these budget tables and their resolvers;
 * `run-safety-budgets.ts` re-exports them.
 */
import {
  clampBoundedInt,
  finiteNonNegative,
  parseBoundedBudgetEnv,
} from './run-safety-budgets-bounds.ts'
import { TARGET_LOAD_ENV_KEYS } from '../config/schema.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'
import type { KovoConcurrencyTopology } from '../ports/kovo-scan-runtime.ts'

// ---- C2-B: Workload-scaled run wall-clock budget (replaces the unscaled 600s fallback) ----

/**
 * Scaling coefficients for the run wall-clock budget. A 1-host / 0-repo / `$1` scan keeps the
 * historical 10-minute window; each extra approved host, mounted repo, and USD of run budget
 * adds bounded time so a 21-host / 15-repo / `$25` autonomous scan gets ~36 minutes instead of
 * being aborted at 10 minutes with most of its budget unspent.
 */
export const RUN_WALL_CLOCK_BUDGET_DEFAULTS = {
  baseMs: 600_000,
  perExtraHostMs: 45_000,
  perRepoMs: 30_000,
  perUsdAboveOneMs: 10_000,
} as const

/** Hard finite ceiling that neither scaling nor env/caller overrides may exceed (4h). */
export const RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS = {
  maxDurationMs: 4 * 3_600_000,
  /** Finite ceiling for an operator-requested duration floor (`requestedMaxDurationMs`, e.g. CLI `--timeout-sec`): 3h. */
  requestedMaxDurationMs: 180 * 60_000,
} as const

export const RUN_WALL_CLOCK_BUDGET_ENV_KEYS = {
  maxDurationMs: 'KOVO_MAX_DURATION_MS',
} as const

/**
 * Worker-concurrency scaling. Small 1–3 host / <6 repo runs keep the historical 6 slots as the CEILING; every 3
 * extra approved hosts and every 6 mounted repos add one slot, bounded by the run's USD budget
 * (one slot per `usdPerSlot`, never below `base`) and clamped to `[base, maxScaled]`. The Root Agent's scaled
 * sub-worker count is `min(maxScaled, budget / usdPerInitialLane, window / secPerInitialLane)` (`resolveMaxSubWorkers`),
 * an upper bound the live realized per-agent burn re-sizes at every spawn (`resolveBurnBoundMaxSubWorkers`), so
 * `usdPerInitialLane` never has to guess the model's token price.
 */
export const RUN_WORKER_CONCURRENCY_DEFAULTS = {
  base: 6,
  freeHosts: 3,
  hostsPerSlot: 3,
  reposPerSlot: 6,
  usdPerSlot: 1,
  maxScaled: 28,
  usdPerInitialLane: 0.15,
  secPerInitialLane: 80,
} as const

/** Hard ceiling shared with `maxWorkerConcurrency` in `src/domain.ts`. */
export const RUN_WORKER_CONCURRENCY_HARD_CEILINGS = {
  maxWorkerConcurrency: 32,
} as const

export const RUN_WORKER_CONCURRENCY_ENV_KEYS = {
  /** Single env-name source shared with the target-load knob parser (`core/config/schema.ts`). */
  workerConcurrency: TARGET_LOAD_ENV_KEYS.workerConcurrency,
} as const

/**
 * v9 Option 7 global LLM turn safety ceiling (Wave-2 KVM forensics: a flat 1200-turn clamp paused $8.00 / 30m
 * DeepSeek Flash scans at ~$0.60 with >91% of the USD budget and >18m of wall clock unspent). The logical turn
 * count is only a finite runaway / OOM backstop — the USD budget and the wall-clock deadline govern termination.
 *   - Duration-scaled base (unbudgeted / legacy): `turnsPerSecond` per second of run window in `[minTurns, baseMaxTurns]`.
 *   - Budgeted runs: up to `turnsPerUsd` turns per USD, bounded by `budgetedTurnsPerSecond` of run window (parallel
 *     lead branches run concurrently) and the `maxTurns` hard ceiling, never below the duration-scaled base.
 */
export const V9_GLOBAL_TURN_BUDGET_DEFAULTS = {
  minTurns: 480,
  baseMaxTurns: 1_200,
  turnsPerSecond: 1.2,
  budgetedTurnsPerSecond: 4,
  turnsPerUsd: 1_000,
  defaultDurationMs: 30 * 60_000,
} as const

export const V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS = {
  maxTurns: 6_000,
} as const

// ---- Pre-investigator request share (Phase-0 live recon + the $0-LLM matrix sweep / baseline seeder) ----

/**
 * Deterministic pre-investigator stages (Phase-0 live recon, then the agentic run's $0-LLM matrix sweep + baseline
 * seeder) may together spend at most `share` of the run's `budgetRequests`, measured on the run-total request
 * counter. The remainder is reserved for agentic investigation and kernel verification, so a large static surface can
 * never exhaust the run before the investigator takes a turn. `budgetRequests <= 0` (unlimited) => no ceiling.
 */
export const PREPASS_REQUEST_SHARE_DEFAULTS = { share: 0.5 } as const

/** Stop reason a pre-investigator stage records when the run-share ceiling halts it. */
export const PREPASS_REQUEST_CEILING_STOP_REASON = 'prepass_request_ceiling'

export type RunWorkerConcurrencyInput = {
  approvedHosts?: number
  mountedRepos?: number
  budgetUsd?: number
  explicit?: number
  env?: Readonly<Record<string, string | undefined>>
}

export type V9GlobalTurnBudgetInput = {
  readonly maxDurationMs?: number
  readonly budgetUsd?: number
}

export type PrepassRequestCeilingInput = {
  readonly runBudgetRequests?: number | undefined
}

export type RunWallClockBudgetSource = 'explicit' | 'env' | 'scaled' | 'operator'

export interface RunWallClockBudgetInput {
  /** Run USD ceiling (`run.budgetUsd`). */
  budgetUsd?: number
  /** Number of approved in-scope hosts/origins. */
  approvedHosts?: number
  /** Number of mounted source repositories. */
  mountedRepos?: number
  /** Explicit caller/run duration; takes precedence over env and scaling (clamped to the hard ceiling). */
  explicitMs?: number
  /**
   * Operator-requested run duration (e.g. CLI `--timeout-sec` for a deep single-origin audit). Acts as a floor over
   * the env/workload-scaled value — `max(computed, requested)` clamped to
   * `RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs` — so a 40-minute request is never collapsed to the
   * ~11-minute scaled default. Ignored when `explicitMs` is set (an explicit host override stays authoritative).
   */
  requestedMaxDurationMs?: number
  /** Environment map to read `KOVO_MAX_DURATION_MS` from (defaults to `process.env`). */
  env?: Readonly<Record<string, string | undefined>>
}

export interface ResolvedRunWallClockBudget {
  readonly ms: number
  readonly source: RunWallClockBudgetSource
  readonly hardMaxMs: number
  /** True when the requested/scaled value exceeded the hard ceiling and was clamped. */
  readonly clamped: boolean
  /** Unclamped scaled value (always computed for telemetry, even when an override wins). */
  readonly scaledMs: number
}

/**
 * Resolve the run wall-clock budget with precedence:
 *   explicit `explicitMs` > positive integer `KOVO_MAX_DURATION_MS` > workload-scaled default
 * always clamped to `[1, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs]`.
 */
export function resolveRunWallClockBudget(
  input: RunWallClockBudgetInput = {},
): ResolvedRunWallClockBudget {
  const env = input.env ?? defaultRuntimeEnv().env
  const d = RUN_WALL_CLOCK_BUDGET_DEFAULTS
  const hardMaxMs = RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const scaledMs = Math.floor(
    d.baseMs +
      Math.max(0, hosts - 1) * d.perExtraHostMs +
      repos * d.perRepoMs +
      Math.max(0, usd - 1) * d.perUsdAboveOneMs,
  )
  const explicit =
    input.explicitMs !== undefined && Number.isFinite(input.explicitMs) && input.explicitMs > 0
      ? Math.floor(input.explicitMs)
      : undefined
  const fromEnv =
    explicit === undefined
      ? parseBoundedBudgetEnv(RUN_WALL_CLOCK_BUDGET_ENV_KEYS.maxDurationMs, env)
      : undefined
  const operatorFloor =
    explicit === undefined &&
    input.requestedMaxDurationMs !== undefined &&
    Number.isFinite(input.requestedMaxDurationMs) &&
    input.requestedMaxDurationMs > 0
      ? Math.floor(input.requestedMaxDurationMs)
      : undefined
  const computed = explicit ?? fromEnv ?? scaledMs
  if (operatorFloor !== undefined) {
    const floorMs = clampBoundedInt(
      operatorFloor,
      RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.requestedMaxDurationMs,
    )
    const computedMs = clampBoundedInt(computed, hardMaxMs)
    if (floorMs > computedMs)
      return {
        ms: floorMs,
        source: 'operator',
        hardMaxMs,
        clamped: floorMs !== operatorFloor,
        scaledMs,
      }
  }
  const source: RunWallClockBudgetSource =
    explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  const ms = clampBoundedInt(computed, hardMaxMs)
  return { ms, source, hardMaxMs, clamped: ms !== computed, scaledMs }
}

export type RunWorkerConcurrencySource = 'explicit' | 'env' | 'scaled'

export interface ResolvedRunWorkerConcurrency {
  /** Worker slot ceiling: the override, or the workload-scaled upper bound. */
  readonly concurrency: number
  readonly source: RunWorkerConcurrencySource
  /** Workload-scaled value (always computed for telemetry, even when an override wins). */
  readonly scaled: number
  readonly hardMax: number
}

/**
 * Resolve the run's worker concurrency with precedence:
 *   explicit option > positive integer `KOVO_WORKER_CONCURRENCY` > workload-scaled default
 * always clamped to `[1, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency]`. Live lane fan-out is the
 * Root Agent's `concurrencyTopology` (`resolveMaxSubWorkers`); there is no burn-rate ramp.
 */
export function resolveRunWorkerConcurrency(
  input: RunWorkerConcurrencyInput = {},
): ResolvedRunWorkerConcurrency {
  const d = RUN_WORKER_CONCURRENCY_DEFAULTS
  const hardMax = RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  const hosts = Math.floor(finiteNonNegative(input.approvedHosts))
  const repos = Math.floor(finiteNonNegative(input.mountedRepos))
  const usd = finiteNonNegative(input.budgetUsd)
  const workload =
    d.base +
    Math.floor(Math.max(0, hosts - d.freeHosts) / d.hostsPerSlot) +
    Math.floor(repos / d.reposPerSlot)
  const budgetBound =
    usd > 0 ? Math.max(d.base, Math.floor(usd / d.usdPerSlot)) : Number.POSITIVE_INFINITY
  const scaled = Math.max(d.base, Math.min(d.maxScaled, hardMax, workload, budgetBound))
  const explicit =
    input.explicit !== undefined && Number.isFinite(input.explicit) && input.explicit > 0
      ? input.explicit
      : undefined
  const fromEnv =
    explicit === undefined
      ? parseBoundedBudgetEnv(
          RUN_WORKER_CONCURRENCY_ENV_KEYS.workerConcurrency,
          input.env ?? defaultRuntimeEnv().env,
        )
      : undefined
  const source: RunWorkerConcurrencySource =
    explicit !== undefined ? 'explicit' : fromEnv !== undefined ? 'env' : 'scaled'
  return {
    concurrency: clampBoundedInt(explicit ?? fromEnv ?? scaled, hardMax),
    source,
    scaled,
    hardMax,
  }
}

/** Worker-concurrency rows of `run-safety-budgets.ts` the Root Agent sub-worker topology is sized from. */
export type SubWorkerTopologyTables = {
  readonly RUN_WORKER_CONCURRENCY_DEFAULTS: typeof RUN_WORKER_CONCURRENCY_DEFAULTS
  readonly RUN_WORKER_CONCURRENCY_HARD_CEILINGS: typeof RUN_WORKER_CONCURRENCY_HARD_CEILINGS
}

export interface ResolvedMaxSubWorkers {
  /** Total agents including the Root Agent (>= 1). */
  readonly maxAgents: number
  /** Concurrent sub-workers the Root may spawn: `maxAgents - 1` (`0` = solo Root, `spawn_worker` refuses). */
  readonly maxChildren: number
  readonly source: 'explicit_override' | 'max_agents' | 'scaled'
  /** True when an operator value exceeded the hard agent ceiling (`maxWorkerConcurrency + 1`) and was clamped. */
  readonly clamped: boolean
}

/** A configured topology count: a finite integer >= 1 (malformed operator input fails fast, never ignored). */
function topologyCount(field: string, value: number | undefined): number | undefined {
  if (value === undefined) return undefined
  if (!Number.isInteger(value) || value < 1)
    throw new RangeError(`concurrencyTopology.${field} must be an integer >= 1 (got ${value})`)
  return value
}

/**
 * Root Agent sub-worker ceiling: `explicitOverride` (total agents) > `min(scaled, maxAgents)`, where the scaled
 * child count is the lanes BOTH the USD budget (`usdPerInitialLane`) and the run window (`secPerInitialLane`) afford
 * (zero when either cannot afford one lane; unbounded inputs only stop at `maxScaled`). Always clamped to the
 * `maxWorkerConcurrency` hard ceiling; `max_children = max_agents - 1`. Pure.
 */
export function resolveMaxSubWorkers(
  concurrencyTopology: KovoConcurrencyTopology | undefined,
  budgetUsd: number | undefined,
  durationSec: number | undefined,
  tables: SubWorkerTopologyTables,
): ResolvedMaxSubWorkers {
  const d = tables.RUN_WORKER_CONCURRENCY_DEFAULTS
  const hardMaxAgents = tables.RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1
  const explicit = topologyCount('explicitOverride', concurrencyTopology?.explicitOverride)
  const cap = topologyCount('maxAgents', concurrencyTopology?.maxAgents)
  const lanes = (amount: number, perLane: number): number =>
    amount > 0 ? Math.floor(amount / perLane + 1e-9) : Number.POSITIVE_INFINITY
  const scaledChildren = Math.min(
    d.maxScaled,
    lanes(finiteNonNegative(budgetUsd), d.usdPerInitialLane),
    lanes(finiteNonNegative(durationSec), d.secPerInitialLane),
  )
  const requested = explicit ?? Math.min(1 + scaledChildren, cap ?? Number.POSITIVE_INFINITY)
  const maxAgents = Math.min(requested, hardMaxAgents)
  const source =
    explicit !== undefined
      ? 'explicit_override'
      : cap !== undefined && cap <= 1 + scaledChildren
        ? 'max_agents'
        : 'scaled'
  return { maxAgents, maxChildren: maxAgents - 1, source, clamped: maxAgents < requested }
}

/**
 * The run's realized LLM burn per running agent (Root + sub-workers): USD spent per agent-second of wall clock since
 * the Root started. `unmeasured` until any spend and agent time are observed. It carries the model's real token price
 * (and its latency) as one number, so lane sizing needs no model names and no price table.
 */
export type RealizedAgentBurn =
  | { readonly kind: 'unmeasured' }
  | { readonly kind: 'measured'; readonly usdPerAgentSec: number }

/** Live runway the burn bound spends (`null` = unbounded budget / no deadline: the burn bound never binds). */
export interface LiveRunway {
  readonly budgetLeftUsd: number | null
  readonly secondsLeft: number | null
}

export interface LiveMaxSubWorkers {
  /** Concurrent sub-workers the Root may run right now (<= the resolved topology's `maxChildren`). */
  readonly maxChildren: number
  /** `burn_rate`: the realized burn affords fewer agents over the remaining window than the topology allows. */
  readonly bound: 'topology' | 'burn_rate'
}

/**
 * Harness Law #2 burn-rate sizing: the agents (Root included) the remaining budget keeps running until the deadline at
 * the realized per-agent burn, `floor(budgetLeft / (usdPerAgentSec * secondsLeft))`, minus the Root, never above the
 * resolved topology and never below one lane when the topology grants any. A cheap model's burn never binds (its
 * topology fan-out is unchanged); a model whose tokens cost 15x as much burns 15x the USD per agent-second and is
 * sized down to the few deep lanes the budget can actually fund.
 * An operator `explicit_override`, an unmeasured burn, an unbounded budget or no deadline keep the topology. Pure.
 */
export function resolveBurnBoundMaxSubWorkers(
  topology: ResolvedMaxSubWorkers,
  burn: RealizedAgentBurn,
  runway: LiveRunway,
): LiveMaxSubWorkers {
  const keep: LiveMaxSubWorkers = { maxChildren: topology.maxChildren, bound: 'topology' }
  if (topology.source === 'explicit_override' || burn.kind === 'unmeasured') return keep
  const { budgetLeftUsd, secondsLeft } = runway
  if (budgetLeftUsd === null || secondsLeft === null) return keep
  const perAgentRunwayUsd = burn.usdPerAgentSec * finiteNonNegative(secondsLeft)
  if (!(perAgentRunwayUsd > 0)) return keep
  const agents = Math.floor(finiteNonNegative(budgetLeftUsd) / perAgentRunwayUsd + 1e-9)
  // Burn sizing narrows breadth, never removes the swarm: a topology that grants lanes keeps >= 1 deep lane (a solo
  // Root is a topology decision, `maxChildren === 0`); budget exhaustion is the run budget's own stop, not this bound.
  const children = Math.max(Math.min(1, topology.maxChildren), agents - 1)
  return children < topology.maxChildren ? { maxChildren: children, bound: 'burn_rate' } : keep
}

export interface ResolvedV9GlobalTurnBudget {
  readonly maxTurns: number
  readonly source: 'duration' | 'budget_scaled'
  /** Duration-only ceiling (the pre-budget-scaling value, always computed for telemetry). */
  readonly durationScaled: number
  /** True when the budget-scaled request exceeded a duration bound or the hard ceiling. */
  readonly truncated: boolean
}

/** Resolve the v9 global turn ceiling from the run window and (optional) USD budget; omitting `budgetUsd` is the legacy curve. */
export function resolveV9GlobalTurnBudget(
  input: V9GlobalTurnBudgetInput = {},
): ResolvedV9GlobalTurnBudget {
  const d = V9_GLOBAL_TURN_BUDGET_DEFAULTS
  const hardMax = V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS.maxTurns
  const durationMs =
    finiteNonNegative(input.maxDurationMs) > 0
      ? finiteNonNegative(input.maxDurationMs)
      : d.defaultDurationMs
  const seconds = durationMs / 1000
  const durationScaled = Math.max(
    d.minTurns,
    Math.min(d.baseMaxTurns, Math.floor(seconds * d.turnsPerSecond)),
  )
  const usd = finiteNonNegative(input.budgetUsd)
  if (usd <= 0)
    return { maxTurns: durationScaled, source: 'duration', durationScaled, truncated: false }
  const requested = Math.floor(usd * d.turnsPerUsd)
  const bound = Math.min(hardMax, Math.floor(seconds * d.budgetedTurnsPerSecond))
  const maxTurns = Math.max(durationScaled, Math.min(bound, requested))
  return {
    maxTurns,
    source: maxTurns > durationScaled ? 'budget_scaled' : 'duration',
    durationScaled,
    truncated: requested > bound && requested > durationScaled,
  }
}

/** Swarm-start turn window input: the configured run budget plus the hard deadline and the swarm start instant. */
export type SwarmTurnWindowInput = {
  /** Configured run wall-clock budget (`effectiveV9DurationMs`); absent on harness-built drivers. */
  readonly maxDurationMs?: number
  /** Hard run deadline (epoch ms): still stops every turn; it only stops governing the turn COUNT ceiling. */
  readonly deadlineMs: number
  /** Swarm start (epoch ms): the instant the turn driver is built, after every pre-swarm stage. */
  readonly nowMs: number
}

export interface ResolvedSwarmTurnWindow {
  /** Window the global turn ceiling scales with (`resolveV9GlobalTurnBudget` `maxDurationMs`). */
  readonly windowMs: number
  readonly source: 'run_duration' | 'remaining' | 'default_window'
  /** Wall clock left on the hard deadline at swarm start. */
  readonly remainingMs: number
  /** Pre-swarm stages consumed enough wall clock that the remaining time alone would have shrunk the window. */
  readonly preSwarmShrinkAbsorbed: boolean
}

/**
 * Explicit swarm-start turn window: the configured run duration when known, else the larger of the remaining wall
 * clock and the default v9 window. Pre-swarm overruns therefore never crush the LLM turn ceiling to its floor, while
 * the hard deadline keeps bounding the run (every turn still checks it before it is served).
 */
export function resolveSwarmTurnWindow(input: SwarmTurnWindowInput): ResolvedSwarmTurnWindow {
  const defaultMs = V9_GLOBAL_TURN_BUDGET_DEFAULTS.defaultDurationMs
  const remainingMs = finiteNonNegative(input.deadlineMs - input.nowMs)
  const configuredMs = finiteNonNegative(input.maxDurationMs)
  const [windowMs, source]: [number, ResolvedSwarmTurnWindow['source']] =
    configuredMs > 0
      ? [configuredMs, 'run_duration']
      : remainingMs >= defaultMs
        ? [remainingMs, 'remaining']
        : [defaultMs, 'default_window']
  return { windowMs, source, remainingMs, preSwarmShrinkAbsorbed: remainingMs < windowMs }
}

export interface ResolvedPrepassRequestCeiling {
  /** Run-total `spentRequests` at which pre-investigator stages stop. */
  readonly ceiling: number
  readonly runBudgetRequests: number
  readonly share: number
  /** Requests always left for agentic investigation + kernel verification. */
  readonly reservedForAgent: number
}

/** `ceiling = floor(budgetRequests * share)`; `null` for unlimited / unknown budgets. */
export function resolvePrepassRequestCeiling(
  input: PrepassRequestCeilingInput,
): ResolvedPrepassRequestCeiling | null {
  const budget = Number(input.runBudgetRequests)
  if (!Number.isFinite(budget) || budget <= 0) return null
  const runBudgetRequests = Math.floor(budget),
    share = PREPASS_REQUEST_SHARE_DEFAULTS.share
  const ceiling = Math.floor(runBudgetRequests * share)
  return { ceiling, runBudgetRequests, share, reservedForAgent: runBudgetRequests - ceiling }
}

export interface PrepassRequestStopInput<R extends string = string> {
  /** Stage label for telemetry (`matrix_sweep`, ...). */
  readonly stage: string
  readonly runBudgetRequests?: number | undefined
  /** Live run-total request counter (includes Phase-0 and every earlier stage). */
  readonly spentRequests?: (() => number) | undefined
  /** Host stop seam; an upstream stop always wins. */
  readonly shouldStop?: (() => R | null) | undefined
  readonly onEvent?:
    | ((kind: string, message: string, detail: Record<string, unknown>) => void)
    | undefined
}

/**
 * Compose a stage's `shouldStop` with the pre-investigator run-share ceiling. Spreadable: returns `{}` when there is
 * neither a host stop seam nor a ceiling. Emits ONE structured `run.prepass_request_ceiling` event when it trips.
 */
export function withPrepassRequestCeiling<R extends string>(
  input: PrepassRequestStopInput<R>,
): {
  readonly shouldStop?: () => R | typeof PREPASS_REQUEST_CEILING_STOP_REASON | null
} {
  const resolved = resolvePrepassRequestCeiling({
    runBudgetRequests: input.runBudgetRequests,
  })
  const spent = input.spentRequests,
    upstream = input.shouldStop
  if (!resolved || !spent) return upstream ? { shouldStop: upstream } : {}
  let reported = false
  return {
    shouldStop: () => {
      const hostStop = upstream?.() ?? null
      if (hostStop !== null) return hostStop
      const used = spent()
      if (!Number.isFinite(used) || used < resolved.ceiling) return null
      if (!reported) {
        reported = true
        input.onEvent?.(
          'run.prepass_request_ceiling',
          `${input.stage} stopped at ${used}/${resolved.runBudgetRequests} run requests; ${resolved.reservedForAgent} reserved for agentic investigation.`,
          {
            stage: input.stage,
            spentRequests: used,
            ceiling: resolved.ceiling,
            runBudgetRequests: resolved.runBudgetRequests,
            share: resolved.share,
            reservedForAgent: resolved.reservedForAgent,
          },
        )
      }
      return PREPASS_REQUEST_CEILING_STOP_REASON
    },
  }
}

// ---- C26 W0: unified repo-walk file ceiling ----

/**
 * Default policy-model repo-walk `maxFiles` (50k), so a >20k-file monorepo is never truncated before its server tree
 * is read.
 * `maxTotalBytes` stays the OOM bound; truncation is reported by the walk (`RepoSourceIndex.truncated`).
 */
export const POLICY_REPO_WALK_MAX_FILES = 50_000

/**
 * Lines of a handler header (its own parameter list / tRPC `.input(..)` schema) scanned for an entity-key input by
 * `acceptsTargetInput`. A header cut by this cap before its parameter group closes fails closed (no `targetInput`)
 * and is reported as policy-model truncation (`PolicyModel.truncated`), never silently.
 */
// kovo-cap: physical:POLICY_ENTITY_KEY_SCAN_LINES (a handler's own signature header; bounded, fail closed + reported)
export const POLICY_ENTITY_KEY_SCAN_LINES = 40

export interface UnifiedPolicyWalkInput {
  /** File ceiling resolved from explicit > env > the shared obligation-scan default. */
  readonly resolvedMaxFiles: number
  /** Explicit caller override (wins: never lifted). */
  readonly explicitMaxFiles?: number | undefined
  /** Operator env keys that pin the ceiling (`KOVO_POLICY_MAX_FILES`, `KOVO_DAO_MAX_FILES`): any set value wins. */
  readonly envKeys: readonly string[]
  readonly hardCeiling: number
  readonly env?: Readonly<Record<string, string | undefined>>
}

/** Policy-model walk file ceiling: an explicit / env-pinned value wins, else the unified 50k default (clamped to the hard ceiling). */
export function resolveUnifiedPolicyWalkMaxFiles(input: UnifiedPolicyWalkInput): number {
  const env = input.env ?? defaultRuntimeEnv().env
  const pinned =
    (input.explicitMaxFiles !== undefined && Number.isFinite(input.explicitMaxFiles)) ||
    input.envKeys.some(k => parseBoundedBudgetEnv(k, env) !== undefined)
  if (pinned) return input.resolvedMaxFiles
  return clampBoundedInt(
    Math.max(input.resolvedMaxFiles, POLICY_REPO_WALK_MAX_FILES),
    input.hardCeiling,
  )
}

// ---- C26 W1: workload-scaled pre-swarm hydration + WorldState catalog / backfill ceilings ----

/**
 * Run `WireTemplateCatalog` exemplar ceiling (memory guard over the Plane-2 view; Plane-1 stays byte-bounded):
 * `clamp(max(floor, observedOps * perObservedOp), floor, hardMax)`, so a 500+-op monorepo keeps one exemplar per
 * (persona, op) instead of evicting at a fixed micro-cap. A full catalog evicts by keep-score and reports the first
 * eviction / rejection (`v9.worldstate.catalog_truncated`).
 */
// kovo-cap: physical:WIRE_CATALOG_EXEMPLAR_BUDGET (Plane-2 exemplar memory guard; scaled by observed ops, reported)
export const WIRE_CATALOG_EXEMPLAR_BUDGET = Object.freeze({
  floor: 600,
  perObservedOp: 2,
  hardMax: 2048,
} as const)

/** Workload-scaled catalog exemplar ceiling for `observedOps` distinct (origin, operation) identities. Pure. */
export function resolveWireCatalogExemplarBudget(observedOps: number): number {
  const b = WIRE_CATALOG_EXEMPLAR_BUDGET
  const scaled = Math.floor(finiteNonNegative(observedOps)) * b.perObservedOp
  return Math.max(b.floor, Math.min(b.hardMax, scaled))
}

/**
 * Seam-build backfill of the run catalog from stored (redacted) exchanges: at most `maxRows` newest rows. The store
 * serves `searchExchanges` in pages of at most `storePageRows` (its own row clamp), so the backfill fans out one page
 * per approved origin when the run-wide page saturates; a saturated page or a reached ceiling is reported
 * (`v9.worldstate.backfill_truncated`).
 */
// kovo-cap: physical:STORED_EXCHANGE_BACKFILL_BUDGET (seam-build backfill rows; store page clamp mirrored, reported)
export const STORED_EXCHANGE_BACKFILL_BUDGET = Object.freeze({
  maxRows: 600,
  storePageRows: 100,
} as const)
