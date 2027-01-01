/**
 * Workload-scaled run wall clock, worker concurrency, and the pre-investigator request share
 * (C2-B / SPEEDUP-DYAD(d) / v9 / v10 Wave 5). This module owns these budget tables and their resolvers;
 * `run-safety-budgets.ts` re-exports them.
 */
import {
  clampBoundedInt,
  finiteNonNegative,
  parseBoundedBudgetEnv,
} from './run-safety-budgets-bounds.ts'
import { resolveSandboxReplPoolSize, SANDBOX_REPL_POOL_BOUNDS } from './run-safety-budgets-llm.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { TARGET_LOAD_ENV_KEYS } from '../config/schema.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'
import type { KovoConcurrencyTopology } from '../ports/kovo-scan-runtime.ts'

// ---- C2-B: Workload-scaled run wall-clock budget ----

/**
 * Scaling coefficients for the run wall-clock budget. One app with its source gets 25 minutes at any budget up to `$25`,
 * the time the benchmark scans run with; each further dollar, approved host and mounted repo adds bounded time.
 */
export const RUN_WALL_CLOCK_BUDGET_DEFAULTS = {
  baseMs: 1_500_000,
  hostsInBase: 1,
  reposInBase: 1,
  usdInBase: 25,
  perExtraHostMs: 45_000,
  perExtraRepoMs: 30_000,
  perExtraUsdMs: 10_000,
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
 * (one slot per `usdPerSlot`, never below `base`) and clamped to `[base, maxWorkerConcurrency]`. The Root Agent's
 * opening sub-worker wave is `min(budget / usdPerInitialLane, hostAgents - 1)` (`resolveMaxSubWorkers`, no invented
 * count or per-second clause); the live realized per-agent burn then re-sizes it in BOTH directions at every spawn
 * (`resolveBurnBoundMaxSubWorkers`) once `burnWarmupAgentSec` agent-seconds were observed, so `usdPerInitialLane`
 * never has to guess the model's token price and a cold Root Turn 0 never sizes the opening wave.
 */
export const RUN_WORKER_CONCURRENCY_DEFAULTS = {
  base: 6,
  freeHosts: 3,
  hostsPerSlot: 3,
  reposPerSlot: 6,
  usdPerSlot: 1,
  usdPerInitialLane: 0.15,
  /** Agent-seconds the burn meter integrates before the realized burn re-sizes the topology (measurement window). */
  burnWarmupAgentSec: 120,
} as const

/**
 * Host-memory physical ceiling on concurrently containerized swarm agents: the Root and every sub-worker that holds (or
 * will open) a container of its own takes one slot of `bytesPerAgent` (the worker sandbox's cgroup memory floor), never
 * an invented count.
 */
// kovo-cap: physical:SWARM_AGENT_HOST_MEMORY (host RAM per live agent's own container; bounds containerized agents)
export const SWARM_AGENT_HOST_MEMORY_BOUNDS = Object.freeze({
  bytesPerAgent: 512 * 1024 * 1024,
} as const)

/** Cores one fork boot keeps busy at most: app startup is mostly serial, so a higher quota never slows the pacing. */
const LAB_FORK_BOOT_BUSY_CPUS = 2 // kovo-cap: physical:LAB_FORK_BOOT_BUSY_CPUS (host CPU pacing of fork boots)

/** Fork boots `hostCpus` carry at once: never zero, and an unreadable or unlimited quota counts as a busy boot. */
export function resolveLabForkConcurrentBoots(hostCpus: number, forkCpus: number): number {
  const busy = forkCpus > 0 ? Math.min(forkCpus, LAB_FORK_BOOT_BUSY_CPUS) : LAB_FORK_BOOT_BUSY_CPUS
  const boots = Math.floor(hostCpus / busy)
  return Number.isFinite(boots) ? Math.max(1, boots) : 1
}

/**
 * What a prover's rounds run on. `lab_forks`: each round checks out a lab fork of its own, so the host's CPUs boot it and
 * its memory holds it. `shared_target`: rounds send to one target, and each prover needs a slot of the sandbox REPL pool.
 */
export type ProverHostCapacity =
  | {
      readonly kind: 'lab_forks'
      /** CPUs this process may use (`availableParallelism()`: a container's CPU quota counts). */
      readonly hostCpus: number
      readonly forkMemoryBytes: number
    }
  | { readonly kind: 'shared_target'; readonly sandboxReplCapacity: number }

/** Memory the swarm may still take: the kernel's `MemAvailable` minus what the warm lab standbys are about to use. */
export interface HostMemoryHeadroom {
  readonly memAvailableBytes: number
  readonly standbyReserveBytes: number
  /** Left out: only the agents' own containers bound the swarm. */
  readonly proverCapacity?: ProverHostCapacity
}

/** The agents running right now, the Root included, by whether each owns a container. */
export interface SwarmContainerCensus {
  /** Running agents with a container of their own, the Root included. */
  readonly containerized: number
  /** Running agents on the shared session pool. */
  readonly containerless: number
  /** Of `containerized`: agents whose container is not open yet, so its memory is still part of `MemAvailable`. */
  readonly unopened: number
}

/**
 * Agents (Root included, >= 1) the host can run at once (`SWARM_AGENT_HOST_MEMORY_BOUNDS`): every running agent plus the
 * container slots still free in the live `MemAvailable - standbyReserve` headroom. What an open container holds already left
 * `MemAvailable`, so it is never subtracted again; a container still to open keeps one slot reserved, or a burst of
 * spawns would hand the same free slot to every one of them. With no slot free no agent is admitted, a containerless one included:
 * it takes a container as soon as it needs private state. What the provers run on bounds them too (`proverBoundOf`). Pure.
 */
export function resolveSwarmAgentHostCeiling(
  hostMemory: HostMemoryHeadroom,
  census: SwarmContainerCensus,
): number {
  const freeBytes = Math.max(
    0,
    finiteNonNegative(hostMemory.memAvailableBytes) -
      finiteNonNegative(hostMemory.standbyReserveBytes),
  )
  const freeSlots = Math.floor(freeBytes / SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent)
  const unreserved = Math.max(0, freeSlots - census.unopened)
  const containerAgents = census.containerized + census.containerless + unreserved
  return Math.max(1, Math.min(containerAgents, 1 + proverBoundOf(hostMemory, freeBytes)))
}

/**
 * Provers the host can carry beside the Root. A lab fork lives for one round, so an agent that runs without one now may
 * hold one next turn: forks are priced against the whole free memory, never added to the agents already running (that sum
 * would grow with every spawn).
 */
function proverBoundOf({ proverCapacity }: HostMemoryHeadroom, freeBytes: number): number {
  if (proverCapacity === undefined) return Number.POSITIVE_INFINITY
  switch (proverCapacity.kind) {
    case 'lab_forks': {
      const { hostCpus, forkMemoryBytes } = proverCapacity
      const bytesPerProver =
        SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent + finiteNonNegative(forkMemoryBytes)
      return Math.min(
        resolveLabForkConcurrentBoots(hostCpus, 0),
        Math.max(1, Math.floor(freeBytes / bytesPerProver)),
      )
    }
    case 'shared_target':
      return proverCapacity.sandboxReplCapacity
    default:
      return assertNever(proverCapacity, 'ProverHostCapacity')
  }
}

/** Hard ceiling shared with `maxWorkerConcurrency` in `src/domain.ts`. */
export const RUN_WORKER_CONCURRENCY_HARD_CEILINGS = {
  maxWorkerConcurrency: 32,
} as const

/**
 * Live sandbox REPL pool width: `KOVO_SANDBOX_REPL_CONCURRENCY` when the operator pins it, else one lazily-opened warm
 * slot per agent the Root topology can ever run (`resolveMaxSubWorkers` hard ceiling: `maxWorkerConcurrency + 1`),
 * capped at the REPL hard max. Slots open only on concurrent demand, so the budget-scaled topology governs real width.
 */
export function resolveLiveSandboxReplCapacity(
  env?: Readonly<Record<string, string | undefined>>,
): number {
  const { envKey, hardMax } = SANDBOX_REPL_POOL_BOUNDS
  if (parseBoundedBudgetEnv(envKey, env) !== undefined)
    return resolveSandboxReplPoolSize(hardMax, env)
  return Math.min(hardMax, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1)
}

export const RUN_WORKER_CONCURRENCY_ENV_KEYS = {
  /** Single env-name source shared with the target-load knob parser (`core/config/schema.ts`). */
  workerConcurrency: TARGET_LOAD_ENV_KEYS.workerConcurrency,
} as const

// ---- Source Auditors: admitted apart from the memory-bound provers ----

/**
 * Source Auditors only read `/repos` and post leads: they send nothing and hold no lab copy, so their count is a
 * provider-concurrency bound of its own and never takes a prover's container slot.
 */
// kovo-cap: physical:SWARM_MAX_CONCURRENT_AUDITORS (parallel provider streams of read-only sessions; operator-set)
const SWARM_MAX_CONCURRENT_AUDITORS = 16

const MAX_CONCURRENT_AUDITORS_ENV_KEY = 'KOVO_MAX_CONCURRENT_AUDITORS'

export interface MaxConcurrentAuditorsInput {
  readonly explicit?: number
  readonly env?: Readonly<Record<string, string | undefined>>
}

/**
 * Source Auditors that may run at once: explicit option > positive integer `KOVO_MAX_CONCURRENT_AUDITORS` >
 * `SWARM_MAX_CONCURRENT_AUDITORS`, clamped to the run's worker hard ceiling.
 */
export function resolveMaxConcurrentAuditors(input: MaxConcurrentAuditorsInput = {}): number {
  const { explicit } = input
  const requested =
    explicit !== undefined && Number.isFinite(explicit) && explicit > 0
      ? explicit
      : parseBoundedBudgetEnv(MAX_CONCURRENT_AUDITORS_ENV_KEY, input.env ?? defaultRuntimeEnv().env)
  return clampBoundedInt(
    requested ?? SWARM_MAX_CONCURRENT_AUDITORS,
    RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency,
  )
}

// ---- Pre-investigator request share (Phase-0 live recon + the $0-LLM matrix sweep / baseline seeder) ----

/**
 * Deterministic pre-investigator stages (Phase-0 live recon, then the agentic run's $0-LLM matrix sweep + baseline
 * seeder) may together spend at most `share` of the run's `budgetRequests`, measured on the run-total request
 * counter. The remainder is reserved for agentic investigation and kernel verification, so a large static surface can
 * never exhaust the run before the investigator takes a turn. `budgetRequests <= 0` (unlimited) => no ceiling.
 */
export const PREPASS_REQUEST_SHARE_DEFAULTS = { share: 0.5 } as const

export type RunWorkerConcurrencyInput = {
  approvedHosts?: number
  mountedRepos?: number
  budgetUsd?: number
  explicit?: number
  env?: Readonly<Record<string, string | undefined>>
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
   * 25-minute scaled default. Ignored when `explicitMs` is set (an explicit host override stays authoritative).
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
      Math.max(0, hosts - d.hostsInBase) * d.perExtraHostMs +
      Math.max(0, repos - d.reposInBase) * d.perExtraRepoMs +
      Math.max(0, usd - d.usdInBase) * d.perExtraUsdMs,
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
 * Root Agent's `concurrencyTopology` (`resolveMaxSubWorkers`), re-sized live by `resolveBurnBoundMaxSubWorkers`.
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
  const scaled = Math.max(d.base, Math.min(hardMax, workload, budgetBound))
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
  /** Total agents of the opening wave, including the Root Agent (>= 1). */
  readonly maxAgents: number
  /** Opening concurrent sub-workers: `maxAgents - 1` (`0` = solo Root, `spawn_worker` refuses). */
  readonly maxChildren: number
  /**
   * Widest live sub-worker count the realized burn may grow to (`resolveBurnBoundMaxSubWorkers`): the host-memory
   * agent ceiling (or the operator `maxAgents` cap) minus the Root; equal to `maxChildren` for an explicit override.
   */
  readonly ceilingChildren: number
  readonly source: 'explicit_override' | 'max_agents' | 'scaled'
  /** True when the requested width exceeded the agent ceiling (explicit: `maxWorkerConcurrency + 1`; scaled: host). */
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
 * Root Agent sub-worker topology: `explicitOverride` (total agents, clamped to `maxWorkerConcurrency + 1`, never
 * re-sized) > the scaled wave, the lanes `leftUsd` affords (`usdPerInitialLane`; zero when it cannot
 * afford one lane, `undefined` = unbounded: the host ceiling) bounded by the operator `maxAgents` cap and the
 * host-memory agent ceiling (`resolveSwarmAgentHostCeiling`). `max_children = max_agents - 1`;
 * with nothing left to spend it is 0, also under an override. Pure.
 */
export function resolveMaxSubWorkers(
  concurrencyTopology: KovoConcurrencyTopology | undefined,
  leftUsd: number | undefined,
  hostAgentCeiling: number,
  tables: SubWorkerTopologyTables,
): ResolvedMaxSubWorkers {
  const d = tables.RUN_WORKER_CONCURRENCY_DEFAULTS
  const explicit = topologyCount('explicitOverride', concurrencyTopology?.explicitOverride)
  const cap = topologyCount('maxAgents', concurrencyTopology?.maxAgents)
  if (explicit !== undefined) {
    const maxAgents = Math.min(
      leftUsd === 0 ? 1 : explicit,
      tables.RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1,
    )
    const maxChildren = maxAgents - 1
    return {
      maxAgents,
      maxChildren,
      ceilingChildren: maxChildren,
      source: 'explicit_override',
      clamped: maxAgents < explicit,
    }
  }
  const budgetLanes =
    leftUsd === undefined
      ? Number.POSITIVE_INFINITY
      : Math.floor(finiteNonNegative(leftUsd) / d.usdPerInitialLane + 1e-9)
  const ceilingAgents = Math.min(
    Math.max(1, Math.floor(finiteNonNegative(hostAgentCeiling))),
    cap ?? Number.POSITIVE_INFINITY,
  )
  const requested = Math.min(1 + budgetLanes, cap ?? Number.POSITIVE_INFINITY)
  const maxAgents = Math.min(requested, ceilingAgents)
  return {
    maxAgents,
    maxChildren: maxAgents - 1,
    ceilingChildren: ceilingAgents - 1,
    source: cap !== undefined && cap <= 1 + budgetLanes ? 'max_agents' : 'scaled',
    clamped: maxAgents < requested,
  }
}

/**
 * The run's realized LLM burn per running agent (Root + sub-workers): USD spent per agent-second of wall clock since
 * the Root started. `unmeasured` until any spend is observed and `burnWarmupAgentSec` agent-seconds were integrated
 * (a cold Root Turn 0 alone never sizes the swarm). It carries the model's real token price (and its latency) as one
 * number, so lane sizing needs no model names and no price table.
 */
export type RealizedAgentBurn =
  | { readonly kind: 'unmeasured' }
  | { readonly kind: 'measured'; readonly usdPerAgentSec: number }

/** Live runway the burn bound spends (`null` = unbounded budget / no deadline: the burn bound never binds). */
export interface LiveRunway {
  readonly budgetLeftUsd: number | null
  readonly secondsLeft: number | null
}

/**
 * What sizes the live sub-worker count:
 *   - `topology`: the opening topology (operator override, warming / unmeasured burn, unbounded runway);
 *   - `burn_rate`: the realized burn affords a width other than the opening one (narrower OR wider) over the runway;
 *   - `agent_ceiling`: the realized burn affords more agents than the host-memory ceiling / operator cap runs.
 */
type LiveSubWorkerBound = 'topology' | 'burn_rate' | 'agent_ceiling'

export interface LiveMaxSubWorkers {
  /** Concurrent sub-workers the Root may run right now (<= the topology's `ceilingChildren`). */
  readonly maxChildren: number
  readonly bound: LiveSubWorkerBound
}

/**
 * Harness Law #2 burn-rate sizing: the agents (Root included) the remaining budget keeps running until the deadline at
 * the realized per-agent burn, `floor(budgetLeft / (usdPerAgentSec * secondsLeft))`, minus the Root, bounded above by
 * the topology's `ceilingChildren` (host memory / operator cap) and below by one lane when the opening topology grants
 * any. It WIDENS past the opening wave whenever the realized burn is below `budgetLeft / secondsLeft` per agent (a cheap
 * model spends its budget on breadth) and NARROWS when a model whose tokens cost 15x as much burns 15x the USD per
 * agent-second (the few deep lanes the budget can fund). An operator `explicit_override`, an unmeasured / warming burn,
 * an unbounded budget or no deadline keep the opening topology. Pure.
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
  if (children > topology.ceilingChildren)
    return {
      maxChildren: topology.ceilingChildren,
      bound: topology.ceilingChildren === topology.maxChildren ? 'topology' : 'agent_ceiling',
    }
  return children === topology.maxChildren ? keep : { maxChildren: children, bound: 'burn_rate' }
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

// ---- C105 W0: host-control origin-down resend ----

/**
 * Immediate resends one host-synthesized control (anonymous control or brokered causal arm) earns per send when its
 * answer is an origin-down gateway flap (502-504, edge 52x): a flap is no control verdict, yet a persistently down
 * origin must never loop. Each resend is counted (`coding_prove.anon_control.origin_down_resend`).
 */
// kovo-cap: physical:HOST_CONTROL_ORIGIN_DOWN_RESENDS (one gateway-flap resend per host control send; counted)
export const HOST_CONTROL_ORIGIN_DOWN_RESENDS = 1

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
