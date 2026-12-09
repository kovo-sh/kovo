/**
 * Arena engine arms (C43 W0, extracted from `scripts/arena-race.ts`):
 *   - `default` arm: the `kovo-bench` subprocess argv. `--no-llm` races the TRUE deterministic baseline
 *     (`--mode no-llm`, never a literal `--mode agentic`) and every cell forwards its USD cap (`--budget-usd`), so
 *     `confirmed(1x) > confirmed(--no-llm)` compares like with like.
 *   - in-process swarm arms: the graduated production coding swarm (raced under its own slug) and the `solo` baseline
 *     (`coding-swarm-solo`): the same production engine with ONE worker lane (`KOVO_WORKER_CONCURRENCY=1` pinned for
 *     the cell, so no ramp) and the cell's full budget / deadline, i.e. no coordinator tax. `coord-v2` vs `minimal`
 *     vs `solo` races out of the box (`--engines coord-v2,minimal,solo`).
 *   - reported id: the `--engines` selector stays each cell's `engineId` verbatim (`solo` reports as `solo`, never
 *     rewritten to `coding-swarm-solo`), so callers that join the `--out` JSON on the token they passed (the cluster
 *     runner's per-cell `results[].engineId` lookup) find every cell, partial wall-clock results included.
 *   - role cost: every in-process cell meters its LLM turns per role (`src/server/engine/coding-swarm/types.ts`);
 *     the race prints one coordinator-vs-worker spend / cached-input line per engine under the scorecard.
 */
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/minimal-engine.ts'
import {
  addSwarmRoleBreakdown,
  EMPTY_SWARM_ROLE_BREAKDOWN,
  swarmRoleCostOf,
  type SwarmRoleBreakdown,
  type SwarmRoleCost,
} from '../../src/server/engine/coding-swarm/types.ts'
import {
  registerExperimentEngine,
  resolveExperimentEngine,
  type RegisteredExperiment,
} from '../../src/server/experiments/registry.ts'
import { RUN_WORKER_CONCURRENCY_ENV_KEYS } from '../../src/server/run-safety-budgets.ts'
import { resolveEngineAlias } from './swarm-engine-aliases.ts'

/** Arena slug of the single-lane production-swarm baseline (`--engines solo`). */
export const SOLO_ENGINE_ID = 'coding-swarm-solo'
const SOLO_ALIAS = 'solo'

/** `--engines` selector -> arena engine id: `solo`, then the shared swarm aliases, else passed through. */
export function resolveArenaEngineSelector(selector: string): string {
  return selector === SOLO_ALIAS ? SOLO_ENGINE_ID : resolveEngineAlias(selector)
}

/** The registered arm behind an `--engines` selector (throws on an unknown one); the selector stays the cell id. */
export function resolveArenaEngine(selector: string): RegisteredExperiment {
  return resolveExperimentEngine(resolveArenaEngineSelector(selector))
}

/** What the `default` arm's bench argv depends on. */
export interface BenchArmInput {
  readonly target: string
  readonly noLlm: boolean
  readonly budgetUsd: number
  readonly profileFilter: string
  readonly cassette: { readonly mode: 'record' | 'playback' | 'none'; readonly dir: string | null }
}

/** `kovo-bench` argv of one `default` cell: true mode (no-llm vs agentic) + the cell's USD cap, always. */
export function defaultBenchCommand(o: BenchArmInput): string[] {
  const agenticOnly = o.noLlm
    ? []
    : [
        ...(o.profileFilter ? ['--profile-filter', o.profileFilter] : []),
        ...(o.cassette.dir ? [`--${o.cassette.mode}-cassettes`, o.cassette.dir] : []),
      ]
  return [
    'kovo-bench',
    'run',
    '--suite',
    'mechanism-kit',
    '--target',
    o.target,
    '--mode',
    o.noLlm ? 'no-llm' : 'agentic',
    '--budget-usd',
    String(o.budgetUsd),
    ...agenticOnly,
  ]
}

const WORKER_CONCURRENCY_ENV = RUN_WORKER_CONCURRENCY_ENV_KEYS.workerConcurrency
let soloPins = 0
let soloPrevConcurrency: string | undefined

/** Pin one worker lane for the duration of a solo run (reference-counted; the operator's value is restored). */
export async function withSingleLane<T>(run: () => Promise<T>): Promise<T> {
  if (soloPins === 0) soloPrevConcurrency = process.env[WORKER_CONCURRENCY_ENV]
  soloPins += 1
  process.env[WORKER_CONCURRENCY_ENV] = '1'
  try {
    return await run()
  } finally {
    soloPins -= 1
    if (soloPins === 0) {
      if (soloPrevConcurrency === undefined) delete process.env[WORKER_CONCURRENCY_ENV]
      else process.env[WORKER_CONCURRENCY_ENV] = soloPrevConcurrency
    }
  }
}

/** The `solo` arm: the production coding swarm on one lane, full cell budget / deadline, reported under its slug. */
export const soloSwarmEngine: KovoEngine = Object.freeze({
  id: SOLO_ENGINE_ID,
  experimental: true,
  run: async (rt: KovoScanRuntime, cfg: KovoEngineConfig): Promise<KovoEngineResult> => ({
    ...(await withSingleLane(() => codingSwarmEngine.run(rt, cfg))),
    engineId: SOLO_ENGINE_ID,
  }),
})

const graduatedSwarmEngine: KovoEngine = Object.freeze({
  id: codingSwarmEngine.id,
  experimental: true,
  run: codingSwarmEngine.run,
})

/** Register the in-process production-swarm arms (idempotent: the same frozen engines every call). */
export function registerArenaSwarmArms(): void {
  // Graduated (C38 W3): the registry only admits `experimental` arms; the engine itself is `codingSwarmEngine`.
  registerExperimentEngine(
    {
      id: codingSwarmEngine.id,
      owner: 'c38-cutover',
      createdAt: '2026-12-08T00:00:00Z',
      hypothesis:
        'Graduated (C38 W3): the production coding swarm, raced in-process against challengers.',
      winMetric: 'kernel-confirmed findings per USD at 0 clean-twin FP',
      killCriterion: 'any clean-twin FP',
      status: 'graduating',
    },
    graduatedSwarmEngine,
  )
  registerExperimentEngine(
    {
      id: SOLO_ENGINE_ID,
      owner: 'c43-w0-01',
      createdAt: '2026-12-09T00:00:00Z',
      hypothesis:
        'Baseline: one warm production-swarm worker with the full budget/deadline beats paying a coordinator tax.',
      winMetric: 'kernel-confirmed findings per USD at 0 clean-twin FP vs coord-v2 / minimal',
      killCriterion: 'any clean-twin FP',
      status: 'active',
    },
    soloSwarmEngine,
  )
}

/** Per-engine role cost over its metered (in-process) cells; subprocess / failed cells count as unmetered. */
export interface ArenaRoleCostRow extends SwarmRoleCost {
  readonly engineId: string
  readonly meteredCells: number
  readonly unmeteredCells: number
}

function roleCostOfCell(cell: object): SwarmRoleCost | null {
  if (!('roleCost' in cell)) return null
  const rc = cell.roleCost
  return typeof rc === 'object' && rc !== null && 'roleBreakdown' in rc
    ? (rc as SwarmRoleCost)
    : null
}

export function buildRoleCostRows(
  cells: readonly { readonly engineId: string }[],
): ArenaRoleCostRow[] {
  const acc = new Map<string, { b: SwarmRoleBreakdown; metered: number; unmetered: number }>()
  for (const cell of cells) {
    const row = acc.get(cell.engineId) ?? {
      b: EMPTY_SWARM_ROLE_BREAKDOWN,
      metered: 0,
      unmetered: 0,
    }
    const rc = roleCostOfCell(cell)
    if (rc === null) row.unmetered += 1
    else {
      row.b = addSwarmRoleBreakdown(row.b, rc.roleBreakdown)
      row.metered += 1
    }
    acc.set(cell.engineId, row)
  }
  return [...acc].map(([engineId, r]) => ({
    engineId,
    meteredCells: r.metered,
    unmeteredCells: r.unmetered,
    ...swarmRoleCostOf(r.b),
  }))
}

const pct = (x: number): string => `${(x * 100).toFixed(1)}%`

/** Scorecard appendix: coordinator vs worker spend, cached-input shares, and the coordinator's share of spend. */
export function formatRoleCostLines(rows: readonly ArenaRoleCostRow[]): string[] {
  const lines = ['role cost (coordinator vs worker; untagged = calls extending no conversation):']
  for (const r of rows) {
    const b = r.roleBreakdown
    const total = b.coordinatorUsd + b.workerUsd + b.untaggedUsd
    lines.push(
      `  ${r.engineId}: COORD_USD=${r.coordinatorSpendUsd.toFixed(4)} WORKER_USD=${r.workerSpendUsd.toFixed(4)} ` +
        `UNTAGGED_USD=${b.untaggedUsd.toFixed(4)} COORD_TAX=${total > 0 ? pct(b.coordinatorUsd / total) : '—'} ` +
        `COORD_CACHED=${pct(r.coordinatorCachedInputShare)} WORKER_CACHED=${pct(r.workerCachedInputShare)} ` +
        `metered=${r.meteredCells}/${r.meteredCells + r.unmeteredCells}`,
    )
  }
  return lines
}
