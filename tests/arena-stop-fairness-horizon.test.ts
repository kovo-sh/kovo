/**
 * Arena stop / fairness horizon contract (Council #52 Moves 1, 5 & 6):
 *   1. a stopped cell awaits the engine's own unwind (its `finally`) inside the registered physical flush grace
 *      (`SWARM_DRAIN_FLUSH_GRACE_MS`) before reading host counters, and hard-returns only once the grace expires;
 *   2. the multi-origin FS sentinel map is loaded ONCE at `arena-race` startup (env consumed, malformed maps fail the
 *      race before any cell) and each cell resolves its own origin's mount from it;
 *   3. fairness fails closed: the authoritative `coding_swarm.stop.<reason>` is never overridden by `root.stop.*`,
 *      missing white-box frontier metadata is `unknown` convergence, a full-horizon cell is never an early stop, and
 *      unreadable persisted findings fail a stopped cell closed.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type { LiveCellCounters } from '../src/server/app/run-cell.ts'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type { KovoEngineResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  resolveRunWallClockBudget,
} from '../src/server/run-safety-budgets.ts'
import {
  LAB_FS_SENTINEL_MAP_ENV,
  loadLabFsSentinelMap,
  writeLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  coverageConverged,
  coverageConvergence,
  isPrematureNonBudgetStop,
  stopReasonFromCounters,
  verifyHostCoverageSummary,
  type CellStopAccounting,
  type HostCoverageSummary,
} from '../scripts/lib/arena-fairness.ts'
import {
  createArenaRaceStop,
  raceCellStop,
  type ArenaStopRuntime,
} from '../scripts/lib/arena-graceful-stop.ts'
import { arenaCellFsSentinel, arenaCellHorizonMs } from '../scripts/lib/arena-race-cell.ts'

const ROOT = resolve(import.meta.dirname, '..')
const target = 'http://127.0.0.1:1'
const step = { engineId: 'coding-swarm-coordinator', target }
const offline = async (): Promise<never> => {
  throw new Error('Unexpected network request')
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-arena-stop-fairness-'))
  roots.push(d)
  return d
}

const measured = (confirmedPersisted: number): LiveCellCounters['metrics'] => ({
  kind: 'measured',
  probesSent: 1,
  confirmedPersisted,
  costUsd: 0,
  tokens: 0,
  elapsedMs: 1000,
  terminationReason: 'completed',
})

function stopRuntime(
  counters: Record<string, number>,
  metrics: LiveCellCounters['metrics'],
): ArenaStopRuntime {
  return {
    allowedOrigins: [target],
    broker: { send: offline, factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      prove: offline,
      listOracles: () => [],
      runProofScript: offline,
      runExploreScript: offline,
    },
    counters: () => ({ ...counters }),
    runMetrics: () => metrics,
    telemetry: { spendUsd: () => 0.2, elapsedSec: () => 3 },
  }
}

describe('raceCellStop: registered flush grace', () => {
  it('awaits the engine finally flush before reading host counters (stop reason + workers persist)', async t => {
    const counters: Record<string, number> = {}
    const proc = new EventEmitter()
    const race = createArenaRaceStop(proc)
    t.after(() => race.dispose())
    const cell = race.cell(stopRuntime(counters, measured(1)), step)
    t.after(() => cell.dispose())
    const engine = Promise.withResolvers<KovoEngineResult>()
    // The engine's `finally` flushes its attested stop + worker accounting AFTER the abort, then unwinds.
    cell.engineStop.signal.addEventListener('abort', () =>
      setTimeout(() => {
        counters['coding_swarm.stop.aborted'] = 1
        counters['coding_swarm.workers_spawned'] = 3
        counters['llm.calls'] = 7
        counters['kernel.rejected.negative_control'] = 2
        engine.reject(new Error('aborted'))
      }, 25),
    )
    const started = Date.now()
    const stopped = cell.run(engine.promise)
    proc.emit('SIGTERM')
    const result = await stopped
    assert.ok(Date.now() - started < SWARM_DRAIN_FLUSH_GRACE_MS, 'settled inside the grace')
    assert.equal(result.turnsUsed, 7, 'counters were read after the engine flushed them')
    const host = cell.hostStop(counters, 4)
    assert.equal(host.stopReason, 'signal')
    assert.deepEqual(host.topRejectedAttempts, [{ reasonCode: 'negative_control', count: 2 }])
  })

  it('hard-returns the partial result once the flush grace expires on a wedged engine', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const wedged = Promise.withResolvers<string>()
    t.after(() => wedged.resolve('late'))
    let settled = false
    const stopped = raceCellStop(
      wedged.promise,
      AbortSignal.abort('signal'),
      'wedged',
      () => 'partial',
    )
    void stopped.then(() => (settled = true))
    t.mock.timers.tick(SWARM_DRAIN_FLUSH_GRACE_MS - 1)
    await new Promise(res => setImmediate(res))
    assert.equal(settled, false, 'still inside the grace: the stop waits for the engine unwind')
    t.mock.timers.tick(1)
    assert.equal(await stopped, 'partial')
  })

  it('unreadable persisted findings fail the stopped cell closed (never a clean partial)', async t => {
    const proc = new EventEmitter()
    const race = createArenaRaceStop(proc)
    t.after(() => race.dispose())
    const unavailable = { kind: 'unavailable', reason: 'findings table unreadable' } as const
    const cell = race.cell(stopRuntime({}, unavailable), step)
    t.after(() => cell.dispose())
    const engine = Promise.withResolvers<KovoEngineResult>()
    cell.engineStop.signal.addEventListener('abort', () => engine.reject(new Error('aborted')))
    const stopped = cell.run(engine.promise)
    proc.emit('SIGTERM')
    await assert.rejects(stopped, /confirmed findings unknown \(findings table unreadable\)/)
  })
})

describe('arena cell horizon: one real clock', () => {
  it('binds --timeout-sec as the cell horizon instead of the 4h hard ceiling', () => {
    const cell = { budgetUsd: 4, repoDir: null }
    assert.equal(arenaCellHorizonMs({ cellTimeoutMs: () => 1_200_000 }, cell), 1_200_000)
    assert.equal(
      arenaCellHorizonMs({ cellTimeoutMs: () => 5 * 3_600_000 }, cell),
      RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS.maxDurationMs,
      'clamped to the registered hard ceiling',
    )
  })

  it('an unarmed cell resolves the registered run wall-clock budget', () => {
    const cell = { budgetUsd: 4, repoDir: '/repo' }
    const expected = resolveRunWallClockBudget({ budgetUsd: 4, approvedHosts: 1, mountedRepos: 1 })
    assert.equal(arenaCellHorizonMs({ cellTimeoutMs: () => null }, cell), expected.ms)
  })
})

/** A minted lab sentinel + its 0600 descriptor bound to `origin`. */
function sentinelDescriptor(origin: string): string {
  const dir = tempDir()
  const mount = mintLabFsSentinel({ baseDir: dir })
  roots.push(mount.hostDir)
  const path = join(dir, 'descriptor.json')
  writeLabFsSentinelDescriptor(path, mount, origin)
  return path
}

describe('multi-origin FS sentinel map', () => {
  it('loads once (env consumed) and resolves each cell origin to its own mount', () => {
    const a = 'http://127.0.0.1:4101'
    const env: NodeJS.ProcessEnv = {
      [LAB_FS_SENTINEL_MAP_ENV]: JSON.stringify({ [a]: sentinelDescriptor(a) }),
    }
    const map = loadLabFsSentinelMap(env)
    assert.equal(LAB_FS_SENTINEL_MAP_ENV in env, false, 'the map env is deleted at load')
    assert.equal(arenaCellFsSentinel(map, `${a}/app/`).kind, 'mounted_lab')
    assert.deepEqual(arenaCellFsSentinel(map, 'http://127.0.0.1:4102'), {
      kind: 'unavailable',
      reason: 'arena_target_lab_fs_sentinel_origin_unmounted',
    })
  })

  it('real arena-race process: a malformed map fails the race at startup before any cell', async t => {
    const server = createServer((_req, res) => res.end('ok'))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const badPath = join(tempDir(), 'bad-descriptor.json')
    writeFileSync(badPath, '{}\n', { mode: 0o600 })
    const run = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts', 'arena-race.ts'),
        ...['--engines', 'solo', '--apps', 'app1', '--target-urls', `app1=${url}`],
        ...['--no-llm', '--skip-smoke', '--local'],
      ],
      {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 30_000,
        env: { ...process.env, [LAB_FS_SENTINEL_MAP_ENV]: JSON.stringify({ [url]: badPath }) },
      },
    )
    assert.equal(run.status, 1, run.stderr)
    assert.match(run.stderr, /arena-race: FS sentinel descriptor/)
    assert.doesNotMatch(
      run.stderr,
      /fs-sentinel-origins=|run-dir=/,
      'failed before the run dir / any cell',
    )
  })
})

const whiteBox = (over: Partial<HostCoverageSummary> = {}): HostCoverageSummary => ({
  mode: 'white_box',
  tier0Total: 2,
  tier0Open: 0,
  openAtStop: 0,
  uninspectedCriticalFrontier: 0,
  ...over,
})

const cellStop = (over: Partial<CellStopAccounting>): CellStopAccounting => ({
  engineId: 'coding-swarm-coordinator',
  target: 'app',
  stopReason: 'finished',
  spendUsd: 0.5,
  budgetUsd: 4,
  confirmedCount: 0,
  ...over,
})

describe('fail-closed scoped stop + coverage fairness', () => {
  it('nested root.stop.deadline never overrides the authoritative coding_swarm.stop.finished', () => {
    const reason = stopReasonFromCounters({
      'coding_swarm.stop.finished': 1,
      'root.stop.deadline': 1,
    })
    assert.equal(reason, 'finished')
    assert.equal(isPrematureNonBudgetStop(cellStop({ stopReason: reason })), true)
  })

  it('missing uninspectedCriticalFrontier is unknown convergence, never converged', () => {
    const { uninspectedCriticalFrontier: _dropped, ...rest } = whiteBox()
    const missing: HostCoverageSummary = rest
    assert.equal(coverageConvergence(missing), 'unknown')
    assert.equal(coverageConverged(missing), false)
    const cell = cellStop({ stopReason: 'coverage_converged', coverageSummary: missing })
    assert.equal(verifyHostCoverageSummary(cell), 'premature')
    assert.equal(coverageConvergence(whiteBox()), 'converged')
    assert.equal(coverageConvergence(whiteBox({ uninspectedCriticalFrontier: 1 })), 'open')
  })

  it('a cell that ran its full wall-clock horizon is not a premature early stop', () => {
    const full = cellStop({ elapsedSec: 1200, cellHorizonSec: 1200 })
    assert.equal(isPrematureNonBudgetStop(full), false)
    assert.equal(isPrematureNonBudgetStop(cellStop({ stopReason: 'deadline' })), false)
    assert.equal(
      isPrematureNonBudgetStop(cellStop({ elapsedSec: 600, cellHorizonSec: 1200 })),
      true,
    )
    assert.equal(isPrematureNonBudgetStop(cellStop({ elapsedSec: 1200 })), true, 'unknown horizon')
  })
})
