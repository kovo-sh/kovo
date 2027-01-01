/**
 * Hermetic G0 falsifier suite for early stops (C39-E7): real in-process arena cells (`runExperimentStep` -> `runCell`
 * against a loopback target) report the host's raw surface counts beside an attested stop, never an engine self-report:
 *   - stopping at $0.16 / $2.00 is `PREMATURE_NON_BUDGET_STOP`, whatever the engine claims to have confirmed or covered;
 *   - a budget stop passes the gate, and `UNSENT/OPS` renders the ledger's counts;
 *   - `scripts/check-no-arbitrary-caps.ts` stays clean.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  parseArenaArgs,
  runExperimentStep,
  type ArenaCellResult,
  type ArenaOptions,
} from '../../scripts/arena-race.ts'
import { parseSmokeArgs, runLiveSmoke } from '../../scripts/experiment-smoke.ts'
import { isPrematureNonBudgetStop } from '../../scripts/lib/arena-fairness.ts'
import {
  arenaExitCode,
  buildScoreRows,
  clearsTwinGate,
  evaluateArenaFairness,
  formatArenaScorecard,
} from '../../scripts/lib/arena-scoring.ts'
import type { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import type { KovoEngine, KovoEngineResult } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { STOP_REASON_COUNTER_PREFIX } from '../../src/server/engine/coding-swarm/types.ts'
import { registerExperimentEngine } from '../../src/server/experiments/registry.ts'
import { SOURCE_REPO_DIR } from '../helpers/source-repo.ts'

const ROOT = resolve(fileURLToPath(import.meta.url), '../../..')
const BUDGET_USD = 2
const APP = 'earned-app'
const TWIN = 'earned-app-clean'

const dirs: string[] = []
const tmp = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

let server: Server
let base = ''
const priorEnv = {
  KOVO_ALLOW_LOCAL_LAB: process.env.KOVO_ALLOW_LOCAL_LAB,
  KOVO_WARM_FARM_META_DIR: process.env.KOVO_WARM_FARM_META_DIR,
}

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  delete process.env.KOVO_WARM_FARM_META_DIR
  server = createServer((_req, res) => {
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found')
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  server.closeAllConnections()
  await new Promise<void>(done => server.close(() => done()))
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  for (const [k, v] of Object.entries(priorEnv)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
})

const discover = (ledger: RunSurfaceLedger, path: string): void =>
  void ledger.recordDiscovery({ source: 'declared_spec', origin: base, method: 'GET', path })
const answer = (ledger: RunSurfaceLedger, path: string): void =>
  void ledger.recordExchange({
    origin: base,
    method: 'GET',
    path,
    exchangeId: `ex-${path}`,
    universe: { kind: 'canonical' },
    persona: 'member',
    authenticated: true,
    status: 403,
    locationTemplate: null,
    credentialBearing: { kind: 'none' } as const,
    wireObservedServedIdParams: [],
    attestedOwners: [],
    workerId: 'w1',
    roundId: 'r1',
    liveExemplar: null,
  })

/** Register an arena engine whose `body` records on the run's surface ledger, then stops with `stopReason`. */
function engine(
  id: string,
  stopReason: string,
  outcome: Pick<KovoEngineResult, 'confirmedCount' | 'spendUsd'>,
  body: (ledger: RunSurfaceLedger) => void,
): string {
  const e: KovoEngine = {
    id,
    experimental: true,
    async run(rt, cfg) {
      body(rt.surfaceLedger)
      // The arena's one authoritative engine-stop contract (`coding_swarm.stop.<reason>`).
      rt.telemetry.recordCounter(`${STOP_REASON_COUNTER_PREFIX}${stopReason}`)
      return {
        engineId: id,
        target: cfg.target,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: Object.fromEntries(
          outcome.confirmedCount > 0 ? [['intra_tenant_rbac', outcome.confirmedCount]] : [],
        ),
        distinct2xxOps: 1,
        twoXxRate: 0.5,
        turnsUsed: 2,
        elapsedSec: 1,
        ...outcome,
      }
    },
  }
  registerExperimentEngine(
    {
      id,
      owner: 'arena-team',
      createdAt: '2026-12-08T00:00:00Z',
      hypothesis: 'early-stop falsifier engine',
      winMetric: 'host surface counts reported',
      killCriterion: 'premature stop passes the gate',
      status: 'active',
    },
    e,
  )
  return id
}

/**
 * Run one real in-process arena cell. Its repo declares no route, so only the engine records operations.
 */
async function runCell(engineId: string, target: string): Promise<ArenaCellResult> {
  const repos = [APP, TWIN].map(name => {
    const dir = tmp('kovo-earned-repo-') // a twin may not share its app's checkout
    cpSync(SOURCE_REPO_DIR, dir, { recursive: true })
    return `${name}=${dir}`
  })
  const opts: ArenaOptions = {
    ...parseArenaArgs([
      ...['--engines', engineId, '--apps', APP, '--twins', TWIN, '--no-llm'],
      ...['--repo-dirs', repos.join(',')],
    ]),
    targetUrls: { [APP]: base, [TWIN]: base },
    personasDir: tmp('kovo-earned-personas-'),
  }
  const step = {
    engineId,
    target,
    role: target === TWIN ? ('twin' as const) : ('app' as const),
    placement: { kind: 'local' as const },
    budgetUsd: BUDGET_USD,
    benchCmd: null,
  }
  return runExperimentStep(step, opts)
}

const lazy = engine('earned-e2e-lazy', 'done', { confirmedCount: 1, spendUsd: 0.16 }, ledger => {
  discover(ledger, '/api/projects/{id}')
  discover(ledger, '/api/orders')
  answer(ledger, '/api/orders')
})

const covered = engine(
  'earned-e2e-covered',
  'done',
  { confirmedCount: 0, spendUsd: 0.4 },
  ledger => {
    discover(ledger, '/api/orders')
    answer(ledger, '/api/orders')
  },
)

const spent = engine(
  'earned-e2e-spent',
  'usd_budget',
  { confirmedCount: 0, spendUsd: BUDGET_USD },
  ledger => discover(ledger, '/api/orders'),
)

describe('early stops through real arena cells (host surface counts beside ArenaFairnessGate)', () => {
  it('one claimed bug at $0.16 / $2.00 is PREMATURE_NON_BUDGET_STOP', async () => {
    const cell = await runCell(lazy, APP)
    // Scored from the host's persisted findings (none persisted); the engine's claimed 1 is diagnostic only.
    assert.equal(cell.confirmedCount, 0)
    assert.equal(cell.engineReportedConfirmed, 1)
    assert.equal(cell.stopReason, 'done')
    assert.deepEqual(cell.surface, { operations: 2, unsentOperations: 1 })
    assert.equal(isPrematureNonBudgetStop(cell), true)

    const twin = await runCell(spent, TWIN)
    const results = [cell, { ...twin, engineId: lazy }]
    const fairness = evaluateArenaFairness(results)
    assert.deepEqual(fairness.codes, ['PREMATURE_NON_BUDGET_STOP'])
    assert.deepEqual(
      fairness.prematureStops.map(p => p.target),
      [APP],
    )
    const rows = buildScoreRows(results)
    assert.match(
      formatArenaScorecard(rows, fairness),
      /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/,
    )
    assert.equal(arenaExitCode(rows, fairness), 1)
  })

  it('a fully sent surface earns no early stop: undiscovered work is never read as absent', async () => {
    const cell = await runCell(covered, APP)
    assert.deepEqual(cell.surface, { operations: 1, unsentOperations: 0 })
    assert.deepEqual(evaluateArenaFairness([cell]).codes, ['PREMATURE_NON_BUDGET_STOP'])
  })

  it('a budget stop passes the gate, and the scorecard renders the raw counts', async () => {
    const results = [await runCell(spent, APP), await runCell(spent, TWIN)]
    const fairness = evaluateArenaFairness(results)
    assert.deepEqual(fairness.codes, [])
    assert.deepEqual(fairness.prematureStops, [])
    const rows = buildScoreRows(results)
    const out = formatArenaScorecard(rows, fairness)
    assert.match(out, /\| UNSENT\/OPS \|/)
    assert.match(out, /\| 2\/2 \|/)
    assert.match(out, /fairness: OK/)
    assert.equal(arenaExitCode(rows, fairness), 0)
  })

  it('an engine with no clean-twin cell never clears the twin gate (no vacuous 0 twin FP winner)', async () => {
    const app = await runCell(spent, APP)
    const rows = buildScoreRows([app])
    assert.equal(rows[0]?.twinCells, 0)
    assert.equal(clearsTwinGate(rows[0]!), false)
    const out = formatArenaScorecard(rows, evaluateArenaFairness([app]))
    assert.doesNotMatch(out, /WINNER: earned-e2e-spent/)
    assert.match(out, /disqualified \(no clean-twin cell scored\): earned-e2e-spent/)
    assert.equal(arenaExitCode(rows, evaluateArenaFairness([app])), 1)
  })

  it('experiment-smoke grades the clean twin by host-persisted findings, never the engine self-report', async () => {
    const opts = parseSmokeArgs([
      ...['--engine', lazy, '--target', base, '--twin', base, '--no-llm'],
      ...['--repo-dir', SOURCE_REPO_DIR],
    ])
    const { telemetry, errors, cells } = await runLiveSmoke(opts)
    assert.deepEqual(errors, [])
    assert.equal(telemetry.exitCode, 0)
    assert.ok(cells.twin !== null, 'twin cell ran')
    // The engine self-reports 1 confirmation on the twin; the host persisted none, so the twin FP count is 0.
    assert.equal(telemetry.cleanTwinConfirmed, 0)
  })
})

describe('arbitrary-cap ratchet', () => {
  it('scripts/check-no-arbitrary-caps.ts passes with zero violations', () => {
    const run = spawnSync(process.execPath, ['scripts/check-no-arbitrary-caps.ts', '--json'], {
      cwd: ROOT,
      encoding: 'utf8',
    })
    assert.equal(run.status, 0, run.stderr)
    const report = JSON.parse(run.stdout) as { ok: boolean; violations: unknown[] }
    assert.equal(report.ok, true)
    assert.deepEqual(report.violations, [])
  })
})
