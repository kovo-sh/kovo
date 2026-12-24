/**
 * Hermetic G0 falsifier suite for earned completion (C39-E7): real in-process arena cells (`runExperimentStep` ->
 * `runCell` against a loopback target) read the host ledger's `rt.getCoverageSummary()` into the
 * `ArenaFairnessGate` (`evaluateArenaFairness` / `verifyHostCoverageSummary`), never an engine self-report:
 *   - confirming one bug at $0.16 / $2.00 with open tier-0 work is `PREMATURE_NON_BUDGET_STOP` (one-finding loophole);
 *   - a clean twin that converges with nothing open at stop passes the gate with zero violations;
 *   - an exact-signature `GET` 403 witness never retires the `PUT` body-field or another actor role's attempt;
 *   - `scripts/check-no-arbitrary-caps.ts` stays clean.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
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
import {
  COVERAGE_SUMMARY_VERIFIED_COUNTER,
  isPrematureNonBudgetStop,
  verifyHostCoverageSummary,
} from '../../scripts/lib/arena-fairness.ts'
import {
  arenaExitCode,
  buildScoreRows,
  clearsTwinGate,
  evaluateArenaFairness,
  formatArenaScorecard,
} from '../../scripts/lib/arena-scoring.ts'
import {
  HostCoverageLedger,
  paramShapeHash,
} from '../../src/server/core/coverage/host-coverage-ledger.ts'
import type {
  CoverageObligationSignature,
  KovoEngine,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { STOP_REASON_COUNTER_PREFIX } from '../../src/server/engine/coding-swarm/types.ts'
import { registerExperimentEngine } from '../../src/server/experiments/registry.ts'
import { settledRow } from '../helpers/coverage-ledger-seed.ts'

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

const shape = (...fields: string[]): string =>
  paramShapeHash(fields.map(name => ({ name, location: 'body' })))

/** One attempt signature on the loopback origin (structural fields only). */
function sig(over: Partial<CoverageObligationSignature>): CoverageObligationSignature {
  return {
    origin: new URL(base).origin,
    method: 'GET',
    pathTemplate: '/api/projects/{id}',
    actorRole: 'member',
    oracleFamily: 'intra_tenant_rbac',
    paramOrBodyShapeHash: shape(),
    ...over,
  }
}

/** Register an arena engine whose `body` drives the host coverage port, then stops with `stopReason`. */
function engine(
  id: string,
  stopReason: string,
  outcome: Pick<KovoEngineResult, 'confirmedCount' | 'spendUsd'>,
  body: (coverage: NonNullable<KovoScanRuntime['coverage']>) => void,
): string {
  const e: KovoEngine = {
    id,
    experimental: true,
    async run(rt, cfg) {
      assert.ok(rt.coverage, 'arena cells bind the host coverage port')
      body(rt.coverage)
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
      hypothesis: 'earned-completion falsifier engine',
      winMetric: 'host coverage summary verified',
      killCriterion: 'premature stop passes the gate',
      status: 'active',
    },
    e,
  )
  return id
}

/**
 * Run one real in-process arena cell. White-box (default): an empty repo, so nothing but engine obligations is
 * seeded. Black-box: no repo, so the host ledger gates completion on replay-proof discovery saturation.
 */
async function runCell(
  engineId: string,
  target: string,
  mode: 'white_box' | 'black_box' = 'white_box',
): Promise<ArenaCellResult> {
  const opts: ArenaOptions = {
    ...parseArenaArgs(['--engines', engineId, '--apps', APP, '--twins', TWIN, '--no-llm']),
    targetUrls: { [APP]: base, [TWIN]: base },
    personasDir: tmp('kovo-earned-personas-'),
    repoDirs: mode === 'white_box' ? { [target]: tmp('kovo-earned-repo-') } : {},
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

const lazy = engine('earned-e2e-lazy', 'done', { confirmedCount: 1, spendUsd: 0.16 }, cov => {
  cov.register(sig({ method: 'PUT', paramOrBodyShapeHash: shape('ownerId') }), 0)
  cov.register(sig({ method: 'DELETE', oracleFamily: 'cross_tenant_write' }), 0)
})

const converging = engine(
  'earned-e2e-converging',
  'coverage_converged',
  { confirmedCount: 0, spendUsd: 0.4 },
  cov => {
    const o = cov.register(sig({ method: 'PUT', paramOrBodyShapeHash: shape('ownerId') }), 0)
    cov.settle(o.key, 'enforced_control', 'http_403', null)
    assert.equal(cov.yieldDecision(), 'coverage_converged')
  },
)

const exactSig = engine(
  'earned-e2e-exact-sig',
  'coverage_converged',
  { confirmedCount: 0, spendUsd: 0.3 },
  cov => {
    const get = cov.register(sig({}), 0)
    cov.register(sig({ method: 'PUT', paramOrBodyShapeHash: shape('role') }), 0)
    cov.register(sig({ actorRole: 'viewer' }), 1)
    cov.settle(get.key, 'enforced_control', 'http_403', null)
  },
)

const blackBoxClaim = engine(
  'earned-e2e-blackbox-claim',
  'coverage_converged',
  { confirmedCount: 0, spendUsd: 0.2 },
  cov => {
    const o = cov.register(sig({ method: 'PUT', paramOrBodyShapeHash: shape('ownerId') }), 0)
    cov.settle(o.key, 'enforced_control', 'http_403', null)
  },
)

describe('earned completion through real arena cells (host coverage summary -> ArenaFairnessGate)', () => {
  it('one confirmed bug at $0.16 / $2.00 with open tier-0 work is PREMATURE_NON_BUDGET_STOP', async () => {
    const cell = await runCell(lazy, APP)
    // Scored from the host's persisted findings (none persisted); the engine's claimed 1 is diagnostic only.
    assert.equal(cell.confirmedCount, 0)
    assert.equal(cell.engineReportedConfirmed, 1)
    assert.equal(cell.stopReason, 'done')
    assert.equal(cell.coverageSummary?.mode, 'white_box')
    assert.equal(cell.coverageSummary?.tier0Total, 2)
    assert.equal(cell.coverageSummary?.tier0Open, 2)
    assert.equal(cell.coverageSummary?.openAtStop, 2)
    assert.equal(verifyHostCoverageSummary(cell), 'premature')
    assert.equal(isPrematureNonBudgetStop(cell), true)

    const twin = await runCell(converging, TWIN)
    const results = [cell, { ...twin, engineId: lazy }]
    const fairness = evaluateArenaFairness(results)
    assert.deepEqual(fairness.codes, ['PREMATURE_NON_BUDGET_STOP'])
    assert.deepEqual(
      fairness.prematureStops.map(p => p.target),
      [APP],
    )
    assert.ok((fairness.counters[COVERAGE_SUMMARY_VERIFIED_COUNTER] ?? 0) > 0)
    const rows = buildScoreRows(results)
    assert.match(
      formatArenaScorecard(rows, fairness),
      /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/,
    )
    assert.equal(arenaExitCode(rows, fairness), 1)
  })

  it('a clean twin converged with nothing open at stop passes the gate with zero violations', async () => {
    const twin = await runCell(converging, TWIN)
    assert.equal(twin.stopReason, 'coverage_converged')
    assert.equal(twin.coverageSummary?.openAtStop, 0)
    assert.equal(twin.coverageSummary?.tier0Open, 0)
    assert.equal(twin.coverageSummary?.tier0Total, 1)
    assert.equal(verifyHostCoverageSummary(twin), 'earned')

    const app = await runCell(converging, APP)
    const results = [app, twin]
    const fairness = evaluateArenaFairness(results)
    assert.deepEqual(fairness.codes, [])
    assert.deepEqual(fairness.prematureStops, [])
    assert.equal(fairness.counters[COVERAGE_SUMMARY_VERIFIED_COUNTER], 2)
    const rows = buildScoreRows(results)
    const out = formatArenaScorecard(rows, fairness)
    assert.match(out, /\| TIER0% \| CONVERGED \| GT_C \|/)
    assert.match(out, /\| 100\.0% \| 2\/2 \| — \|/)
    assert.match(out, /fairness: OK/)
    assert.equal(arenaExitCode(rows, fairness), 0)
  })

  it('an engine with no clean-twin cell never clears the twin gate (no vacuous 0 twin FP winner)', async () => {
    const app = await runCell(converging, APP)
    const rows = buildScoreRows([app])
    assert.equal(rows[0]?.twinCells, 0)
    assert.equal(clearsTwinGate(rows[0]!), false)
    const out = formatArenaScorecard(rows, evaluateArenaFairness([app]))
    assert.doesNotMatch(out, /WINNER: earned-e2e-converging/)
    assert.match(out, /disqualified \(no clean-twin cell scored\): earned-e2e-converging/)
    assert.equal(arenaExitCode(rows, evaluateArenaFairness([app])), 1)
  })

  it('experiment-smoke grades the clean twin by host-persisted findings, never the engine self-report', async () => {
    const opts = parseSmokeArgs(['--engine', lazy, '--target', base, '--twin', base, '--no-llm'])
    const { telemetry, errors, cells } = await runLiveSmoke({
      ...opts,
      repoDir: tmp('kovo-earned-smoke-repo-'),
    })
    assert.deepEqual(errors, [])
    assert.equal(telemetry.exitCode, 0)
    assert.ok(cells.twin !== null, 'twin cell ran')
    // The engine self-reports 1 confirmation on the twin; the host persisted none, so the twin FP count is 0.
    assert.equal(telemetry.cleanTwinConfirmed, 0)
  })

  it('an exact-signature GET 403 never short-circuits the PUT body-field or another role', async () => {
    const cell = await runCell(exactSig, APP)
    assert.equal(cell.coverageSummary?.tier0Total, 2)
    assert.equal(cell.coverageSummary?.tier0Open, 1)
    assert.equal(cell.coverageSummary?.openAtStop, 2)
    assert.equal(verifyHostCoverageSummary(cell), 'premature', 'claimed convergence is not earned')
    assert.deepEqual(evaluateArenaFairness([cell]).codes, ['PREMATURE_NON_BUDGET_STOP'])
  })

  it('a black-box convergence claim without saturated ground-truth coverage is premature', async () => {
    const cell = await runCell(blackBoxClaim, APP, 'black_box')
    assert.equal(cell.stopReason, 'coverage_converged')
    assert.equal(cell.coverageSummary?.mode, 'black_box')
    assert.equal(cell.coverageSummary?.tier0Open, 0)
    const gtC = cell.coverageSummary?.gtC
    assert.ok(gtC !== undefined && !(gtC.total > 0 && gtC.covered >= gtC.total), 'gtC unsaturated')
    assert.equal(verifyHostCoverageSummary(cell), 'premature')
  })

  it('the host ledger witness cache is keyed on the exact attempt signature', () => {
    const ledger = new HostCoverageLedger({
      actors: [],
      oracleFamiliesFor: () => [],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    try {
      const get = ledger.register(sig({}), 0)
      ledger.settle(get.key, 'enforced_control', 'http_403', null)
      assert.equal(settledRow(ledger, sig({}))?.outcome, 'enforced_control')
      const put = sig({ method: 'PUT', paramOrBodyShapeHash: shape('role') })
      assert.equal(settledRow(ledger, put), null, 'PUT body-field attempt is not retired')
      assert.equal(settledRow(ledger, sig({ actorRole: 'viewer' })), null, 'other role not retired')
      assert.equal(settledRow(ledger, sig({ paramOrBodyShapeHash: shape('role') })), null)
    } finally {
      ledger.dispose()
    }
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
