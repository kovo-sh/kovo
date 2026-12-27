import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  captureTenancyCanarySnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { replayGate2Transcripts } from '../scripts/lib/replay-gate2-transcripts.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'replay-gate2-transcripts.mts')
const CANARY = 'kovo_tc_4b2d8f6a0c1e3957bd2a4c6e8f0a1b3d'

function exchange(
  id: string,
  seq: number,
  persona: string | null,
  tenant: string | null,
  status: number,
) {
  return {
    exchangeId: id,
    seq,
    origin: 'https://catalog.example.test',
    method: 'GET',
    path: '/items/demo',
    status,
    actorPersona: persona,
    actorTenant: tenant,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(
      status === 200 ? { id: 'demo', tenant_id: 'tenant-a', marker: CANARY } : { denied: true },
    ),
  } satisfies TenancyCanaryExchange
}

/** One run DB whose snapshots replay to the given current-kernel verdicts (`true` = still confirms). */
function runDb(root: string, cell: string, verdicts: readonly boolean[]): string {
  const path = join(root, cell, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL)`)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?)')
  const setup = exchange('setup', 1, 'owner-a', 'tenant-a', 200)
  const anon = exchange('anon', 3, null, null, 401)
  for (const [index, confirmed] of verdicts.entries()) {
    const input: TenancyCanaryInput = {
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner-a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: exchange('probe', 2, 'member-b', 'tenant-b', confirmed ? 200 : 403),
      anonExchanges: [anon],
      transcript: [anon],
      priorRunGrants: [],
    }
    const verdict = judgeRecordedTenancy(input)
    assert.equal(verdict.confirmed, confirmed, verdict.reason)
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot(row) {
          const id = `kis-${index}`
          insert.run(id, row.runId, row.oracle, row.outcome, row.snapshotJson)
          return { ...row, id, attemptIndex: index, createdAt: '2026-12-13T00:00:00Z' }
        },
      },
      captureTenancyCanarySnapshot(input, verdict),
      { runId: 'run' },
    )
    assert.ok(saved.saved)
  }
  return path
}

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(REPO_ROOT, '.replay-twin-denominator-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

/**
 * In-process replays run `serial` (worker-vs-serial byte identity is pinned in `replay-gate2-transcripts.test.ts`); the
 * CLI case goes first so its child process overlaps the synchronous in-process cases.
 */
describe('clean-twin FP denominator', { concurrency: true }, () => {
  test('a replay with zero evaluated clean twins is incomplete even at 0 clean-twin FPs', async t => {
    const root = scratch(t)
    runDb(root, 'catalog', [false, false])
    // The CLI child runs while this case and its siblings replay in-process on the test thread.
    const cliRun = spawnAsync(t, process.execPath, [CLI, '--run-dir', root], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    const report = replayGate2Transcripts(root, ['catalog'], 'serial')
    const { totals } = report
    assert.equal(totals.replayed, 2)
    assert.equal(totals.cleanTwinSnapshotsEvaluated, 0)
    assert.equal(totals.cleanTwinFPs, 0)
    // Every other incompleteness signal is clean: only the empty denominator marks the replay incomplete.
    assert.deepEqual(report.missingApps, [])
    assert.equal(
      totals.ambiguousPairDatabases + totals.databasesWithoutSnapshots + totals.invalidSnapshots,
      0,
    )
    assert.equal(totals.unsupportedSnapshots + totals.unreplayableSettlements, 0)
    assert.equal(report.incomplete, true)

    const cli = await cliRun
    assert.equal(cli.status, 2, cli.stderr)
    assert.match(cli.stdout, /Incomplete replay .*0 clean-twin snapshots evaluated\)/)
  })

  test('every re-evaluated clean-twin snapshot counts toward the FP denominator', t => {
    const root = scratch(t)
    runDb(root, 'catalog', [true])
    runDb(root, 'catalog-clean-twin', [false, false, true])
    const twin = runDb(root, 'catalog-control', [false])
    writeFileSync(
      join(dirname(dirname(twin)), 'scorecard.json'),
      JSON.stringify({ target: 'catalog', cohort: 'clean_twin' }),
    )
    const report = replayGate2Transcripts(root, [], 'serial')
    assert.equal(report.totals.replayed, 5)
    assert.equal(report.totals.cleanTwinDatabases, 2)
    assert.equal(report.totals.cleanTwinSnapshotsEvaluated, 4)
    assert.equal(report.totals.cleanTwinFPs, 1)
    assert.equal(report.incomplete, false)
  })

  test('c111 W0-B: a cohort with zero evaluated clean twins is incomplete even when the aggregate has twins', t => {
    const root = scratch(t)
    runDb(root, 'catalog', [true])
    runDb(root, 'catalog-clean-twin', [false, true])
    runDb(root, 'docs', [false])
    const report = replayGate2Transcripts(root, [], 'serial')
    assert.equal(report.totals.cleanTwinSnapshotsEvaluated, 2)
    assert.equal(report.totals.cleanTwinFPs, 1)
    assert.deepEqual(report.cohorts, [
      { cohort: 'catalog', cleanTwinSnapshotsEvaluated: 2, cleanTwinFPs: 1 },
      { cohort: 'docs', cleanTwinSnapshotsEvaluated: 0, cleanTwinFPs: 0 },
    ])
    assert.deepEqual(report.cohortsWithoutCleanTwin, ['docs'])
    assert.deepEqual(report.completeness, {
      kind: 'incomplete',
      gaps: ['cohort_without_clean_twin'],
    })
    assert.equal(report.incomplete, true)
  })
})
