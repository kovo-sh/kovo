import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { PROOF_GT_REPLAY_EXITS } from '../scripts/lib/proof-gt-replay-exits.mts'
import { replayGate2Transcripts } from '../scripts/lib/replay-gate2-transcripts.mts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { cassette, MEMBER_FP, OWNER_FP } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'replay-gate2-transcripts.mts')
const FLIPS = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const PROOF_GT = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')
/** One run DB whose snapshots replay to the given current-kernel verdicts (`true` = still confirms). */
function runDb(root: string, cell: string, verdicts: readonly boolean[]): string {
  const path = join(root, cell, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL)`)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)')
  for (const [index, confirmed] of verdicts.entries()) {
    const input = anonymousItemRead('probe', confirmed)
    const verdict = judgeRecordedTenancy(input)
    assert.equal(verdict.confirmed, confirmed, verdict.reason)
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot(row) {
          const id = `kis-${index}`
          insert.run(id, row.runId, index, row.oracle, row.outcome, row.snapshotJson)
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

/** Why the clean twin of a `proof-gt-replay --json` report was not confirmed. */
function twinReasonOf(path: string): string | null {
  const { cases } = JSON.parse(readFileSync(path, 'utf8')) as {
    cases: { isDecoy: boolean; rejectReason: string | null }[]
  }
  return cases.find(c => c.isDecoy)!.rejectReason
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

  test('check-kis-flips reads the same denominator: a cohort without an evaluated twin is no complete replay', async t => {
    const root = scratch(t)
    runDb(root, 'catalog', [true])
    runDb(root, 'catalog-clean-twin', [false, false])
    const flips = (...flags: readonly string[]) =>
      spawnAsync(t, process.execPath, [FLIPS, '--runs-dir', root, '--json', ...flags], {
        cwd: REPO_ROOT,
        signal: t.signal,
      })
    const paired = await flips('--require-complete', '--fail-on-fp')
    assert.equal(paired.status, 0, paired.stderr)
    assert.equal(JSON.parse(paired.stdout).totals.cleanTwinSnapshotsEvaluated, 2)
    runDb(root, 'docs', [false])
    const [strict, open] = await Promise.all([
      flips('--require-complete', '--fail-on-fp'),
      flips('--fail-on-fp'),
    ])
    assert.deepEqual([strict.status, open.status], [2, 0], strict.stderr + open.stderr)
    const report = JSON.parse(strict.stdout)
    assert.deepEqual([report.outcome, report.gaps], ['incomplete', ['cohort_without_clean_twin']])
    assert.deepEqual(report.cohorts, [
      { cohort: 'catalog', cleanTwinSnapshotsEvaluated: 2, cleanTwinFPs: 0 },
      { cohort: 'docs', cleanTwinSnapshotsEvaluated: 0, cleanTwinFPs: 0 },
    ])
  })

  test('proof-gt-replay keeps its exits: a twin with no kernel input is never an explicit rejection', async t => {
    assert.deepEqual(
      PROOF_GT_REPLAY_EXITS.codes.map(code => [code, PROOF_GT_REPLAY_EXITS.read(code)]),
      [
        [0, 'pass'],
        [1, 'fail'],
        [2, 'kernel_threw'],
      ],
    )
    assert.deepEqual(
      [...PROOF_GT_REPLAY_EXITS.faults],
      [
        [64, 'usage'],
        [75, 'host'],
      ],
    )
    const root = scratch(t)
    const twin = cassette('twin', true, MEMBER_FP)
    const { facts, claims } = twin.snapshot
    const round = {
      ...{ oracle: 'tenancy_canary', reasonCode: 'causal_write_unarmed', reason: 'unarmed' },
      ...{ missingFact: null, facts, claims, canaries: [] },
    }
    const torn = { ...twin.snapshot, outcome: 'confirmed' } as KernelInputSnapshotV1
    const cases = [
      ['rejected', twin.snapshot, 0],
      ['host-gap', captureHostGapSnapshot(round), 1],
      ['capsule-lost', captureKernelCapsuleLostSnapshot(round), 1],
      ['torn', torn, 75],
    ] as const
    const runs = await Promise.all(
      cases.map(async ([name, snapshot]) => {
        const bundle = join(root, `${name}.jsonl`)
        const json = join(root, `${name}-report.json`)
        const rows = [cassette('vuln', false, OWNER_FP), { ...twin, snapshot }]
        writeFileSync(bundle, rows.map(r => JSON.stringify(r)).join('\n'))
        const args = [PROOF_GT, '--cassettes', bundle, '--fail-on-fp', '--json', json]
        const r = await spawnAsync(t, process.execPath, args, { cwd: REPO_ROOT, signal: t.signal })
        const reason = r.status === 75 ? null : twinReasonOf(json)
        return [name, r.status, reason] as const
      }),
    )
    assert.deepEqual(
      runs.map(([name, status]) => [name, status]),
      cases.map(([name, , status]) => [name, status]),
    )
    assert.deepEqual(
      runs.slice(1, 3).map(([, , reason]) => reason),
      ['unreplayable:tenancy_canary', 'unreplayable:tenancy_canary'],
    )
  })
})
