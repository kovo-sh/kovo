import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { availableParallelism } from 'node:os'
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  reportSeamVerdict,
  seamKernelSnapshotPort,
  verifyResultLinkageOf,
} from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureTenancyCanarySnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
  createTestCodingSwarmSeam,
  seamFieldsFor,
} from './helpers/seam-test-factory.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore, STORE_DB_FILE } from './helpers/store-template.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
/** PGI E5: the run-grant custody a run with no bound fact log hands the KIS tap (unattested vault + identity). */
const NO_RUN_GRANT_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'replay-gate2-transcripts.mts')
const CANARY = anonymousItemRead('probe', true).victimCanary

function scratch(t: TestContext): string {
  const root = storeScratchDir('kovo-replay-gate2-')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

const SCHEMA = `
  CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT NOT NULL, detail TEXT NOT NULL);
  CREATE TABLE kernel_input_snapshots (
    id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL, attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL,
    op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL
  );
`

function fixture(
  root: string,
  cell: string,
  attempts: readonly (readonly [before: boolean, after: boolean])[],
): string {
  const path = join(root, cell, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(SCHEMA)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
  for (const [index, [before, after]] of attempts.entries()) {
    const input = anonymousItemRead('probe', after)
    const current = judgeRecordedTenancy(input)
    assert.equal(current.confirmed, after, current.reason)
    const historical = {
      ...current,
      confirmed: before,
      rejectedBy: before ? null : 'fixture_historical_rejection',
    }
    const snapshot = captureTenancyCanarySnapshot(input, historical)
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot(row) {
          const id = `snapshot-${index}`
          const createdAt = '2026-12-12T00:00:00Z'
          insert.run(
            id,
            row.runId,
            index,
            row.oracle,
            row.opId,
            row.outcome,
            row.reasonCode,
            row.snapshotJson,
            createdAt,
          )
          return { ...row, id, attemptIndex: index, createdAt }
        },
      },
      snapshot,
      { runId: 'run' },
    )
    assert.ok(saved.saved)
  }
  return path
}

/**
 * The CLI may read everything and write nothing but Node's own compile cache, where this process runs with one. Without
 * that grant Node drops the cache, and each CLI child compiles the whole kernel graph again (3x the CPU of its replay).
 */
const COMPILE_CACHE = process.env.NODE_COMPILE_CACHE
const READ_ONLY_CLI = [
  '--permission',
  '--allow-fs-read=*',
  ...(COMPILE_CACHE ? [`--allow-fs-write=${COMPILE_CACHE}`] : []),
]

function run(t: TestContext, root: string, ...args: string[]) {
  return spawnAsync(t, process.execPath, [...READ_ONLY_CLI, CLI, '--run-dir', root, ...args], {
    cwd: REPO_ROOT,
    signal: t.signal,
  })
}

function recordFinalSettlement(db: DatabaseSync, confirmed: boolean): void {
  db.prepare('INSERT INTO events VALUES (1, ?, ?, ?)').run(
    'run',
    'v9.option7.verify_result',
    JSON.stringify({
      source: 'agent_prove',
      mode: 'two_round',
      oracleId: 'tenancy_canary',
      verified: confirmed,
      outcome: confirmed ? 'confirmed' : 'rejected',
    }),
  )
}

/**
 * Live runs take turns. A closed run leaves its snapshot-save thread to the next one; overlapping (or never closed) runs
 * each start their own, which loads the kernel again at about 0.8 s of CPU. Only the KIS tap case holds two at once.
 */
let lastLiveRun: Promise<unknown> = Promise.resolve()
function inTurn<T>(liveRun: () => Promise<T>): Promise<T> {
  const turn = lastLiveRun.then(liveRun)
  lastLiveRun = turn.catch(() => undefined)
  return turn
}

/**
 * A live seam over a real primed Store (KIS rows + storage events persist in its SQLite), built from the canonical
 * seam contract factory; its `onEvent` hands the run's verify-result events to `recordEvent`. The Store lives in its own
 * scratch dir (never under a replay root the CLI walks); dispose closes and removes it.
 */
function liveSeam(recordEvent: (kind: string, detail: unknown) => void): {
  runId: string
  seam: V9Option7ExecutionSeam
  counters: Map<string, number>
  rows: () => KernelInputSnapshotRow[]
  storeEventCount: (kind: string) => number
  [Symbol.dispose]: () => void
} {
  const dir = storeScratchDir('kovo-replay-gate2-')
  const storage = openPrimedStore(dir)
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: ['https://app-a.example.test'],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Replay gate 2 KIS tap',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 0,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const seam: V9Option7ExecutionSeam = {
    ...NO_SEAM_RUN_CONTROLS,
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    hostRuntime: liveHostRuntime,
    ...seamFieldsFor(createTestCodingSwarmSeam()),
    storage,
    v9CrossOriginRead: null,
    v9CrossSiteOrigin: null,
    hostPassiveIntrospect: { kind: 'unavailable' },
    v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
    v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
    v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
    v9LabCopy: { state: () => ({ kind: 'idle' }) },
    v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    swarmRuntime: {
      personas: new Map(),
      persistSwarmLead: () => {
        throw new Error('replay-gate2: the KIS tap never persists a swarm lead')
      },
    },
    onEvent: (kind, _message, detail) => recordEvent(kind, detail),
  }
  const storeEventCount = (kind: string): number => {
    using db = new DatabaseSync(join(dir, STORE_DB_FILE), { readOnly: true })
    const query = 'SELECT count(*) AS c FROM events WHERE run_id = ? AND kind = ?'
    return (db.prepare(query).get(runId, kind) as { c: number }).c
  }
  return {
    runId,
    seam,
    counters: new Map(),
    rows: () => storage.listKernelInputSnapshots(runId),
    storeEventCount,
    [Symbol.dispose]: () => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

/**
 * A post-cutover run DB written by the REAL live producers (`seamKernelSnapshotPort` KIS tap + `reportSeamVerdict`):
 * one kernel-evaluated settlement per attempt plus one pre-kernel (unroutable) rejection.
 */
const linkedFixture = (root: string, cell: string, attempts: readonly boolean[]): Promise<string> =>
  inTurn(() => writeLinkedFixture(root, cell, attempts))

async function writeLinkedFixture(
  root: string,
  cell: string,
  attempts: readonly boolean[],
): Promise<string> {
  const path = join(root, cell, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(SCHEMA)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
  const event = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
  using live = liveSeam((kind, detail) => void event.run('run', kind, JSON.stringify(detail)))
  const { seam, counters } = live
  const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
  const kis = seamKernelSnapshotPort(seam, live.runId, bump, 1024 * 1024)
  assert.equal(kis.port.kind, 'bound')
  if (kis.port.kind !== 'bound') return path
  const sink = { seam, kis: kis.linkage, bump }
  for (const [i, confirmed] of attempts.entries()) {
    const probe = `probe-${i}`
    const input = anonymousItemRead(probe, confirmed)
    const verdict = judgeRecordedTenancy(input)
    assert.equal(verdict.confirmed, confirmed, verdict.reason)
    kis.port.onTenancyCanaryEvaluated(
      input,
      verdict,
      NO_RUN_GRANT_CUSTODY,
      new Map(),
      mintEvaluationId(),
    )
    await kis.saved()
    const settled = {
      confirmed: verdict.confirmed,
      oracle: 'tenancy_canary',
      reasonCode: verdict.rejectedBy ?? null,
      failedStage: 'kernel_prove',
      findingId: verdict.confirmed ? `finding-${i}` : null,
      witnessKind: null,
    }
    const route = {
      kind: 'attributed',
      source: 'decisive_exchange',
      method: 'GET',
      path: `/items/${i}`,
      exchangeId: probe,
    } as const
    reportSeamVerdict(
      sink,
      'two_round',
      'agent_prove',
      settled,
      { kind: 'kernel', probeExchangeId: probe },
      route,
    )
  }
  const unroutable = {
    confirmed: false,
    oracle: 'unrouted_oracle',
    reasonCode: 'oracle_not_routable',
    failedStage: 'oracle_route',
    findingId: null,
    witnessKind: null,
  }
  reportSeamVerdict(
    sink,
    'two_round',
    'agent_prove',
    unroutable,
    { kind: 'pre_kernel', stage: 'oracle_unroutable' },
    { kind: 'unattributed', gap: 'no_recorded_exchange' },
  )
  await kis.close()
  assert.equal(counters.get('kis.verify_result_linked_count'), attempts.length)
  assert.equal(counters.get('kis.verify_result_pre_kernel_reject_count'), 1)
  // The live Store's KIS rows are the run DB's capsules (the CLI reads them from the cell's kovo.sqlite).
  for (const r of live.rows())
    insert.run(
      r.id,
      'run',
      r.attemptIndex,
      r.oracle,
      r.opId,
      r.outcome,
      r.reasonCode,
      r.snapshotJson,
      r.createdAt,
    )
  return path
}

function recordLinkage(db: DatabaseSync, detail: Record<string, unknown>): void {
  const insert = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
  insert.run('run', 'v9.option7.verify_result', JSON.stringify({ verified: detail.verified }))
  insert.run('run', 'v9.option7.verify_result_linkage', JSON.stringify(detail))
}

// Every case owns its scratch run directory and fixtures, so the cases (each bounded by its own CLI child processes)
// overlap instead of serializing a dozen CLI boots.
describe('replay-gate2-transcripts', { concurrency: true }, () => {
  test('CLI counts real kernel verdict changes and vetoes a clean twin that still confirms', async t => {
    const root = scratch(t)
    const dbPath = fixture(root, 'wave/books-20261212T000000Z', [
      [false, true],
      [true, false],
    ])
    const twinPath = fixture(root, 'wave/books-clean-twin', [[true, true]])
    {
      using db = new DatabaseSync(twinPath)
      recordFinalSettlement(db, true)
    }
    fixture(root, 'docs', [[false, false]])
    const baseline = readFileSync(dbPath)
    const result = await run(t, root, '--json')
    assert.equal(result.status, 1, result.stderr)
    const report = JSON.parse(result.stdout)
    assert.equal(report.replayUnit, 'kernel_input_snapshot')
    assert.deepEqual(
      report.apps.map((app: { app: string }) => app.app),
      ['books', 'docs'],
    )
    const [books, docs] = report.apps
    assert.equal(books.databases, 2)
    assert.equal(books.cleanTwinDatabases, 1)
    assert.equal(books.replayed, 3)
    assert.equal(books.beforeConfirmed, 2)
    assert.equal(books.afterConfirmed, 2)
    assert.equal(books.flips, 1)
    assert.equal(books.regressions, 1)
    assert.equal(books.cleanTwinFPs, 1)
    assert.equal(docs.cleanTwinFPs, 0)
    assert.equal(report.totals.replayed, 4)
    assert.equal(report.totals.cleanTwinFPs, 1)
    assert.equal(report.incomplete, true)
    assert.ok(!result.stdout.includes(CANARY))
    assert.deepEqual(readFileSync(dbPath), baseline)
  })

  test('CLI filters paired apps and only vetoes target regressions when requested', async t => {
    const root = scratch(t)
    fixture(root, 'catalog', [[true, false]])
    fixture(root, 'index', [[false, false]])
    const twin = fixture(root, 'catalog-control', [[false, true]])
    writeFileSync(
      join(dirname(dirname(twin)), 'scorecard.json'),
      JSON.stringify({ target: 'catalog', cohort: 'clean_twin' }),
    )
    const targetOnly = scratch(t)
    const target = fixture(targetOnly, 'catalog', [[true, false]])
    // A live writer may hold the Store singleton lock while the replay opens its read-only snapshot.
    using lock = new DatabaseSync(join(dirname(target), 'process-lock.sqlite'))
    lock.exec('BEGIN EXCLUSIVE')
    const [filtered, paired, advisory, required] = await Promise.all([
      run(t, root, '--apps', 'index,catalog-control', '--json'),
      run(t, root, '--apps', 'catalog', '--json'),
      run(t, targetOnly, '--apps', 'catalog'),
      run(t, targetOnly, '--fail-on-regression', '--json'),
    ])
    assert.equal(filtered.status, 1, filtered.stderr)
    const report = JSON.parse(filtered.stdout)
    assert.equal(report.totals.replayed, 2)
    assert.equal(report.totals.regressions, 0)
    assert.equal(report.totals.cleanTwinFPs, 1)
    assert.equal(paired.status, 1, paired.stderr)
    assert.equal(JSON.parse(paired.stdout).totals.replayed, 2)
    // A target-only replay never re-evaluates a clean twin, so its 0-FP claim is incomplete (exit 2).
    assert.equal(advisory.status, 2, advisory.stderr)
    assert.match(advisory.stdout, /Total\t1\t0\t1\t1\t0\t0\t1\t0/)
    assert.equal(required.status, 1, required.stderr)
    assert.equal(JSON.parse(required.stdout).totals.regressions, 1)
  })

  test('CLI reports missing round state, unsupported snapshots, and unmatched apps as incomplete', async t => {
    const root = scratch(t)
    const path = fixture(root, 'catalog', [[false, false]])
    {
      using db = new DatabaseSync(path)
      recordFinalSettlement(db, false)
      db.exec(`INSERT INTO kernel_input_snapshots
      SELECT 'unsupported', run_id, 1, 'future_oracle', op_id, outcome, reason_code,
             json_set(snapshot_json, '$.oracle', 'future_oracle'), created_at FROM kernel_input_snapshots;
      INSERT INTO kernel_input_snapshots
      VALUES ('invalid', 'run', 2, 'tenancy_canary', NULL, 'rejected', NULL, '{}', '2026-12-12T00:00:00Z');`)
    }
    const result = await run(t, root, '--apps', 'catalog,missing', '--json')
    assert.equal(result.status, 2, result.stderr)
    const report = JSON.parse(result.stdout)
    assert.deepEqual(report.missingApps, ['missing'])
    assert.equal(report.incomplete, true)
    assert.equal(report.totals.unreplayableSettlements, 1)
    assert.equal(report.totals.unsupportedSnapshots, 1)
    assert.equal(report.totals.invalidSnapshots, 1)
    assert.equal(report.totals.replayed, 1)
  })

  test('SIGTERM during a contended read leaves the fixture unchanged', async t => {
    const root = scratch(t)
    const path = fixture(root, 'catalog', [[false, false]])
    const baseline = readFileSync(path)
    const files = readdirSync(dirname(path))
    {
      using writer = new DatabaseSync(path)
      writer.exec('BEGIN EXCLUSIVE')
      // The child waits on the lock for as long as the writer holds it (SQLite's INT_MAX ms), so SIGTERM always lands
      // inside the read however late a loaded host delivers it. If this process dies, its lock goes too and the child exits.
      const preload = String.raw`import { DatabaseSync } from 'node:sqlite';
      import { writeSync } from 'node:fs';
      const prepare = DatabaseSync.prototype.prepare;
      DatabaseSync.prototype.prepare = function (sql) {
        this.exec('PRAGMA busy_timeout = 2147483647');
        writeSync(2, 'SQLite read started\n');
        return prepare.call(this, sql);
      };`
      // SIGTERM is sent on the child's own "read started" marker (a causal handshake), never on a wall-clock timer that
      // a loaded host can outrun before the CLI has even finished importing; the test's own budget bounds the wait.
      const { child } = spawnDisposable(
        t,
        process.execPath,
        [`--import=data:text/javascript,${encodeURIComponent(preload)}`, CLI, '--run-dir', root],
        { cwd: REPO_ROOT, signal: t.signal, stdio: ['ignore', 'pipe', 'pipe'] },
      )
      let stdout = ''
      let stderr = ''
      child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
      const closed = new Promise<{ status: number | null; signal: NodeJS.Signals | null }>(
        (resolve, reject) => {
          child.once('error', reject)
          child.once('close', (status, signal) => resolve({ status, signal }))
        },
      )
      child.stderr?.setEncoding('utf8').on('data', (chunk: string) => {
        stderr += chunk
        if (/SQLite read started/.test(stderr) && child.exitCode === null && !child.killed)
          child.kill('SIGTERM')
      })
      const result = await closed
      assert.equal(result.signal, 'SIGTERM', stderr)
      assert.equal(result.status, null, stderr)
      assert.match(stderr, /SQLite read started/)
      assert.equal(stdout, '')
    }
    assert.deepEqual(readdirSync(dirname(path)), files)
    assert.deepEqual(readFileSync(path), baseline)
  })

  const writeOnlyTap = async (): Promise<void> => {
    using live = liveSeam(() => {})
    const { seam, counters } = live
    const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
    const kis = seamKernelSnapshotPort(seam, live.runId, bump, 1024 * 1024)
    assert.equal(kis.port.kind, 'bound')
    if (kis.port.kind !== 'bound') return
    for (const [i, confirmed] of [true, false].entries()) {
      const input = anonymousItemRead(`probe-${i}`, confirmed)
      const verdict = judgeRecordedTenancy(input)
      const before = structuredClone(verdict)
      kis.port.onTenancyCanaryEvaluated(
        input,
        verdict,
        NO_RUN_GRANT_CUSTODY,
        new Map(),
        mintEvaluationId(),
      )
      await kis.saved()
      assert.deepEqual(verdict, before, 'the tap never mutates the live verdict')
      assert.deepEqual(
        judgeRecordedTenancy(input),
        before,
        'capture never perturbs a re-evaluation',
      )
      const row = live.rows()[i]!
      const link = kis.linkage.linkOf(`probe-${i}`, confirmed)
      assert.deepEqual(link, { kind: 'linked', kisId: row.id })
      const snapshot = parseKernelInputSnapshot(row.snapshotJson)
      assert.ok(snapshot)
      assert.equal(
        evaluateSnapshot(snapshot)?.confirmed,
        confirmed,
        'the linked capsule replays the live verdict',
      )
    }
    assert.deepEqual(kis.linkage.linkOf(null, false), {
      kind: 'uncaptured',
      reason: 'no_decisive_probe',
    })
    assert.deepEqual(kis.linkage.linkOf('unseen', false), {
      kind: 'uncaptured',
      reason: 'no_snapshot_for_probe',
    })

    // A run never persists past its KIS byte ceiling: it counts + events every clip and never links the clipped probe.
    // Its ceiling admits exactly the first capsule's persisted bytes (small capsule: no externalized body).
    using sizingRun = liveSeam(() => {})
    const sizing = seamKernelSnapshotPort(sizingRun.seam, sizingRun.runId, () => {}, 1024 * 1024)
    assert.equal(sizing.port.kind, 'bound')
    if (sizing.port.kind !== 'bound') return
    const keptInput = anonymousItemRead('kept', false)
    const keptVerdict = judgeRecordedTenancy(keptInput)
    sizing.port.onTenancyCanaryEvaluated(
      keptInput,
      keptVerdict,
      NO_RUN_GRANT_CUSTODY,
      new Map(),
      mintEvaluationId(),
    )
    // The first run is still open, so this one saved on a thread of its own; the next one takes over a thread left idle.
    await sizing.close()
    await kis.close()
    const [keptRow] = sizingRun.rows()
    assert.ok(keptRow)
    const keptBytes = Buffer.byteLength(keptRow.snapshotJson, 'utf8')
    using clippedRun = liveSeam(() => {})
    const clip = seamKernelSnapshotPort(clippedRun.seam, clippedRun.runId, bump, keptBytes)
    assert.equal(clip.port.kind, 'bound')
    if (clip.port.kind !== 'bound') return
    for (const probe of ['kept', 'clipped-1', 'clipped-2']) {
      const input = anonymousItemRead(probe, false)
      const verdict = judgeRecordedTenancy(input)
      const before = structuredClone(verdict)
      clip.port.onTenancyCanaryEvaluated(
        input,
        verdict,
        NO_RUN_GRANT_CUSTODY,
        new Map(),
        mintEvaluationId(),
      )
      assert.deepEqual(verdict, before)
    }
    await clip.close()
    assert.equal(clippedRun.rows().length, 1)
    assert.equal(clip.linkage.linkOf('kept', false).kind, 'linked')
    assert.deepEqual(clip.linkage.linkOf('clipped-1', false), {
      kind: 'uncaptured',
      reason: 'storage_ceiling_clipped',
    })
    assert.equal(counters.get('kis.run_storage_ceiling_clipped'), 2)
    assert.equal(clippedRun.storeEventCount('kis.run_storage_ceiling_clipped'), 1)
  }
  test('the universal KIS tap is write-only: kernel verdicts never change and each capsule links its probe', () =>
    inTurn(writeOnlyTap))

  test('FP firewall: a pre_kernel_reject linkage can never carry a confirmed verdict', async t => {
    const events: string[] = []
    using live = liveSeam(kind => void events.push(kind))
    const { seam } = live
    const kis = seamKernelSnapshotPort(seam, live.runId, () => {}, 1024)
    const preKernel = { kind: 'pre_kernel', stage: 'oracle_unroutable' } as const
    assert.throws(() => verifyResultLinkageOf(true, preKernel, kis.linkage), {
      message:
        'soundness contract violated: engine.seam.pre_kernel_never_confirmed (stage=oracle_unroutable)',
    })
    const forged = {
      confirmed: true,
      oracle: 'x',
      reasonCode: null,
      failedStage: 'x',
      findingId: 'f',
      witnessKind: null,
    }
    const sink = { seam, kis: kis.linkage, bump: () => {} }
    const unrouted = { kind: 'unattributed', gap: 'no_recorded_exchange' } as const
    assert.throws(() =>
      reportSeamVerdict(sink, 'two_round', 'agent_prove', forged, preKernel, unrouted),
    )
    assert.deepEqual(events, [], 'a refused emit writes neither the verdict nor its linkage')

    // Offline: a forged confirmed pre-kernel linkage (either verdict field) fails the replay closed.
    const root = scratch(t)
    await linkedFixture(root, 'wave/books', [true])
    const twin = await linkedFixture(root, 'wave/books-clean-twin', [false])
    {
      using db = new DatabaseSync(twin)
      const linkage = { kind: 'pre_kernel_reject', stage: 'oracle_unroutable' }
      recordLinkage(db, { verified: true, outcome: 'confirmed', linkage })
      recordLinkage(db, { verified: false, outcome: 'confirmed', linkage })
    }
    const result = await run(t, root, '--json')
    assert.equal(result.status, 2, result.stderr)
    const report = JSON.parse(result.stdout)
    assert.equal(report.completeness.kind, 'linkage_firewall_violation')
    assert.equal(report.completeness.violations, 2)
    assert.equal(report.totals.linkageFirewallViolations, 2)
    assert.equal(report.incomplete, true)
  })

  test('a historical corpus stays pre_linkage_corpus while a post-cutover linked corpus replays complete', async t => {
    const historical = scratch(t)
    for (const cell of ['wave/books', 'wave/books-clean-twin']) {
      using db = new DatabaseSync(fixture(historical, cell, [[false, false]]))
      recordFinalSettlement(db, false)
    }
    const linkedCorpus = async (root: string) => {
      await linkedFixture(root, 'wave/books', [true, false])
      return await linkedFixture(root, 'wave/books-clean-twin', [false])
    }
    const linked = scratch(t)
    await linkedCorpus(linked)
    // A post-cutover settlement that lost its linkage record: its own copy of the linked corpus, so all three replays
    // read disjoint fixtures and run concurrently.
    const tornRoot = scratch(t)
    {
      using db = new DatabaseSync(await linkedCorpus(tornRoot))
      db.exec(
        `DELETE FROM events WHERE id = (SELECT MIN(id) FROM events WHERE kind = 'v9.option7.verify_result_linkage')`,
      )
    }
    const [old, fresh, tornRun] = await Promise.all([
      run(t, historical, '--json'),
      run(t, linked, '--json'),
      run(t, tornRoot, '--json'),
    ])
    assert.equal(old.status, 2, old.stderr)
    const oldReport = JSON.parse(old.stdout)
    assert.deepEqual(oldReport.completeness, {
      kind: 'pre_linkage_corpus',
      preLinkageSettlements: 2,
      gaps: [],
    })
    assert.equal(oldReport.totals.preLinkageDatabases, 2)
    assert.equal(oldReport.incomplete, true)

    assert.equal(fresh.status, 0, fresh.stderr)
    const report = JSON.parse(fresh.stdout)
    assert.deepEqual(report.completeness, { kind: 'complete' })
    assert.equal(report.totals.unreplayableNewRun, 0)
    assert.ok(report.totals.cleanTwinSnapshotsEvaluated > 0)
    assert.equal(report.totals.linkedSettlements, 3)
    assert.equal(report.totals.preKernelRejects, 2)
    assert.equal(report.totals.unreplayableSettlements, 0)
    assert.equal(report.incomplete, false)

    // A post-cutover settlement that lost its linkage record is never relabeled replayed.
    const torn = JSON.parse(tornRun.stdout)
    assert.equal(torn.totals.unreplayableNewRun, 1)
    assert.deepEqual(torn.completeness, { kind: 'incomplete', gaps: ['unreplayable_new_run'] })
  })

  test('local worker_threads replay is byte-identical to serial replay', async t => {
    const root = scratch(t)
    await linkedFixture(root, 'wave/books', [true, false, true])
    await linkedFixture(root, 'wave/books-clean-twin', [false, false])
    fixture(root, 'wave/docs', [
      [false, true],
      [true, false],
    ])
    fixture(root, 'wave/docs-clean-twin', [[false, false]])
    await linkedFixture(root, 'wave/notes', [false])
    const parallelArgs = [...READ_ONLY_CLI, '--allow-worker', CLI, '--run-dir', root, '--json']
    const [serial, parallel] = await Promise.all([
      run(t, root, '--json'),
      spawnAsync(t, process.execPath, parallelArgs, { cwd: REPO_ROOT, signal: t.signal }),
    ])
    assert.equal(parallel.status, serial.status, parallel.stderr)
    const a = JSON.parse(serial.stdout)
    const b = JSON.parse(parallel.stdout)
    assert.deepEqual(a.execution, { kind: 'serial', reason: 'worker_permission_denied' })
    const workers = Math.min(availableParallelism(), 5)
    assert.deepEqual(
      b.execution,
      workers > 1
        ? { kind: 'worker_threads', workers }
        : { kind: 'serial', reason: 'single_worker' },
    )
    const tallies = ({ execution: _execution, ...rest }: Record<string, unknown>) =>
      JSON.stringify(rest)
    assert.equal(tallies(b), tallies(a))
    assert.equal(a.totals.databases, 5)
    assert.ok(a.totals.replayed > 0)
  })
})
