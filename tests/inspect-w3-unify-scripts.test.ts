/**
 * INSPECT-W3: the offline diagnostic scripts read run DBs, worker session DBs and kernel-input snapshots through the
 * session-query core (`src/server/session-query/`) and keep their CLI flags, output schemas and exit
 * codes. Every case spawns the real script over synthetic fixtures.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  captureTenancyCanarySnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const DIGEST = join(REPO_ROOT, 'scripts', 'bench-trajectory-digest.mts')
const WHY = join(REPO_ROOT, 'scripts', 'kovo-why.ts')
const FLIPS = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const CANARY = 'kovo_tc_4b2d8f6a0c1e3957bd2a4c6e8f0a1b3d'

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(REPO_ROOT, '.inspect-w3-unify-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function sessionDb(path: string, rows: readonly unknown[]): void {
  const s = new DatabaseSync(path)
  s.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  const insert = s.prepare('INSERT INTO entries (commit_seq, record) VALUES (?, ?)')
  rows.forEach((r, i) => insert.run(i + 1, JSON.stringify(r)))
  s.close()
}

/** One durable v9 turn row: one assistant message, its tool calls and their framed results. */
function turnRow(
  branchId: string,
  turn: number,
  ts: number,
  calls: ReadonlyArray<[string, unknown, string]>,
) {
  return {
    model: [
      {
        role: 'assistant',
        timestamp: ts,
        content: calls.map(([name, args], i) => ({
          type: 'toolCall',
          id: `${branchId}-${turn}-${i}`,
          name,
          arguments: args,
        })),
      },
      ...calls.map(([, , text], i) => ({
        role: 'toolResult',
        toolCallId: `${branchId}-${turn}-${i}`,
        content: [{ type: 'text', text }],
      })),
    ],
    data: { branchId, turn },
  }
}

function digestRunDir(root: string): string {
  const dataDir = join(root, 'runs', 'app-a')
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(
    'CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, spent_usd REAL, created_at INTEGER)',
  )
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run('run-1', 'complete', 0, 1_000)
  db.close()
  sessionDb(join(dataDir, 'agent-sessions', 'root.sqlite'), [
    turnRow('run-1:coordinator', 1, 2_000, [
      ['spawn_worker', { brief: 'b' }, 'exit=0\nspawned w1 area=src'],
    ]),
    turnRow('run-1:coordinator', 2, 9_000, [
      ['finish_scan', { disposition: 'done' }, 'exit=0\nok'],
    ]),
  ])
  sessionDb(join(dataDir, 'agent-sessions', 'w1.sqlite'), [
    turnRow('run-1:w1', 1, 4_000, [['bash', { command: 'kovo-board list' }, 'exit=3\nrefused']]),
  ])
  return dataDir
}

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

/** A run DB holding rejected tenancy snapshots for each `[runId, count]`. */
function whyDb(root: string, runs: ReadonlyArray<readonly [string, number]>): string {
  const path = join(root, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, oracle TEXT NOT NULL,
    op_id TEXT, outcome TEXT NOT NULL, attempt_index INTEGER NOT NULL, snapshot_json TEXT NOT NULL)`)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?)')
  for (const [runId, count] of runs) {
    for (let index = 0; index < count; index++) {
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
        victimSetupExchange: exchange('setup', 1, 'owner-a', 'tenant-a', 200),
        probeExchange: exchange('probe', 2, 'member-b', 'tenant-b', 403),
        anonExchanges: [exchange('anon', 3, null, null, 401)],
        transcript: [exchange('anon', 3, null, null, 401)],
        priorRunGrants: [],
      }
      const verdict = judgeRecordedTenancy(input)
      assert.equal(verdict.confirmed, false, verdict.reason)
      const saved = saveKernelInputSnapshot(
        {
          insertKernelInputSnapshot(row) {
            const id = `${runId}-kis-${index}`
            insert.run(id, row.runId, row.oracle, row.opId, row.outcome, index, row.snapshotJson)
            return { ...row, id, attemptIndex: index, createdAt: '2026-12-13T00:00:00Z' }
          },
        },
        captureTenancyCanarySnapshot(input, verdict),
        { runId },
      )
      assert.ok(saved.saved)
    }
  }
  db.close()
  return path
}

describe('INSPECT-W3 scripts over the session-query core', { concurrency: true }, () => {
  test('bench-trajectory-digest attributes session-query turns to their branch actor', async t => {
    const root = scratch(t)
    const dataDir = digestRunDir(root)
    const outDir = join(root, 'out')
    const res = await spawnAsync(
      t,
      process.execPath,
      [DIGEST, '--db', join(dataDir, 'kovo.sqlite'), '--out-dir', outDir, '--json'],
      { cwd: REPO_ROOT, signal: t.signal },
    )
    assert.equal(res.status, 0, res.stderr)
    const [run] = JSON.parse(res.stdout).runs
    assert.deepEqual(run.transcript, { status: 'ok', sessions: 2, rows: 3 })
    assert.equal(run.milestoneCount, 3)
    assert.equal(run.trajectory.rootTurns, 2)
    assert.equal(run.trajectory.workerTurns, 1)
    assert.deepEqual(run.trajectory.workers, { total: 1 })
    assert.equal(run.trajectory.finishScanCalls, 1)
    assert.deepEqual(run.trajectory.boardCommands.bySubcommand, [
      { subcommand: 'list', count: 1, errors: 1 },
    ])
    // Cross-session rows interleave by turn timestamp: spawn (root) -> board (w1) -> finish_scan (root).
    const timeline = readFileSync(join(outDir, 'app-a-timeline.md'), 'utf8')
    const lines = [
      '- 1s coordinator#1 spawn w1',
      '- 3s w1#1 board list exit=3',
      '- 8s coordinator#2 finish_scan done',
    ]
    assert.deepEqual(
      lines.map(l => timeline.indexOf(l)).map(i => i >= 0),
      [true, true, true],
      timeline,
    )
    assert.ok(
      lines.every((l, i) => i === 0 || timeline.indexOf(lines[i - 1]!) < timeline.indexOf(l)),
      timeline,
    )
  })

  test('bench-trajectory-digest reports an unreadable session DB as `unreadable`, never zero turns', async t => {
    const dataDir = digestRunDir(scratch(t))
    writeFileSync(join(dataDir, 'agent-sessions', 'zz-corrupt.sqlite'), 'not a sqlite database')
    const res = await spawnAsync(
      t,
      process.execPath,
      [DIGEST, '--db', join(dataDir, 'kovo.sqlite'), '--json'],
      {
        cwd: REPO_ROOT,
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, res.stderr)
    const [run] = JSON.parse(res.stdout).runs
    assert.equal(run.transcript.status, 'unreadable')
    assert.equal(run.trajectory, null)
  })

  test('bench-trajectory-digest reports sessions it may not open as `unreadable`, never `missing`', async t => {
    if (process.getuid?.() === 0) return t.skip('root may open every folder')
    const dataDir = digestRunDir(scratch(t))
    const sessions = join(dataDir, 'agent-sessions')
    const args = [DIGEST, '--db', join(dataDir, 'kovo.sqlite'), '--json']
    chmodSync(sessions, 0o400) // its files can be listed and not opened
    const res = await spawnAsync(t, process.execPath, args, {
      cwd: REPO_ROOT,
      signal: t.signal,
    }).finally(() => chmodSync(sessions, 0o700))
    assert.equal(res.status, 0, res.stderr)
    const [run] = JSON.parse(res.stdout).runs
    assert.equal(run.transcript.status, 'unreadable')
    assert.equal(run.trajectory, null)
  })

  test('kovo-why scans every run in run order, and `--run` scopes the scan to one run', async t => {
    const db = whyDb(scratch(t), [
      ['run-b', 1],
      ['run-a', 2],
    ])
    const [all, one, unknown] = await Promise.all([
      spawnAsync(t, process.execPath, [WHY, '--db', db, '--json'], {
        cwd: REPO_ROOT,
        signal: t.signal,
      }),
      spawnAsync(t, process.execPath, [WHY, '--db', db, '--json', '--run', 'run-b'], {
        cwd: REPO_ROOT,
        signal: t.signal,
      }),
      spawnAsync(t, process.execPath, [WHY, '--db', db, '--run', 'run-z'], {
        cwd: REPO_ROOT,
        signal: t.signal,
      }),
    ])
    assert.equal(all.status, 0, all.stderr)
    const report = JSON.parse(all.stdout)
    assert.equal(report.schema, 'kovo.why/v1')
    assert.equal(report.mode, 'kis')
    assert.deepEqual(
      [report.kis.snapshots, report.kis.invalidSnapshots, report.kis.truncated],
      [3, 0, false],
    )
    assert.equal(report.kis.analysis.totalRejected, 3)
    assert.equal(one.status, 0, one.stderr)
    assert.equal(JSON.parse(one.stdout).kis.snapshots, 1)
    assert.equal(unknown.status, 2)
    assert.match(
      unknown.stderr,
      /--run run-z matches no kernel_input_snapshots or events rows \(available runs: \d+; latest run id: run-/,
    )
  })

  test('check-kis-flips replays a run DB at any depth; a twin-free corpus is exit 2 only under --require-complete', async t => {
    const root = scratch(t)
    const deep = join(root, ...Array.from({ length: 14 }, (_, i) => `d${i}`))
    mkdirSync(deep, { recursive: true })
    whyDb(deep, [['run-a', 2]])
    const flips = (...flags: readonly string[]) =>
      spawnAsync(t, process.execPath, [FLIPS, '--runs-dir', root, '--json', ...flags], {
        cwd: REPO_ROOT,
        signal: t.signal,
      })
    const [open, strict] = await Promise.all([flips('--fail-on-fp'), flips('--require-complete')])
    assert.deepEqual([open.status, strict.status], [0, 2], open.stderr + strict.stderr)
    const report = JSON.parse(strict.stdout)
    assert.equal(report.totals.replayed, 2)
    assert.equal(report.outcome, 'incomplete')
    assert.deepEqual(report.gaps, ['cohort_without_clean_twin'])
  })
})
