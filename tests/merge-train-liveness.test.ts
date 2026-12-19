/**
 * Merge-train liveness watchdog (scripts/merge-train-liveness.mts). Hermetic cases drive whole ticks through injected
 * fs / ps / pressure / backlog ports; real-process cases spawn the actual CLI and `merge-queue-daemon.mjs --status`
 * against a temp repo + temp state dirs (the merge-lock holder is this test process: alive, local).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  ESCALATION_TICKS,
  runLivenessTick,
  type LiveTicket,
  type LivenessPorts,
  type LivenessRecord,
  type ProcRow,
} from '../scripts/merge-train-liveness.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLI = join(REPO_ROOT, 'scripts/merge-train-liveness.mts')
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const BUDGET_MS = 3_600_000 // production: MERGE_GATE_HANG_BUDGETS.remoteGateWallMs
const NOW = Date.parse('2026-12-18T12:00:00Z')
const HOLDER = 4242
const TICKET: LiveTicket = { branch: 'agents/a', enqueuedAtMs: NOW - 3 * BUDGET_MS }
const CONSUMER: ProcRow = {
  pid: HOLDER,
  ppid: 1,
  argv: ['node', 'scripts/lib/merge-train-queue.mjs', 'consume'],
}
const BATCH: ProcRow = {
  pid: 5000,
  ppid: HOLDER,
  argv: ['node', '/r/scripts/merge-batch.mjs', '--branches', 'x'],
}
const PARKED_DISPATCH: ProcRow = {
  pid: 5001,
  ppid: 5000,
  argv: [
    'node',
    '/r/scripts/kovo-dispatch.mjs',
    '--stream',
    'fix-p0',
    '--prompt-file',
    '/p/brief.md',
  ],
}

interface World {
  nowMs: number
  tickets: LiveTicket[]
  clockMs: number | null
  owner: { pid: number | null; host: string | null; atMs: number | null } | null
  table: ProcRow[]
  parked: Set<string>
  record: LivenessRecord | null
  ledger: Record<string, unknown>[]
  released: string[]
  backlog: { summary: string; ref: string }[]
  lines: string[]
}

function world(over: Partial<World> = {}): World {
  return {
    nowMs: NOW,
    tickets: [TICKET],
    clockMs: NOW - 2 * BUDGET_MS,
    owner: { pid: HOLDER, host: 'here', atMs: NOW - 2 * BUDGET_MS },
    table: [CONSUMER, BATCH],
    parked: new Set(),
    record: null,
    ledger: [],
    released: [],
    backlog: [],
    lines: [],
    ...over,
  }
}

function ports(w: World): LivenessPorts {
  return {
    nowMs: w.nowMs,
    budgetMs: BUDGET_MS,
    fs: {
      liveTickets: () => w.tickets,
      progressClockMs: () => w.clockMs,
      mergeLockOwner: () => w.owner,
      readRecord: () => w.record,
      writeRecord: r => {
        w.record = r
      },
      appendLedger: row => {
        w.ledger.push(row as Record<string, unknown>)
        return null
      },
    },
    ps: { table: () => w.table, alive: pid => w.table.some(p => p.pid === pid), hostname: 'here' },
    pressure: {
      parked: async () => [...w.parked],
      release: stream => {
        w.released.push(stream)
        const was = w.parked.delete(stream)
        return { kind: was ? 'released' : 'not_parked', stream }
      },
    },
    fileBacklog: row => {
      w.backlog.push(row)
      return `infra-${w.backlog.length}`
    },
    say: l => w.lines.push(l),
  }
}

const tick = (w: World) => runLivenessTick(ports(w))

describe('merge-train liveness tick (injected ports)', () => {
  test('a progressing train writes no rows', async () => {
    const w = world({ clockMs: NOW - 60_000 })
    const r = await tick(w)
    assert.equal(r.state.kind, 'progressing')
    assert.equal(r.record.idleSeconds, 60)
    assert.deepEqual(w.ledger, [])
    assert.deepEqual(w.backlog, [])
    assert.equal(w.record?.state, 'progressing')
  })

  test('an idle queue is no stall, however old the clock and the lock', async () => {
    const w = world({ tickets: [], clockMs: NOW - 10 * BUDGET_MS })
    const r = await tick(w)
    assert.equal(r.state.kind, 'idle_queue')
    assert.deepEqual(w.ledger, [])
    assert.equal(r.record.streak, 0)
  })

  test('a ticket that just arrived on a quiet queue is not idle', async () => {
    const w = world({ tickets: [{ branch: 'agents/new', enqueuedAtMs: NOW - 30_000 }] })
    assert.equal((await tick(w)).state.kind, 'progressing')
    assert.deepEqual(w.ledger, [])
  })

  test('no live local holder: no stall (a dead pid or another host cannot be inspected)', async () => {
    for (const owner of [
      null,
      { pid: 999, host: 'here', atMs: NOW - 2 * BUDGET_MS },
      { pid: HOLDER, host: 'elsewhere', atMs: NOW - 2 * BUDGET_MS },
    ]) {
      const w = world({ owner })
      assert.equal((await tick(w)).state.kind, 'no_holder')
      assert.deepEqual(w.ledger, [])
    }
  })

  test('a stall writes one train_stall row with the holder tree and idle seconds, once per episode', async () => {
    const w = world()
    const r = await tick(w)
    assert.equal(r.state.kind, 'stall')
    assert.equal(w.ledger.length, 1)
    const row = w.ledger[0]
    assert.equal(row.reason, 'train_stall')
    assert.equal(row.holderPid, HOLDER)
    assert.equal(row.idleSeconds, (2 * BUDGET_MS) / 1000)
    assert.deepEqual(row.holderTree, [
      { pid: 5000, ppid: HOLDER, cmd: 'node', script: 'merge-batch.mjs' },
    ])
    assert.ok(w.lines.some(l => l.startsWith(`TRAIN_STALL holder=${HOLDER}`)))
    await tick(w)
    assert.equal(w.ledger.length, 1, 'a persisting stall is not re-ledgered every tick')
    assert.equal(w.record?.streak, 2)
  })

  test('exactly the budget is not a stall (strictly older than the budget)', async () => {
    const w = world({
      clockMs: NOW - BUDGET_MS,
      owner: { pid: HOLDER, host: null, atMs: NOW - BUDGET_MS },
    })
    assert.equal((await tick(w)).state.kind, 'progressing')
  })

  test('a parked descendant kovo-dispatch is released at once with a train_deadlock_released row', async () => {
    const w = world({
      clockMs: NOW - 60_000,
      table: [CONSUMER, BATCH, PARKED_DISPATCH],
      parked: new Set(['fix-p0', 'other']),
    })
    const r = await tick(w)
    assert.equal(r.state.kind, 'deadlock')
    assert.deepEqual(w.released, ['fix-p0'], 'only the holder-descendant stream is released')
    assert.equal(w.ledger.length, 1)
    const row = w.ledger[0]
    assert.equal(row.reason, 'train_deadlock_released')
    assert.equal(row.stream, 'fix-p0')
    assert.equal(row.dispatchPid, 5001)
    assert.equal(row.release, 'released')
    assert.ok(!JSON.stringify(row).includes('brief.md'), 'no argv values in the ledger')
    assert.deepEqual(r.failures, [])
  })

  test('a parked kovo-dispatch outside the holder tree is no deadlock', async () => {
    const stranger: ProcRow = { ...PARKED_DISPATCH, pid: 7000, ppid: 1 }
    const w = world({
      clockMs: NOW - 60_000,
      table: [CONSUMER, BATCH, stranger],
      parked: new Set(['fix-p0']),
    })
    assert.equal((await tick(w)).state.kind, 'progressing')
    assert.deepEqual(w.released, [])
  })

  test('a failed release is surfaced (failure + row), never swallowed', async () => {
    const w = world({ table: [CONSUMER, BATCH, PARKED_DISPATCH], parked: new Set(['fix-p0']) })
    const p = ports(w)
    const r = await runLivenessTick({
      ...p,
      pressure: {
        ...p.pressure,
        release: () => {
          throw new Error('DISPATCH_BACKPRESSURE_LOCK_BUSY')
        },
      },
    })
    assert.equal(r.failures.length, 1)
    assert.match(r.failures[0], /release stream=fix-p0 error=DISPATCH_BACKPRESSURE_LOCK_BUSY/)
    assert.equal(w.ledger[0].release, 'release_failed')
  })

  test(`${ESCALATION_TICKS} consecutive unhealthy ticks file exactly one backlog row per episode`, async () => {
    const w = world()
    for (let i = 0; i < ESCALATION_TICKS + 2; i++) {
      w.nowMs = NOW + i * 60_000
      await tick(w)
      assert.equal(w.backlog.length, i + 1 >= ESCALATION_TICKS ? 1 : 0, `tick ${i + 1}`)
    }
    assert.equal(w.record?.streak, ESCALATION_TICKS + 2)
    assert.equal(w.record?.backlog, 'infra-1')
    assert.equal(w.backlog[0].ref, `merge-train-liveness:${new Date(NOW).toISOString()}`)
    // Recovery closes the episode; a new episode escalates again.
    w.clockMs = w.nowMs
    await tick(w)
    assert.equal(w.record?.streak, 0)
    assert.equal(w.record?.backlog, null)
    w.clockMs = NOW - 2 * BUDGET_MS
    for (let i = 0; i < ESCALATION_TICKS; i++) await tick(w)
    assert.equal(w.backlog.length, 2)
  })

  test('stall then deadlock ticks count as one episode', async () => {
    const w = world()
    await tick(w)
    w.table = [CONSUMER, BATCH, PARKED_DISPATCH]
    w.parked = new Set(['fix-p0'])
    await tick(w)
    w.table = [CONSUMER, BATCH]
    await tick(w)
    assert.deepEqual(
      w.ledger.map(r => r.reason),
      ['train_stall', 'train_deadlock_released', 'train_stall'],
    )
    assert.equal(w.backlog.length, 1)
  })
})

describe('real process', () => {
  function fixture(t: { after: (fn: () => void) => void }) {
    const root = mkdtempSync(join(tmpdir(), 'mt-liveness-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repo = join(root, 'repo')
    const state = join(root, 'state')
    const kovoTmp = join(root, 'tmp')
    mkdirSync(join(state, 'merge-logs'), { recursive: true })
    mkdirSync(kovoTmp)
    const g = spawnSync('git', ['init', '-q', '-b', 'main', repo], { encoding: 'utf8' })
    assert.equal(g.status, 0, g.stderr)
    const stale = new Date(Date.now() - 2 * BUDGET_MS) // clock, lock and ticket all past the gate budget
    const lock = join(repo, '.git', 'kovo-dispatch-merge.lock')
    mkdirSync(lock)
    writeFileSync(
      join(lock, 'owner.json'),
      JSON.stringify({ pid: process.pid, host: hostname(), at: stale.toISOString() }),
    )
    const batchLog = join(state, 'merge-logs', 'merge-batch-1.log')
    writeFileSync(batchLog, 'MERGED\n')
    utimesSync(batchLog, stale, stale)
    const queue = {
      schema: 'kovo.merge-train-queue/v1',
      entries: [
        {
          branch: 'agents/a',
          sha: 'a'.repeat(40),
          state: 'queued',
          enqueuedAt: stale.toISOString(),
        },
      ],
    }
    writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify(queue))
    const env = {
      ...process.env,
      HOME: root,
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
      KOVO_TMPDIR: kovoTmp,
    }
    const run = (script: string, ...args: string[]) =>
      spawnSync(process.execPath, [script, ...args, '--repo', repo], {
        encoding: 'utf8',
        env,
        timeout: 20_000,
      })
    return { state, batchLog, run }
  }

  test('the CLI ledgers a stall, escalates on the third tick, and --status shows merge_train_liveness', t => {
    const f = fixture(t)
    for (let i = 1; i <= ESCALATION_TICKS; i++) {
      const r = f.run(CLI, '--json')
      assert.equal(r.status, 0, r.stderr)
      const out = JSON.parse(r.stdout) as { record: LivenessRecord }
      assert.equal(out.record.state, 'stall')
      assert.equal(out.record.streak, i)
    }
    const rows = readFileSync(join(f.state, 'dispatch-rejections.jsonl'), 'utf8').trim().split('\n')
    assert.equal(rows.length, 1)
    const row = JSON.parse(rows[0]) as Record<string, unknown>
    assert.equal(row.reason, 'train_stall')
    assert.equal(row.holderPid, process.pid)
    assert.ok(Array.isArray(row.holderTree))
    const backlog = readFileSync(join(f.state, 'coord-backlog.jsonl'), 'utf8').trim().split('\n')
    assert.equal(backlog.length, 1)
    assert.equal((JSON.parse(backlog[0]) as { urgency: string }).urgency, 'pull')

    const s = f.run(DAEMON, '--status')
    assert.equal(s.status, 0, s.stderr)
    assert.match(
      s.stdout,
      /merge_train_liveness: last_tick=\S+ state=stall idle_s=\d+ streak=3 since=\S+ backlog=\S+/,
    )

    // Progress resumes: the next tick is healthy and writes no row.
    utimesSync(f.batchLog, new Date(), new Date())
    const ok = f.run(CLI, '--json')
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal((JSON.parse(ok.stdout) as { record: LivenessRecord }).record.state, 'progressing')
    assert.equal(
      readFileSync(join(f.state, 'dispatch-rejections.jsonl'), 'utf8').trim().split('\n').length,
      1,
    )
  })
})
