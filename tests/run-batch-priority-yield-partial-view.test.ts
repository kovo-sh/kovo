/**
 * A yielding pool job is never refused on the nodes left over after the yield (exit 69 `pool no eligible node`).
 *
 * `admitPending` drops the nodes a more urgent waiter of another batch is posted on, so `selectNode` may judge only a
 * gate-only node (`kovo-worker-3`, permanent `node_role_gate_only` for a coding-worker) while healthy capable nodes are
 * merely contested. Such a decision is partial: the job waits as `priority_yield`, stays on the admission board with
 * its original wait time, and places once the contest clears. A job every eligible node refuses still fails at once.
 * Real `runBatch` / `admitPending`; injected probe rows, admission board, lease store and clock.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

type Node = { name: string } & Record<string, unknown>
type WaitingJob = { name: string; kind: string; priority: string; pendingSince: number }
type Board = {
  owner: string
  boostMs: number
  wait(job: object, nodes: Node[]): void
  drop(job: object): void
  close(): void
}
type Ledger = { size: number; place(job: object, o: object): unknown; remove(job: object): void }
type Decision = { action: string; reason?: string; behind?: string; node?: string }
type Job = { name: string; exit: number | null; last: string }

// The pool scripts ship no typings.
const lib = (f: string) => import(new URL(`../scripts/${f}`, import.meta.url).href)
const { admitPending, createAdmissionBoard, isUnplaceable } = (await lib(
  'lib/run-batch-admission.mjs',
)) as {
  admitPending(l: Ledger, job: object, view: Node[], board: Board): { decision: Decision }
  createAdmissionBoard(deps: object): Board
  isUnplaceable(decision: Decision, eligible: Node[]): boolean
}
const { createInflightLedger } = (await lib('lib/run-batch-leases.mjs')) as {
  createInflightLedger(deps: object): Ledger
}
const { createMemoryLeaseStore } = (await lib('lib/pool-leases.mjs')) as {
  createMemoryLeaseStore(): object
}
const { parseArgs, runBatch } = (await lib('run-batch.mjs')) as {
  parseArgs(argv: string[], o: object): object
  runBatch(opts: object, deps: object): Promise<{ exitCode: number; jobs: Job[] }>
}

const GB = 1024 * 1024
const up = (name: string): Node => ({
  ...{ name, host: name, local: false, interactive: false, online: true, load1: 0, load5: 0 },
  ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: 110 * GB, hasClaude: true, hasDocker: true },
  ...{ hasKvm: false, heavyProcs: { total: 0 }, diskAvailGb: 500, activeContainers: 0 },
  activeEphemeralContainers: 0,
})
const GATE_ONLY = up('kovo-worker-3')
const CAPABLE = ['node-a', 'node-b', 'node-c'].map(up)
const POOL = [...CAPABLE, GATE_ONLY]
const URGENT = { name: 'urgent', kind: 'coding-worker', priority: 'high' }

function scratch(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-yield-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_POOL_OFF: '',
    CI: '',
  }
  return { dir, env }
}

/** Run `names` as p3 coding-worker jobs over `pool`; `onWait` fires once, on the batch's first POOL_REPROBE. */
async function runP3(t: TestContext, names: string[], pool: Node[], onWait: () => void) {
  const { dir, env } = scratch(t)
  const jobsFile = join(dir, 'jobs.json')
  const job = { kind: 'coding-worker', priority: 'p3', cmd: 'false', remoteCmd: 'true' }
  writeFileSync(jobsFile, JSON.stringify(names.map(name => ({ name, ...job }))))
  const args = ['--pool', 'remote', '--jobs-file', jobsFile, '--log-dir', join(dir, 'logs')]
  const opts = parseArgs(args, { env })
  let err = ''
  let fired = false
  const stderr = {
    write(c: string) {
      err += c
      if (!fired && /POOL_REPROBE/.test(c)) {
        fired = true
        onWait()
      }
      return true
    },
  }
  const signals = new EventEmitter()
  const guard = setTimeout(() => signals.emit('SIGTERM'), 4_000)
  const res = await runBatch(opts, {
    ...{ env, stderr, stdout: { write: () => true }, signalTarget: signals, poolPollMs: 20 },
    poolNodes: pool.map(n => ({ name: n.name, host: n.name })),
    probePool: async () => ({ nodes: pool }),
    localDisabled: async () => true,
    inflightLedger: createInflightLedger({ env, stderr, store: createMemoryLeaseStore() }),
    admissionBoard: createAdmissionBoard({ env, stderr, dir: null }),
  })
  clearTimeout(guard)
  return { res, err }
}

/** A `high` waiter of another batch posted on every capable node. */
function contestCapable(t: TestContext, now: () => number = Date.now) {
  const board = createAdmissionBoard({ env: {}, dir: null, now })
  t.after(() => board.close())
  board.wait({ ...URGENT, pendingSince: now() }, CAPABLE)
  return board
}

for (const names of [['solo'], ['one', 'two', 'three']])
  test(`run-batch: ${names.length} p3 job(s) wait as priority_yield beside a gate-only node, then place`, async t => {
    const urgent = contestCapable(t)
    const { res, err } = await runP3(t, names, POOL, () => urgent.drop(URGENT))
    assert.match(err, /POOL_WAIT reason=priority_yield behind=urgent:high running=0/)
    assert.deepEqual(
      res.jobs.map(j => j.exit),
      names.map(() => 0),
      err,
    )
    assert.equal(res.exitCode, 0, err)
  })

test('run-batch: every eligible node judged and refusing permanently fails at once with exit 69', async t => {
  const { res, err } = await runP3(t, ['one', 'two'], [GATE_ONLY], () => {})
  assert.deepEqual(
    res.jobs.map(j => j.exit),
    [69, 69],
    err,
  )
  assert.match(res.jobs[0]?.last ?? '', /kovo-worker-3=node_role_gate_only/)
  assert.doesNotMatch(err, /POOL_WAIT/)
})

test('admitPending: the yielding job keeps its original wait time, so the age boost ends the yield', t => {
  let now = 0
  const clock = () => now
  const urgent = contestCapable(t, clock)
  const board = createAdmissionBoard({ env: {}, dir: null, now: clock })
  t.after(() => board.close())
  const ledger = createInflightLedger({ env: {}, store: createMemoryLeaseStore(), now: clock })
  const job: WaitingJob = { name: 'aged', kind: 'coding-worker', priority: 'low', pendingSince: 0 }
  t.after(() => ledger.remove(job))
  const first = admitPending(ledger, job, POOL, board).decision
  assert.deepEqual(first, { action: 'wait', reason: 'priority_yield', behind: 'urgent:high' })

  // The job is on the board: a less urgent (fresh `low`, once `aged` is boosted) job of another batch yields to it.
  now = board.boostMs * 3
  urgent.wait({ ...URGENT, pendingSince: now }, CAPABLE)
  const other = createAdmissionBoard({ env: {}, dir: null, now: clock })
  t.after(() => other.close())
  const fresh = { ...job, name: 'fresh', pendingSince: now }
  assert.equal(admitPending(ledger, fresh, POOL, other).decision.behind, 'aged:low')

  // Boosted past the fresh `high` waiter: no longer contested, it places.
  assert.equal(admitPending(ledger, job, POOL, board).decision.action, 'place')
})

test('admitPending: a permanent ledger fault under a contest still ends the job', t => {
  contestCapable(t)
  const board = createAdmissionBoard({ env: {}, dir: null })
  t.after(() => board.close())
  const fault = { action: 'wait', reason: 'ledger_fault' }
  const ledger = { size: 0, place: () => ({ decision: fault, lease: null }), remove: () => {} }
  const job = { name: 'faulted', kind: 'coding-worker', priority: 'low' }
  const { decision } = admitPending(ledger, job, POOL, board)
  assert.equal(decision.reason, 'ledger_fault')
  assert.equal(isUnplaceable(decision, POOL), true)
})
