/**
 * run-batch's shared admission waiting board (scripts/lib/run-batch-admission.mjs) is written through the same guarded
 * writer as the pool-leases ledger (run-batch-leases guardedPoolWrite). admitPending used to read / post / take down
 * board entries outside that guard, so ONE transient fs errno on the board threw out of schedulePool and ended the
 * whole batch as POOL-ERROR, killing every running job. Now:
 *  - a failed post (capacity wait) is logged; the job still waits and is re-posted on its next re-probe;
 *  - an unreadable board is the guarded read's `ledger_error` wait (re-probed), never a placement past it;
 *  - a failed take-down is kept and retried before the next board operation / at close;
 *  - end to end (real scripts/run-batch.mjs, ssh-shim node probe): a blocked board dir parks the job as a
 *    `ledger_error` wait and admits it on the first re-probe after the board clears (exit 0, no POOL-ERROR).
 * Faults are real fs errnos (EISDIR / ENOTDIR) under the gitignored `.kovo/` scratch dir. < 5s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPTS = join(REPO_ROOT, 'scripts')
const mod = async (f: string) => import(pathToFileURL(join(SCRIPTS, f)).href)
const { ADMISSION_WAIT_REASONS, admitPending, createAdmissionBoard } = await mod(
  'lib/run-batch-admission.mjs',
)
const { LEDGER_ERROR_REASON } = await mod('lib/run-batch-leases.mjs')
const { CAPACITY_WAIT_REASONS } = await mod('pool-scheduler.mjs')

const NODE = 'headless-a'

function scratch(t: TestContext) {
  const root = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(root, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(root, 'rb-board-fault-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function boardAt(dir: string) {
  const lines: string[] = []
  const board = createAdmissionBoard({
    env: {},
    dir,
    stderr: { write: (m: string) => void lines.push(m) },
  })
  return { board, lines, entry: (job: string) => join(dir, `${board.owner}.${job}.json`) }
}

/** Ledger whose every place is a capacity wait (the decision that posts the job on the board). */
const saturated = () => {
  const calls: unknown[] = []
  const decision = { action: 'wait', reason: CAPACITY_WAIT_REASONS[0] }
  return { calls, size: 0, place: (job: unknown) => (calls.push(job), { decision, lease: null }) }
}
const view = [{ name: NODE }]

test('a board post lost to an fs errno is logged; the job still waits (no throw into the scheduler)', t => {
  const dir = scratch(t)
  const { board, lines, entry } = boardAt(dir)
  mkdirSync(entry('job-a')) // the rename onto it fails with EISDIR
  const job = { name: 'job-a', kind: 'coding-worker', pendingSince: 0 }
  const res = admitPending(saturated(), job, view, board)
  assert.equal(res.decision.reason, CAPACITY_WAIT_REASONS[0])
  assert.match(lines.join(''), /POOL_PRIORITY post failed job=\S+\.job-a /)
  assert.deepEqual(
    readdirSync(dir).filter(n => n.endsWith('.tmp')),
    [],
    'the failed post left no tmp file',
  )
  rmSync(entry('job-a'), { recursive: true })
  admitPending(saturated(), job, view, board)
  assert.ok(existsSync(entry('job-a')), 're-posted on the next re-probe')
  board.close()
  assert.equal(existsSync(entry('job-a')), false)
})

test('an unreadable board is a re-probed ledger_error wait, never a placement past it', t => {
  const file = join(scratch(t), 'waiters')
  writeFileSync(file, '') // readdir -> ENOTDIR
  const { board, lines } = boardAt(file)
  const ledger = saturated()
  const res = admitPending(ledger, { name: 'job-b', kind: 'coding-worker' }, view, board)
  assert.deepEqual(res.decision, { action: 'wait', reason: LEDGER_ERROR_REASON })
  assert.ok(ADMISSION_WAIT_REASONS.includes(res.decision.reason))
  assert.equal(ledger.calls.length, 0, 'no placement without the priority board')
  assert.match(lines.join(''), /POOL_PRIORITY read failed job=\S+\.job-b \(ENOTDIR/)
})

test('a failed take-down is retried before the next board operation and at close', t => {
  const dir = scratch(t)
  const { board, lines, entry } = boardAt(dir)
  const job = { name: 'job-c', kind: 'coding-worker', pendingSince: 0 }
  board.wait(job, view)
  rmSync(entry('job-c'))
  mkdirSync(entry('job-c')) // unlink -> EISDIR
  board.drop(job)
  assert.match(lines.join(''), /POOL_PRIORITY drop failed job=\S+\.job-c /)
  rmSync(entry('job-c'), { recursive: true })
  writeFileSync(entry('job-c'), '{}') // a stale entry still on the board
  board.close()
  assert.equal(existsSync(entry('job-c')), false, 'the retried take-down removed it')
})

/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const FREE_NODE = `1 1 16 ${64 << 20} ${48 << 20} 1 1 0 0 ${500 << 20} 0 0 0`

test('CLI: a blocked board dir parks the job as ledger_error and admits it once the board clears', async t => {
  const dir = scratch(t)
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, `#!/bin/sh\necho "${FREE_NODE}"\n`)
  chmodSync(ssh, 0o755)
  const leases = join(dir, 'pool-leases.json')
  writeFileSync(leases, JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }))
  const blocker = join(dir, 'pool-admission-waiters')
  writeFileSync(blocker, '') // the board dir is a regular file: every board read fails ENOTDIR
  const jobs = join(dir, 'jobs.json')
  const job = { name: 'scan-job', kind: 'bench-scan', cmd: 'false', remoteCmd: ': > "$MARK"' }
  writeFileSync(jobs, JSON.stringify([job]))
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    PATH: `${dir}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: NODE, host: NODE }]),
    KOVO_POOL_OFF: '',
    CI: '',
    MARK: join(dir, 'started'),
  })
  const args = ['--pool', 'auto', '--pool-poll-sec', '1', '--jobs-file', jobs]
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [join(SCRIPTS, 'run-batch.mjs'), ...args, '--log-dir', join(dir, 'logs')],
    { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let out = ''
  let parked: () => void = () => {}
  const waiting = new Promise<void>(r => (parked = r))
  const onData = (c: Buffer) => {
    out += c
    if (/POOL_WAIT reason=ledger_error/.test(out)) parked()
  }
  child.stdout?.on('data', onData)
  child.stderr?.on('data', onData)
  const code = new Promise<number | null>(r => child.on('close', c => (parked(), r(c))))
  const killer = setTimeout(() => child.kill('SIGKILL'), 4500)
  await waiting
  assert.match(out, /POOL_PRIORITY read failed job=\S+\.scan-job \(ENOTDIR/)
  assert.doesNotMatch(out, /POOL-ERROR/)
  rmSync(blocker)
  const exit = await code
  clearTimeout(killer)
  assert.equal(exit, 0, out)
  assert.ok(existsSync(join(dir, 'started')), 'the job ran once the board cleared')
  assert.match(out, new RegExp(`POOL_ADMIT job=scan-job node=${NODE}`))
})
