/**
 * The merge lock holder never waits on a child dispatch (12-18 train freeze: merge-batch held the merge lock while
 * awaiting a parked flaky fix dispatcher's start marker; every other consumer cycle logged LOCK_BUSY).
 *
 * Real processes end to end: `scripts/merge-batch.mjs` against a sandbox repo whose stub `scripts/kovo-dispatch.mjs`
 * stays alive WITHOUT printing its start marker (a back-pressure-parked dispatcher), `scripts/merge-queue-daemon.mjs
 * --flaky-sweep` as the next sweep outside the lock, and `scripts/check-merge-lock-no-child-wait.mts` over the live
 * tree plus a fixture with an injected in-lock `awaitStart`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'
import {
  foldFlakyLedger,
  appendFlakyRows,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import { settleFlakyStarts } from '../scripts/lib/flaky-test-dispatch.mts'
import { START_MARKER } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { pidAlive } from '../scripts/lib/pid-claim.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FILE = 'tests/parked-race.test.ts'
const STREAM = 'fix-flaky-parked-race'
const sha = (c: string) => c.repeat(40)
const EMPTY_QUARANTINE = `${JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] })}\n`

test('a dispatcher that never starts: merge-batch releases the merge lock and settles; the next sweep verifies the start', async t => {
  const s = flakyMergeBatchSandbox(t, { availGb: 32, holdStart: true })
  mkdirSync(join(s.repo, 'tests'))
  writeFileSync(join(s.repo, 'tests', 'QUARANTINE.json'), EMPTY_QUARANTINE)
  s.git('add', '-A')
  s.commit('quarantine doc') // the daemon sweep reads main's quarantine doc
  s.seed(FILE, [sha('a'), sha('b')])
  const lockDir = join(s.repo, '.git', 'kovo-dispatch-merge.lock')

  const err = s.mergeBatch() // exits 0 (asserted) with the dispatcher still parked
  assert.match(err, new RegExp(`FLAKY_SPAWNED test=${FILE} stream=${STREAM} pid=\\d+`))
  assert.doesNotMatch(err, /FLAKY_OWNED|FLAKY_UNOWNED/, 'no start verdict inside the locked run')
  const [attempt, ...more] = s.dispatched()
  assert.ok(attempt, 'the attempt is ledgered at spawn')
  assert.equal(more.length, 0)
  assert.ok(pidAlive(attempt.pid), 'the parked dispatcher outlives the run that spawned it')
  assert.equal(
    existsSync(lockDir),
    false,
    'the merge lock was released, not held for the dispatcher',
  )
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_dispatched').length, 0)

  // Another consumer cycle takes the free lock at once; the live parked dispatcher still owns the test.
  const again = s.mergeBatch()
  assert.match(
    again,
    new RegExp(`FLAKY_START_PENDING test=${FILE} stream=${STREAM} pid=${attempt.pid}`),
  )
  assert.equal(s.dispatched().length, 1, 'never a second worker while the parked one lives')

  // The next sweep, outside the lock, reads the start marker once back-pressure releases the dispatcher.
  const pending = s.script('merge-queue-daemon.mjs', ['--flaky-sweep'])
  assert.equal(pending.status, 0, pending.stderr)
  assert.match(pending.stderr, /FLAKY_START_PENDING/)
  s.releaseStart()
  const log = join(s.stateDir, 'merge-logs', `flaky-dispatch-${STREAM}.log`)
  while (!readFileSync(log, 'utf8').includes(START_MARKER))
    await new Promise(r => setTimeout(r, 50))
  const swept = s.script('merge-queue-daemon.mjs', ['--flaky-sweep'])
  assert.equal(swept.status, 0, swept.stderr)
  assert.match(
    swept.stderr,
    new RegExp(`FLAKY_OWNED test=${FILE} stream=${STREAM} pid=${attempt.pid}`),
  )
  const owned = readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_dispatched')
  assert.deepEqual(
    owned.map(r => (r.kind === 'flaky_dispatched' ? [r.test, r.pid] : [])),
    [[FILE, attempt.pid]],
  )
  assert.equal(foldFlakyLedger(readFlakyRows(s.stateDir)).get(FILE)?.startPending, null)
})

test('start verification: an older attempt marker never counts; a dead unstarted dispatcher is ledgered and loses ownership', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-lock-wait-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const log = join(stateDir, 'dispatch.log')
  writeFileSync(log, `${START_MARKER}older attempt\n`) // a previous attempt's marker, before this attempt's offset
  const logOffset = readFileSync(log).length
  const child = spawnSync(
    process.execPath,
    ['-e', 'console.log("[kovo-dispatch] PREFLIGHT_FAILED lease")'],
    {
      encoding: 'utf8',
    },
  )
  appendFileSync(log, child.stdout) // its whole life, past this attempt's offset; it has exited
  const prior = { stream: STREAM, pid: 2 ** 22 + 7, ts: '2026-12-18T00:00:00.000Z' }
  appendFlakyRows(stateDir, [
    { kind: 'flaky_dispatched', test: FILE, stream: STREAM, pid: prior.pid, log, ts: prior.ts },
    {
      kind: 'flaky_spawned',
      test: FILE,
      stream: STREAM,
      pid: child.pid,
      log,
      logOffset,
      ts: '2026-12-18T01:00:00.000Z',
    },
  ])
  const lines: string[] = []
  const deps = { isAlive: pidAlive, say: (l: string) => lines.push(l), now: () => new Date() }
  const [verdict, ...rest] = settleFlakyStarts(stateDir, deps)
  assert.equal(rest.length, 0)
  assert.equal(verdict?.kind, 'failed', 'the old attempt marker never speaks for this one')
  assert.notEqual(verdict?.kind, 'started')
  assert.match(
    lines.join('\n'),
    /FLAKY_UNOWNED .*exited before its start marker: \[kovo-dispatch\] PREFLIGHT_FAILED lease/,
  )
  const state = foldFlakyLedger(readFlakyRows(stateDir)).get(FILE)
  assert.deepEqual(
    state?.owner,
    prior,
    'the failed attempt hands ownership back to the owner before it',
  )
  assert.equal(state?.startPending, null)
  assert.deepEqual(settleFlakyStarts(stateDir, deps), [], 'one verdict per attempt')
})

/** Minimal tree: the two lock acquires, a child-start wait, and a merge-batch whose locked run reaches `call`. */
function fixture(dir: string, locked: string, unlocked: string): void {
  const put = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  put(
    'scripts/lib/kovo-dispatch-merge-lock.mjs',
    `async function acquireMergeLock(dir) { return dir }
export async function withMergeLock(dir, fn) {
  await acquireMergeLock(dir)
  return fn(dir)
}
`,
  )
  put(
    'scripts/lib/merge-train-queue.mjs',
    `export function acquireQueueLock(p) { return { release() {}, p } }
export function withQueue(file, mutate) {
  const lock = acquireQueueLock(file)
  try { return mutate(file) } finally { lock.release() }
}
`,
  )
  put(
    'scripts/lib/post-merge-p0-dispatch.mts',
    `import { type ChildProcess } from 'node:child_process'
export function awaitStart(child: ChildProcess, log: string): Promise<boolean> {
  return new Promise(settle => child.once('exit', () => settle(log.length > 0)))
}
`,
  )
  put(
    'scripts/lib/fix-dispatch.mts',
    `import { spawn } from 'node:child_process'
import { awaitStart } from './post-merge-p0-dispatch.mts'
export async function dispatchFix(): Promise<number> {
  const child = spawn('true', [], { detached: true })
  ${locked}
  return child.pid ?? 0
}
export async function sweepStarts(): Promise<boolean> {
  ${unlocked}
  return true
}
`,
  )
  put(
    'scripts/merge-batch.mjs',
    `import { withMergeLock } from './lib/kovo-dispatch-merge-lock.mjs'
import { dispatchFix, sweepStarts } from './lib/fix-dispatch.mts'
const tracker = () => ({ finish: () => dispatchFix() })
async function runBatch() {
  const flaky = tracker()
  return flaky.finish()
}
export async function runMergeBatch(dir) {
  const run = () => runBatch()
  const value = await withMergeLock(dir, run)
  await sweepStarts()
  return value
}
`,
  )
}

const guard = (cwd: string) =>
  spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'check-merge-lock-no-child-wait.mts'), '--cwd', cwd],
    {
      encoding: 'utf8',
      timeout: 120_000,
    },
  )

test('static guard: an injected in-lock awaitStart fails; the same wait outside the lock and the live tree pass', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const inLock = join(dir, 'in-lock')
  fixture(inLock, 'await awaitStart(child, "log")', '')
  const bad = guard(inLock)
  assert.equal(bad.status, 1, bad.stdout + bad.stderr)
  assert.match(
    bad.stderr,
    /MERGE_LOCK_CHILD_WAIT scripts\/lib\/kovo-dispatch-merge-lock\.mjs:\d+ withMergeLock -> scripts\/merge-batch\.mjs:\d+ run -> .*runBatch -> .*dispatchFix -> scripts\/lib\/post-merge-p0-dispatch\.mts:\d+ awaitStart/,
  )

  // Clean twin: the detached spawn is never awaited under the lock; the sweep after release may wait.
  const twin = join(dir, 'twin')
  fixture(twin, '', 'await awaitStart(spawn("true", []), "log")')
  const clean = guard(twin)
  assert.equal(clean.status, 0, clean.stdout + clean.stderr)
  assert.doesNotMatch(clean.stderr, /MERGE_LOCK_CHILD_WAIT/)

  // Fail closed: a tree without the lock acquires cannot be checked.
  rmSync(join(twin, 'scripts', 'lib', 'merge-train-queue.mjs'))
  const blind = guard(twin)
  assert.equal(blind.status, 1)
  assert.match(
    blind.stderr,
    /MERGE_LOCK_ACQUIRE_MISSING scripts\/lib\/merge-train-queue\.mjs::acquireQueueLock/,
  )

  const live = guard(ROOT)
  assert.equal(live.status, 0, live.stdout + live.stderr)
  assert.match(live.stdout, /check-merge-lock-no-child-wait: OK/)
})
