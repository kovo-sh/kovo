/**
 * recall-merge-sweeper: a whole merge-batch run that gated NO head is an environment fault, never charged to every
 * batched head (merge-infra-verdict runFaultRow). Two such runs: merge-batch could not be spawned at all, and the
 * sweeper's own shutdown (a stop signal during the sweep) killed it. Each used to spend one RETRY_BUDGET slot on every
 * batched head, so a sweeper host with a fork failure (or a few restarts) blocked the whole ready queue
 * `retry_budget_exhausted`. Clean twin: a merge-batch that ran and crashed with no stop pending is still one head
 * fault (recall-merge-sweeper-no-verdict-budget.test.ts). Real defaultExecMergeBatch over an injected spawn. < 1s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sw = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'recall-merge-sweeper.mjs')).href)
const { RETRY_BUDGET } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-infra-verdict.mts')).href
)

type Item = Record<string, unknown>

function setup(t: TestContext) {
  const scratch = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'recall-sweeper-env-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const queue = join(dir, 'recall-queue.json')
  const items = [
    { stream: 'a', status: 'ready_to_merge' },
    { stream: 'b', status: 'ready_to_merge' },
  ]
  writeFileSync(queue, JSON.stringify({ items }))
  const read = () => (JSON.parse(readFileSync(queue, 'utf8')) as { items: Item[] }).items
  return { dir, stateDir, queue, read }
}

const fakeGit = {
  resolve: (_repo: string, ref: string) => ({ kind: 'ok', sha: `sha-${ref}` }),
  aheadCount: () => 1,
}

/** A child_process stand-in: `error` (spawn failure) or `close` with a signal, on the next tick. */
function fakeChild(emit: (c: EventEmitter) => void) {
  return () => {
    const child = Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
    })
    setImmediate(() => emit(child))
    return child
  }
}

const unchargedEveryHead = (items: Item[]) =>
  items.map(it => [it.status, it.infraFaults ?? 0, it.sweepAttempts ?? 0])

test('merge-batch that cannot be spawned is never charged to the batched heads', async t => {
  const env = setup(t)
  const spawnFn = fakeChild(c =>
    c.emit('error', Object.assign(new Error('spawn EAGAIN'), { code: 'EAGAIN' })),
  )
  for (let i = 0; i < RETRY_BUDGET + 1; i += 1) {
    const s = await sw.sweepOnce({
      queue: env.queue,
      stateDir: env.stateDir,
      repo: env.dir,
      gitOps: fakeGit,
      execMergeBatch: (a: Record<string, unknown>) => sw.defaultExecMergeBatch({ ...a, spawnFn }),
    })
    assert.equal(s.action, 'ERROR')
    assert.match(s.error, /merge-batch: spawn failed: spawn EAGAIN/)
  }
  assert.deepEqual(unchargedEveryHead(env.read()), [
    ['ready_to_merge', 0, 0],
    ['ready_to_merge', 0, 0],
  ])
})

test("a merge-batch killed by the sweeper's own shutdown is never charged; a crash with no stop pending is", async t => {
  const env = setup(t)
  const STOP = 'kovo-test-sweeper-stop' // runLoop's stop listener, without a real OS signal
  let stopDuringRun = true
  const spawnFn = fakeChild(c => {
    if (stopDuringRun) process.emit(STOP) // the stop reaches the sweeper while merge-batch runs
    c.emit('close', null, 'SIGTERM')
  })
  const opts = {
    queue: env.queue,
    stateDir: env.stateDir,
    repo: env.dir,
    gitOps: fakeGit,
    intervalSec: 0.001,
    execMergeBatch: (a: Record<string, unknown>) => sw.defaultExecMergeBatch({ ...a, spawnFn }),
  }
  const run = await sw.runLoop(opts, { log: () => {}, signals: [STOP] })
  assert.deepEqual(run, { sweeps: 1, stopped: true })
  assert.deepEqual(unchargedEveryHead(env.read()), [
    ['ready_to_merge', 0, 0],
    ['ready_to_merge', 0, 0],
  ])
  stopDuringRun = false
  const s = await sw.sweepOnce(opts)
  assert.match(s.error, /merge-batch: killed by SIGTERM/)
  assert.deepEqual(
    env.read().map(it => it.infraFaults),
    [1, 1],
    'clean twin: a crash with no stop pending is one head fault',
  )
})
