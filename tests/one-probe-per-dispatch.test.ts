/**
 * All waiting jobs of one dispatch share one look at the pool (scripts/lib/shared-pool-probe.mts), over a scripted `ssh`
 * that logs every start (tests/helpers/waiting-dispatch.ts):
 *  - the real `kovo-dispatch.mjs --dag` with 20 waiting jobs: a release costs one ssh per node, not per job;
 *  - batches sharing one ledger and one cache as `--dag` runs them: a freed node goes to the most urgent waiter, one
 *    freed slot starts one job, a release during a running look is not lost, and a node that hangs holds up nobody who
 *    cannot run on it;
 *  - each look asks the registry for every machine's lifecycle (pool-registry `withCurrentLifecycle`): one drained while
 *    a real dispatch waits gets nothing although it has room, and gets the job once it is back online;
 *  - the reader's rules: what is shared, what is probed again, and a probe that throws.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { poolConfigPath, withCurrentLifecycle } from '../scripts/lib/pool-registry.mts'
import { DEFAULT_SSH_TIMEOUT_MS } from '../scripts/lib/pool-ssh-exec.mts'
import { createPoolProbeCache, type Probe } from '../scripts/lib/shared-pool-probe.mts'
import { startForTest } from './helpers/spawn-async.ts'
import { dispatchArgs, waitingPool, type WaitingPool } from './helpers/waiting-dispatch.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const RELEASE = `${JSON.stringify({ v: 1, ts: 1, type: 'release', node: 'node-0' })}\n`
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-one-probe-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
async function until(what: string, ms: number, ok: () => boolean, log: () => string) {
  const t0 = Date.now()
  while (!ok()) {
    assert.ok(Date.now() - t0 < ms, `timed out: ${what}\n${log()}`)
    await sleep(25)
  }
  return Date.now() - t0
}
const count = (text: string, part: string | RegExp): number => text.split(part).length - 1
const announceRelease = (pool: WaitingPool) =>
  appendFileSync(pool.env.KOVO_POOL_EVENTS_PATH!, RELEASE)

test('a real dispatch with 20 waiting jobs: a release costs one ssh per node, not per job', async t => {
  const root = scratch(t)
  const pool = waitingPool(root, 3)
  const { repo, argv } = dispatchArgs(root, pool.env, 20)
  const dispatcher = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
  const run = startForTest(t, process.execPath, [dispatcher, ...argv, '--verbose'], {
    cwd: repo,
    env: pool.env,
  })
  const waiting = () => count(run.output(), 'POOL_WAIT ') === 20
  await until('20 jobs wait', 90_000, waiting, run.output)
  for (const probes of [1, 2]) {
    await sleep(500)
    const before = pool.sshStarts().length
    announceRelease(pool)
    const looked = () => count(run.output(), `probes=${probes} `) === 20
    await until(`every job looked again (${probes})`, 15_000, looked, run.output)
    const looks = (pool.sshStarts().length - before) / pool.nodes.length
    // One look for the release; a second one only when a job's own timed re-check falls into this round.
    assert.ok(looks >= 1 && looks <= 2, `${looks} looks for one release`)
  }
  assert.deepEqual(pool.placed(), [])
})

type Batch = Promise<{ exitCode: number }>
// A literal import, so the test graph sees it; the declarations of run-batch.mjs do not cover these.
const runBatchModule: unknown = await import('../scripts/run-batch.mjs')
const { createInflightLedger, parseArgs, runBatch } = runBatchModule as {
  createInflightLedger(o: object): object
  parseArgs(argv: string[], o: object): object
  runBatch(opts: object, deps: object): Batch
}

/** One batch per job over one ledger and one probe cache, as `kovo-dispatch --dag` runs its nodes. */
function batches(t: TestContext, root: string, pool: WaitingPool, jobs: readonly object[]) {
  const sshBin = process.env.KOVO_SSH_BIN
  process.env.KOVO_SSH_BIN = pool.env.KOVO_SSH_BIN // sshExec reads its own process's environment
  const started = join(root, 'started')
  const { env } = pool
  let err = ''
  const stderr = { write: (c: string) => ((err += c), true) }
  const signalTarget = new EventEmitter()
  signalTarget.setMaxListeners(0)
  const shared = {
    ...{ env, stderr, signalTarget, stdout: { write: () => true }, killGraceMs: 200 },
    inflightLedger: createInflightLedger({ env, stderr }),
    poolProbeCache: createPoolProbeCache(),
  }
  const running = jobs.map((job, i) => {
    const file = join(root, `jobs-${i}.json`)
    const remoteCmd = `echo "$JOB $KOVO_POOL_NODE" >> '${started}'; exec sleep 60`
    const row = { name: `j${i}`, kind: 'coding-worker', cmd: 'false', ...job }
    writeFileSync(
      file,
      JSON.stringify([{ ...row, remoteCmd: remoteCmd.replace('$JOB', row.name) }]),
    )
    const args = ['--pool', 'remote', '--jobs-file', file, '--log-dir', join(root, 'logs')]
    return runBatch(parseArgs(args, { env }), shared)
  })
  t.after(async () => {
    signalTarget.emit('SIGTERM')
    await Promise.all(running)
    if (sshBin === undefined) delete process.env.KOVO_SSH_BIN
    else process.env.KOVO_SSH_BIN = sshBin
  })
  const log = () => err
  return {
    log,
    allWait: () => until('all wait', 20_000, () => count(err, 'POOL_WAIT ') === jobs.length, log),
    started: () =>
      existsSync(started) ? readFileSync(started, 'utf8').split('\n').filter(Boolean) : [],
  }
}

test('a freed node goes to the most urgent waiter, and one freed slot starts one job', async t => {
  const root = scratch(t)
  const pool = waitingPool(root, 3)
  const jobs = Array.from({ length: 20 }, (_, i) => (i === 13 ? { priority: 'critical' } : {}))
  const run = batches(t, root, pool, jobs)
  await run.allWait()
  pool.free('node-1')
  await until('the critical job runs', 10_000, () => run.started().length > 0, run.log)
  assert.deepEqual(run.started(), ['j13 node-1'])
  await sleep(1_000) // every other waiter has judged the same look by now
  assert.deepEqual(run.started(), ['j13 node-1'], 'no second job on the slot')
  pool.free('node-2')
  await until('a second job runs', 10_000, () => run.started().length > 1, run.log)
  await sleep(1_000)
  assert.equal(run.started().length, 2, run.started().join(', '))
  assert.match(run.started()[1]!, / node-2$/)
  assert.equal(pool.placed().length, 2)
})

test('a release during a running look is looked at again, once for everyone', async t => {
  const root = scratch(t)
  const pool = waitingPool(root, 2, 1_000)
  const run = batches(
    t,
    root,
    pool,
    Array.from({ length: 10 }, () => ({})),
  )
  await run.allWait()
  const before = pool.sshStarts().length
  announceRelease(pool)
  await until('a look runs', 5_000, () => pool.sshStarts().length === before + 2, run.log)
  await sleep(300) // both nodes have read their load: this look cannot see what is freed now
  pool.free('node-1')
  await until('placed', 5_000, () => run.started().length === 1, run.log)
  assert.match(run.started()[0]!, / node-1$/)
  assert.equal(pool.sshStarts().length, before + 4, 'the running look and one more')
})

test('a node that hangs does not hold up a job that cannot run on it', async t => {
  const root = scratch(t)
  const pool = waitingPool(root, 2)
  const run = batches(t, root, pool, [{}, { nodes: ['node-1'] }])
  await run.allWait()
  pool.hang('node-0')
  pool.free('node-1')
  const ms = await until('placed', 20_000, () => run.started().length === 1, run.log)
  assert.deepEqual(run.started(), ['j1 node-1'])
  assert.ok(ms < DEFAULT_SSH_TIMEOUT_MS, `placed after ${ms} ms, behind the hanging node`)
})

/** A cache over a counted probe that answers when told to, on a clock the test moves. */
function rig(t: TestContext) {
  const path = join(scratch(t), 'events.jsonl')
  writeFileSync(path, '')
  const clock = { now: 0 }
  const cache = createPoolProbeCache(() => clock.now)
  const calls: string[][] = []
  const probe: Probe = async nodes => {
    calls.push(nodes.map(n => n.name))
    return { nodes: nodes.map(n => ({ name: n.name })) }
  }
  const nodes = (...names: string[]) => names.map(name => ({ name }))
  return {
    clock,
    calls,
    probe,
    nodes,
    reader: () => cache.reader({ KOVO_POOL_EVENTS_PATH: path }),
    release: () => appendFileSync(path, RELEASE),
  }
}

test('reader: concurrent and fresh looks are shared per node; an expired one is not', async t => {
  const r = rig(t)
  const [a, b] = [r.reader(), r.reader()]
  const [one, two] = await Promise.all([
    a.read(r.nodes('x', 'y'), r.probe, 100),
    b.read(r.nodes('y', 'z'), r.probe, 100),
  ])
  assert.deepEqual(r.calls, [['x', 'y'], ['z']])
  assert.deepEqual([one.nodes, two.nodes], [r.nodes('x', 'y'), r.nodes('y', 'z')])
  r.clock.now = 99
  await b.read(r.nodes('x', 'y', 'z'), r.probe, 100)
  assert.equal(r.calls.length, 2)
  r.clock.now = 100
  await b.read(r.nodes('x'), r.probe, 100)
  assert.deepEqual(r.calls.slice(2), [['x']])
})

test('reader: a woken reader never gets the look it was refused on, but takes a newer one', async t => {
  const r = rig(t)
  const [a, b] = [r.reader(), r.reader()]
  const x = r.nodes('x')
  await Promise.all([a.read(x, r.probe, 100), b.read(x, r.probe, 100)])
  a.invalidate()
  await a.read(x, r.probe, 100)
  assert.equal(r.calls.length, 2, 'a looks again')
  b.invalidate()
  await b.read(x, r.probe, 100)
  assert.equal(r.calls.length, 2, "b takes a's new look")
  r.release()
  b.invalidate()
  a.invalidate()
  await b.read(x, r.probe, 100)
  await a.read(x, r.probe, 100)
  assert.equal(r.calls.length, 3, 'one look for the release')
  await b.read(x, r.probe, 100)
  r.release()
  await r.reader().read(x, r.probe, 100)
  assert.equal(r.calls.length, 4, 'a look from before a release answers no newcomer')
})

test('reader: a probe that throws fails its readers, and the next read probes again', async t => {
  const r = rig(t)
  const [a, b] = [r.reader(), r.reader()]
  const x = r.nodes('x')
  const broken: Probe = async () => {
    throw new Error('no ssh')
  }
  const both = await Promise.allSettled([a.read(x, broken, 100), b.read(x, r.probe, 100)])
  assert.deepEqual(
    both.map(s => s.status),
    ['rejected', 'rejected'],
  )
  assert.deepEqual((await b.read(x, r.probe, 100)).nodes, x)
})

test('a machine drained while a job waits gets nothing, and gets the job once it is back', async t => {
  const root = scratch(t)
  const pool = waitingPool(root, 2)
  const { KOVO_COMPUTE_POOL: _inline, ...env } = pool.env // the registry is the file, as on the real host
  const registry = poolConfigPath(env)
  mkdirSync(dirname(registry), { recursive: true })
  const setState = (state: 'online' | 'draining') =>
    writeFileSync(
      registry,
      JSON.stringify([
        { name: 'local', disabled: true },
        { name: 'node-0', host: 'node-0' },
        { name: 'node-1', host: 'node-1', state },
      ]),
    )
  setState('online')
  const { repo, argv } = dispatchArgs(root, env, 1)
  const run = startForTest(
    t,
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs'), ...argv, '--verbose'],
    {
      cwd: repo,
      env,
    },
  )
  const looks = () => pool.sshStarts().filter(h => h === 'node-1').length
  await until('the job waits', 90_000, () => run.output().includes('POOL_WAIT '), run.output)

  setState('draining')
  const before = looks()
  pool.free('node-1') // room and a wake-up: only its lifecycle keeps the job away
  await until('the job looked again', 15_000, () => looks() > before, run.output)
  await sleep(1_500)
  assert.deepEqual(pool.placed(), [], 'a draining machine takes no new job')

  setState('online')
  announceRelease(pool)
  await until('the job runs', 15_000, () => pool.placed().length > 0, run.output)
  assert.match(pool.placed()[0]!, /^node-1 /)
})

test('only the lifecycle is re-read, and only of machines the registry names', () => {
  const env = {
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'a', host: 'a', state: 'draining' },
      { name: 'b', host: 'b' },
    ]),
  }
  const nodes = [
    { name: 'a', gateDisabled: true },
    { name: 'b', state: 'draining' as const },
    { name: 'c', state: 'draining' as const },
  ]
  const now = withCurrentLifecycle(nodes, { env })
  assert.deepEqual(
    now.map(n => [n.name, n.state]),
    [
      ['a', 'draining'],
      ['b', undefined],
      ['c', 'draining'],
    ],
  )
  assert.equal((now[0] as { gateDisabled?: boolean }).gateDisabled, true)
})

test('a machine that became tests-only while a job waits takes nothing more from the old list', () => {
  const entry = { name: 'a', host: 'a', testsOnly: true }
  const env = { KOVO_COMPUTE_POOL: JSON.stringify([entry]) }
  const state = (listed: { name: string; testsOnly?: boolean; state?: 'draining' }) =>
    withCurrentLifecycle([listed], { env })[0]!.state
  assert.equal(state({ name: 'a' }), 'draining')
  assert.equal(state({ name: 'a', state: 'draining' }), 'draining', 'also one that was draining')
  assert.equal(state({ name: 'a', testsOnly: true }), undefined, 'a list that knows it uses it')
})

test('a registry that cannot be read keeps the last known state and says so once', () => {
  const warned: string[] = []
  const nodes = [{ name: 'a', state: 'draining' as const }, { name: 'b' }]
  const env = { KOVO_COMPUTE_POOL: '[{"name":' }
  assert.deepEqual(withCurrentLifecycle(nodes, { env, warn: m => warned.push(m) }), nodes)
  assert.equal(warned.length, 1)
  assert.match(warned[0]!, /lifecycle not re-read/)
})
