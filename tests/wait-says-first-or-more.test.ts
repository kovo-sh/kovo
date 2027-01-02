/**
 * What a `wait` / `place` event says about its job, over real scheduler processes and one temporary pool state: whether the
 * job has no machine yet or wants one more (`asks`), and which picks belong to one job (`jobId`). The landing check is the
 * real `run_docker_fidelity` of merge-stream.sh with its real suite runners; only `ssh`, `scp`, `docker`, the
 * pause between two picks and the suites' own command are stand-ins. A full pool is a lease of this process in the ledger, or a
 * probe with little free memory. Probes are a fixture.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  type JobWait,
  newJobWait,
  newPoolJobId,
  noteWaitAnswer,
  waitArgs,
} from '../scripts/lib/pool-critical-waiter.mts'
import { type PoolEvent, readPoolEvents } from '../scripts/lib/pool-events.mjs'
import { releasePlacementLease, transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { fileBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { POOL_REPO_GENESIS } from '../scripts/lib/post-job-placement.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const NODES = ['kovo-test-node-a', 'kovo-test-node-b'] as const
const CHECK = 'pre-enqueue-check'
/**
 * An idle 20 GB node with 9.2 GB available, 6 GB of it in reserve: room for one container test (2.5 GB) and no second,
 * however long the first runs: a lease's memory counts half as it ages, and 3.2 GB less 1.25 GB still holds no second.
 */
const ROOM_FOR_ONE_PROBE = `0.00 0.00 64 ${20 * 1024 * 1024} ${9.2 * 1024 * 1024} 1 1 1 0`
/** The clock stand-in: a refused suite asks again after 200 ms, not after 20 s (post-job-placement POST_JOB_WAIT_PROBE_MS). */
const SHORT_SLEEPS = `data:text/javascript,${encodeURIComponent(
  'const wait = Atomics.wait; Atomics.wait = (a, i, v, ms) => wait(a, i, v, Math.min(ms, 200))',
)}`
const url = (path: string) => JSON.stringify(pathToFileURL(join(ROOT, path)).href)

function rig(t: TestContext, nodes: readonly string[] = [NODES[0]], probe = IDLE_PROBE) {
  const dir = mkdtempSync(join(tmpdir(), 'wait-says-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const remote = join(dir, 'remote-repo')
  const eventsPath = join(state, 'pool-events.jsonl')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ HOME: dir, KOVO_STATE_DIR: state, KOVO_TMPDIR: join(dir, 'tmp'), KOVO_POOL_OFF: '' },
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: eventsPath,
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local', disabled: true }, ...nodes.map(name => ({ name, repoDir: remote }))],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture(Object.fromEntries(nodes.map(n => [n, probe]))),
    KOVO_SSH_BIN: '/bin/false',
  }
  for (const key of ['NODE_TEST_CONTEXT', 'KOVO_JOB_PRIORITY']) delete env[key]
  const events = () => readPoolEvents({ env }).events.filter(e => e.jobKind !== 'generic')
  return {
    ...{ dir, env, remote, eventsPath, events },
    waits: () => events().filter(e => e.type === 'wait'),
    places: () => events().filter(e => e.type === 'place'),
    waiting: () => fileBoard(join(state, 'pool-admission-waiters')).list(),
    /** Someone else's work on `node`; the returned call ends it. */
    fill: (node: string, ramGb: number) => {
      const { lease } = transactPlacement({
        env,
        jobKind: 'generic',
        select: () => ({ action: 'place', node }),
        lease: () => ({
          ...{ jobKind: 'generic', caller: 'test', pid: process.pid, ttlMs: 600_000 },
          ...{ cores: 1, ramGb, containers: 0 },
        }),
      })
      return () => void assert.ok(lease && releasePlacementLease(lease.id, { env }))
    },
    /** One pick in a process of its own. */
    pick: (job: string, wait: JobWait | null, ...more: string[]) => {
      const args = ['pick', '--job', job, '--lease-pid', String(process.pid), '--json', ...more]
      const r = spawnSync(
        process.execPath,
        [join(ROOT, 'scripts/pool-scheduler.mjs'), ...args, ...(wait ? waitArgs(wait) : [])],
        { cwd: ROOT, env, encoding: 'utf8' },
      )
      const line = r.stdout.trim().split('\n').pop() ?? ''
      assert.ok(line.startsWith('{'), r.stderr)
      const d = JSON.parse(line) as { action: string }
      if (wait) noteWaitAnswer(wait, d)
      return d.action
    },
  }
}

const said = (events: readonly PoolEvent[]) => events.map(e => [e.type, e.asks, e.jobId])

test('refused twice, then placed: every event says the job has no machine yet', t => {
  const pool = rig(t)
  const free = pool.fill(NODES[0], 250)
  const wait = newJobWait(CHECK, true)
  assert.deepEqual([pool.pick(CHECK, wait), pool.pick(CHECK, wait)], ['wait', 'wait'])
  free()
  assert.equal(pool.pick(CHECK, wait), 'place')
  assert.deepEqual(said(pool.events()), [
    ['wait', 'first', undefined],
    ['wait', 'first', undefined],
    ['place', 'first', undefined],
  ])
})

test('a running check that asks for a second machine says one more, and stands nowhere as a waiter', t => {
  const pool = rig(t)
  const free = pool.fill(NODES[0], 250)
  const wait = newJobWait(CHECK, false)
  assert.equal(pool.pick(CHECK, wait), 'wait')
  assert.deepEqual(pool.waiting(), [])
  free()
  assert.equal(pool.pick(CHECK, wait), 'place')
  assert.deepEqual(said(pool.events()), [
    ['wait', 'more', undefined],
    ['place', 'more', undefined],
  ])
})

test('a caller that hands on nothing: both fields are absent, in a refusal and a placement', t => {
  const pool = rig(t)
  const free = pool.fill(NODES[0], 250)
  assert.equal(pool.pick('merge-train-check', null), 'wait')
  free()
  assert.equal(pool.pick('merge-train-check', null), 'place')
  assert.equal(pool.events().length, 2)
  for (const e of pool.events()) {
    assert.ok(!('asks' in e), JSON.stringify(e))
    assert.ok(!('jobId' in e), JSON.stringify(e))
  }
})

test('a job id needs no wait, and a malformed id or answer is a usage error', t => {
  const pool = rig(t)
  const id = newPoolJobId()
  assert.equal(pool.pick('merge-train-check', null, '--job-id', id), 'place')
  assert.deepEqual(said(pool.events()), [['place', undefined, id]])
  for (const bad of [
    ['--job-id', '../agents/x'],
    ['--wait-id', 'w-1', '--wait-asks', 'both'],
    ['--wait-asks', 'first'],
  ]) {
    const args = [join(ROOT, 'scripts/pool-scheduler.mjs'), 'pick', '--job', CHECK, ...bad]
    const r = spawnSync(process.execPath, args, { cwd: ROOT, env: pool.env, encoding: 'utf8' })
    assert.equal(r.status, 2, r.stderr)
  }
})

test('run-batch keeps its own board entry, yet its waiting job has no machine: first', async t => {
  const pool = rig(t)
  const program = `
    const { createInflightLedger } = await import(${url('scripts/lib/run-batch-leases.mjs')})
    const { parseRemoteProbe } = await import(${url('scripts/lib/pool-node-probe.mts')})
    const node = { ...parseRemoteProbe('${IDLE_PROBE}'), name: '${NODES[0]}', host: '${NODES[0]}', online: true }
    const job = { name: 'a', kind: 'coding-worker' }
    console.log(createInflightLedger().place(job, { nodes: [node] }).decision.action)
    process.exit(0)`
  const ask = () =>
    spawnAsync(t, process.execPath, ['--input-type=module', '-e', program], {
      ...{ cwd: ROOT, env: pool.env, signal: t.signal },
    })
  const free = pool.fill(NODES[0], 250)
  const refused = await ask()
  assert.equal(refused.stdout.trim(), 'wait', refused.stderr)
  free()
  const placed = await ask()
  assert.equal(placed.stdout.trim(), 'place', placed.stderr)
  assert.deepEqual(
    pool.events().map(e => e.asks),
    ['first', 'first'],
  )
})

test("through the pool daemon, which posts no file of its own, the answer is still the caller's", async t => {
  const pool = rig(t)
  const program = `
    const { acquireLease, createPoolDaemonServer } = await import(${url('scripts/pool-daemon.mjs')})
    const { newJobWait } = await import(${url('scripts/lib/pool-critical-waiter.mts')})
    const daemon = createPoolDaemonServer({ port: 0 })
    const { port } = await daemon.start()
    for (const stands of [true, false]) {
      const wait = newJobWait('tsc', stands)
      const got = await acquireLease({ jobKind: 'tsc', port, autoStart: false, wait })
      console.log(got.via, got.action)
    }
    process.exit(0)`
  const r = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', program], {
    ...{ cwd: ROOT, env: pool.env, signal: t.signal },
  })
  assert.equal(r.stdout.trim(), 'daemon place\ndaemon place', r.stderr)
  assert.deepEqual(
    pool.places().map(e => e.asks),
    ['first', 'more'],
  )
})

test('a sharded gate: its first machine, then one more beside it', async t => {
  const pool = rig(t, NODES)
  const program = `
    const { defaultShardedGateDeps } = await import(${url('scripts/lib/remote-sharded-gate.mts')})
    const deps = defaultShardedGateDeps()
    const { nodes } = await deps.placeNodes('impacted', 1, [])
    const late = await deps.attachNode(nodes, () => true)
    console.log(nodes.length, late.node !== null)
    process.exit(0)`
  const r = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', program], {
    ...{ cwd: ROOT, env: pool.env, signal: t.signal },
  })
  assert.equal(r.stdout.trim(), '1 true', r.stderr)
  assert.deepEqual(
    pool.places().map(e => e.asks),
    ['first', 'more'],
  )
})

/** A repo whose diff runs `count` tagged suites, on a pool of both nodes, and the landing check over it. */
function landingRig(t: TestContext, count: number, probe = IDLE_PROBE) {
  const pool = rig(t, NODES, probe)
  const { dir, env, remote } = pool
  const local = join(dir, 'local')
  const git = (cwd: string, ...args: string[]) => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
    const r = spawnSync('git', [...id, ...args], { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(local, 'tests'), { recursive: true })
  git(local, 'init', '-q', '-b', 'main')
  // The pool only waits for a repo it serves: one that has the genesis commit.
  const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
  appendFileSync(join(local, '.git/objects/info/alternates'), `${objects}\n`)
  git(local, 'cat-file', '-e', `${POOL_REPO_GENESIS}^{commit}`)
  git(local, 'commit', '-q', '--allow-empty', '-m', 'base')
  const base = git(local, 'rev-parse', 'HEAD')
  git(dir, 'clone', '-q', local, remote)
  for (let i = 0; i < count; i++)
    writeFileSync(
      join(local, `tests/s${i}-docker.test.ts`),
      '/**\n * @landing-docker-images x\n */\n',
    )
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'suites')
  const tip = git(local, 'rev-parse', 'HEAD')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  fakeTool(join(bin, 'ssh'), 'while [ "$1" != -- ]; do shift; done\nshift 2\nexec sh -c "$*"\n')
  fakeTool(
    join(bin, 'scp'),
    'while [ "$1" != -- ]; do shift; done\nshift\nexec cp "${1#*:}" "${2#*:}"\n',
  )
  const script = `set -u
ms='${join(ROOT, 'scripts/merge-stream.sh')}'; SCRIPT_DIR='${join(ROOT, 'scripts')}'
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
run_docker_fidelity '${local}' '${base}' '${tip}' landing`
  /** One landing check; `cmd` stands in for each suite. */
  const land = async (cmd: string) => {
    const r = await spawnAsync(t, 'bash', ['-c', script], {
      cwd: dir,
      signal: t.signal,
      env: {
        ...env,
        PATH: `${bin}:${process.env.PATH}`,
        NODE_OPTIONS: `--import=${SHORT_SLEEPS}`,
        KOVO_SSH_BIN: join(bin, 'ssh'),
        KOVO_SCP_BIN: join(bin, 'scp'),
        KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', cmd]),
      },
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  }
  return { ...pool, land }
}
const distinct = (events: readonly PoolEvent[], key: 'jobId' | 'waitId') =>
  new Set(events.map(e => e[key]))

test('one landing with three suites, one refused first: one job id, three waits', async t => {
  const pool = landingRig(t, 3, ROOM_FOR_ONE_PROBE)
  // Room for one suite on each machine; a suite ends once another was refused, and its machine is free again.
  await pool.land(`until grep -q '"type":"wait"' '${pool.eventsPath}'; do sleep 0.05; done`)
  assert.ok(pool.waits().length >= 1)
  assert.equal(distinct(pool.waits(), 'waitId').size, 1, 'one suite was refused')
  assert.equal(pool.places().length, 3)
  assert.equal(distinct(pool.places(), 'waitId').size, 3)
  assert.deepEqual(new Set(pool.places().map(e => e.node)), new Set(NODES))
  const ids = distinct([...pool.waits(), ...pool.places()], 'jobId')
  assert.equal(ids.size, 1)
  assert.match([...ids][0] ?? '', /^j-\d+-\d+$/)
  for (const e of [...pool.waits(), ...pool.places()]) assert.equal(e.asks, 'first')
})

test('two landings at once: two job ids', async t => {
  const pool = landingRig(t, 2)
  await Promise.all([pool.land('true'), pool.land('true')])
  const places = pool.places()
  assert.equal(places.length, 4)
  const ids = [...distinct(places, 'jobId')]
  assert.equal(ids.length, 2)
  for (const id of ids) assert.equal(places.filter(e => e.jobId === id).length, 2)
})
