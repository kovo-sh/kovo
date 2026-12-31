/** Fetching runs from the machines that made them, the disk-space floor, and the sandboxed units of the shared machine. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { checkDiskReserve } from '../tools/run-viewer/collect/destination.ts'
import {
  type ManifestEntry,
  manifestPath,
  readManifest,
  recordDiskReserve,
  recordRun,
} from '../tools/run-viewer/collect/manifest.ts'
import {
  type PullRequest,
  type PullRunner,
  pullSweep,
} from '../tools/run-viewer/collect/pull-sweep.mts'
import { sweepRoots } from '../tools/run-viewer/collect/sweep-runs.ts'
import { DEFAULT_WORKERS, isRemotePath } from '../tools/run-viewer/remote.ts'
import { RunIndex } from '../tools/run-viewer/server/run-index.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { DiskReserveNotice } = await import('../tools/run-viewer/ui/runs-page.tsx')

const REPO = join(import.meta.dirname, '..')
const VIEWER = join(REPO, 'tools/run-viewer')
const DEPLOY = join(VIEWER, 'deploy')
const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const ORIGIN = 'https://app-a.example.test'
const GIB = 1024 ** 3
const STAGING = 'share/staging'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-pull-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** One finished run in a benchmark folder; returns its ID. */
function addRun(root: string, cell: string): string {
  const data = join(root, cell, 'data')
  const store = new Store(data)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  const db = new DatabaseSync(join(data, 'kovo.sqlite'))
  db.exec("PRAGMA foreign_keys = OFF; UPDATE runs SET status = 'complete'")
  db.exec('PRAGMA journal_mode = DELETE')
  db.close()
  mkdirSync(join(data, 'scratch', id), { recursive: true })
  writeFileSync(join(data, 'scratch', id, 'notes.txt'), `sent ${LOGIN}`)
  return id
}

const notCopied = (runId: string, reason: string): ManifestEntry => ({
  ...{ status: 'not_copied', runId, from: 'worker-1', reason, benchmark: null, app: null },
  ...{ kovoVersion: null, result: null, costUsd: null, startedAt: null },
  recordedAt: '2026-01-01T00:00:00.000Z',
})

/** This machine and its workers, each a home folder here; one without a folder is offline. */
function fleet(t: TestContext) {
  const dir = tempDir(t)
  const dest = join(dir, 'devbox/runs')
  const home = (worker: string) => join(dir, worker)
  const calls: string[] = []
  const state = { freeBytes: 100 * GIB, before: (_call: string): void => {} }
  const env = (worker: string): NodeJS.ProcessEnv => ({
    PATH: `${dirname(process.execPath)}:${process.env.PATH}`,
    ...{ HOME: home(worker), KOVO_TMPDIR: join(home(worker), 'work') },
    KOVO_DATA_DIR: join(home(worker), 'kovo-data'),
  })
  const offline = { status: 255, stdout: '', stderr: 'no route to host' }
  const note = (call: string) => {
    state.before(call)
    calls.push(call)
  }
  const runner: PullRunner = {
    async ssh(worker, command) {
      note(`ssh ${worker} ${command}`)
      if (!existsSync(home(worker))) return offline
      const at = { cwd: home(worker), env: env(worker), encoding: 'utf8' } as const
      return spawnSync('sh', ['-c', command], at)
    },
    async rsync(args) {
      note(`rsync ${args.join(' ')}`)
      const local = args.map(arg => arg.replace(/^(worker-\d):/, (_, worker) => `${home(worker)}/`))
      return spawnSync('rsync', local, { encoding: 'utf8' })
    },
    statfs: () => ({ bavail: state.freeBytes, bsize: 1 }),
  }
  const pull = (workers: string[], change: Partial<PullRequest> = {}) =>
    pullSweep(
      {
        ...{ workers, roots: '~/nightly', staging: `~/${STAGING}`, remoteRepo: REPO, dest },
        ...{ minFreeGb: 0, ...change },
      },
      runner,
    )
  return { dir, dest, home, calls, state, env, pull }
}

test('runs are cleaned on their worker, fetched, listed, and only then removed from its staging folder', async t => {
  const { dest, home, calls, state, pull } = fleet(t)
  const id = addRun(join(home('worker-1'), 'nightly'), 'cell-1')
  const other = addRun(join(home('worker-3'), 'nightly'), 'cell-2')
  const staged = join(home('worker-1'), STAGING, 'runs', id)
  state.before = call => {
    if (!call.includes(`rm -rf -- ~/${STAGING}/runs/${id}`)) return
    assert.equal(readManifest(dest).runs[id]?.status, 'collected')
    assert.equal(existsSync(staged), true)
  }

  // worker-2 is offline.
  const { workers, problems, diskReserve } = await pull(['worker-1', 'worker-2', 'worker-3'])
  assert.deepEqual(
    workers.map(({ worker, pulled }) => [worker, pulled]),
    [
      ['worker-1', 1],
      ['worker-2', 0],
      ['worker-3', 1],
    ],
  )
  assert.equal(problems.length, 1)
  assert.match(problems[0]!, /^worker-2: .*255: no route to host$/)
  assert.equal(diskReserve, null)

  // All are swept first; then one is fetched from after the other.
  assert.deepEqual(
    calls.slice(0, 3).map(call => /^ssh (\S+) node .*sweep\.mts/.exec(call)?.[1]),
    ['worker-1', 'worker-2', 'worker-3'],
  )
  const [first, second, third, fourth, fifth] = [calls[0], ...calls.slice(3)]
  assert.match(first!, /^ssh worker-1 node .*\/collect\/sweep\.mts --roots '~\/nightly' --dest ~\//)
  assert.match(first!, / --from worker-1 --min-free-gb 0 --json$/)
  assert.match(second!, /^rsync .* worker-1:share\/staging\/manifest\.json /)
  assert.match(third!, /^ssh worker-1 .*find .*\.viewer-cleaned\.json$/)
  assert.ok(fourth!.includes(` worker-1:${STAGING}/runs/${id}/ `), fourth)
  assert.equal(fifth, `ssh worker-1 rm -rf -- ~/${STAGING}/runs/${id}`)

  const manifest = readManifest(dest)
  const { runs, machines } = manifest
  assert.deepEqual([runs[id]?.from, runs[other]?.from], ['worker-1', 'worker-3'])
  assert.deepEqual(Object.keys(machines).sort(), ['worker-1', 'worker-3'])
  const copy = join(dest, 'runs', id)
  assert.equal(readFileSync(join(copy, `scratch/${id}/notes.txt`), 'utf8').includes(LOGIN), false)
  for (const name of ['.', ...readdirSync(copy, { recursive: true, encoding: 'utf8' })]) {
    const stat = lstatSync(join(copy, name))
    assert.equal(stat.mode & 0o777, stat.isDirectory() ? 0o700 : 0o600, name)
  }
  assert.equal(existsSync(staged), false)
  assert.equal(existsSync(join(dest, '.incoming/worker-1')), false)

  // Nothing new: the staging list alone says so, and no run is cleaned or sent again.
  const before = calls.length
  const again = await pull(['worker-1', 'worker-3'])
  assert.deepEqual([again.workers.map(({ pulled }) => pulled), again.problems], [[0, 0], []])
  assert.ok(
    calls
      .slice(before)
      .every(call => !call.includes(`${STAGING}/runs/`) || call.includes('find .')),
  )
  assert.deepEqual(readManifest(dest), manifest)
})

test('a report that turns up after its run was fetched is fetched alone, once, and only when it names the run', async t => {
  const { dest, home, calls, pull } = fleet(t)
  const app = join(home('worker-1'), 'nightly/app-a')
  const id = addRun(app, 'white_box/agentic')
  const report = (runId: string) =>
    writeFileSync(join(app, 'report.json'), JSON.stringify({ apps: [{ runId, note: LOGIN }] }))
  const here = join(dest, 'runs', id, 'report.json')
  report(randomUUID())
  assert.equal((await pull(['worker-1'])).workers[0]!.pulled, 1)
  assert.equal(existsSync(here), false)
  const before = lstatSync(join(dest, 'runs', id, 'kovo.sqlite')).ino

  report(id)
  const from = calls.length
  const { workers, problems } = await pull(['worker-1'])
  assert.deepEqual([workers[0]!.pulled, problems], [0, []])
  const text = readFileSync(here, 'utf8')
  assert.equal(JSON.parse(text).apps[0].runId, id)
  assert.ok(!text.includes(LOGIN))
  assert.equal(lstatSync(here).mode & 0o777, 0o600)
  assert.equal(lstatSync(join(dest, 'runs', id, 'kovo.sqlite')).ino, before)
  assert.ok(calls.slice(from).every(call => !call.includes(`/runs/${id}/ `)))

  // It is neither cleaned nor sent again.
  const staged = join(home('worker-1'), STAGING, 'reports', `${id}.json`)
  const { mtimeMs } = lstatSync(staged)
  const next = calls.length
  assert.deepEqual((await pull(['worker-1'])).problems, [])
  assert.ok(calls.slice(next).every(call => !call.includes(`${id}.json`)))
  assert.equal(lstatSync(staged).mtimeMs, mtimeMs)

  // One that is about another run is not taken over.
  rmSync(here)
  writeFileSync(staged, JSON.stringify({ apps: [{ runId: randomUUID() }] }))
  assert.match((await pull(['worker-1'])).problems.join(), /does not name it/)
  assert.equal(existsSync(here), false)
})

test('a run another machine delivered first is kept once, and older-format lines are not taken over', async t => {
  const { dest, home, pull } = fleet(t)
  const id = addRun(join(home('worker-1'), 'nightly'), 'cell-1')
  cpSync(join(home('worker-1'), 'nightly'), join(home('worker-2'), 'nightly'), { recursive: true })
  mkdirSync(dest, { recursive: true })
  const [older, listedHere, locked] = [randomUUID(), randomUUID(), randomUUID()]
  recordRun(dest, notCopied(listedHere, 'older format'))

  await pull(['worker-1'])
  const { lastDeliveryAt } = readManifest(dest).machines['worker-1']!
  const staging = join(home('worker-2'), STAGING)
  mkdirSync(staging, { recursive: true })
  recordRun(staging, notCopied(older, 'older format'))
  recordRun(staging, notCopied(locked, 'logins could not be loaded'))
  const { workers, problems } = await pull(['worker-2'])
  assert.deepEqual(problems, [])
  assert.deepEqual([workers[0]!.pulled, workers[0]!.alreadyCollected], [0, 1])
  assert.equal(existsSync(join(staging, 'runs', id)), false)
  const { runs, machines } = readManifest(dest)
  assert.deepEqual(Object.keys(runs).sort(), [id, locked].sort())
  assert.equal(runs[id]?.from, 'worker-1')
  assert.equal(runs[locked]?.from, 'worker-2')
  assert.equal(machines['worker-1']?.lastDeliveryAt, lastDeliveryAt)
})

test('no login folder, side file or uncleaned copy is fetched, and a refused copy stays on its worker', async t => {
  const { dest, home, calls, state, pull } = fleet(t)
  const root = join(home('worker-1'), 'nightly')
  const [unmarked, broken, fine] = [addRun(root, 'a'), addRun(root, 'b'), addRun(root, 'c')]
  const staged = (id: string) => join(home('worker-1'), STAGING, 'runs', id)
  state.before = call => {
    if (!call.includes('find .')) return
    rmSync(join(staged(unmarked), '.viewer-cleaned.json'))
    rmSync(join(staged(broken), 'kovo.sqlite'))
    mkdirSync(join(staged(fine), 'credentials'))
    writeFileSync(join(staged(fine), 'credentials/key'), LOGIN)
    writeFileSync(join(staged(fine), 'kovo.sqlite-wal'), '')
  }
  const { workers, problems } = await pull(['worker-1'])
  assert.equal(workers[0]!.pulled, 1)
  assert.equal(problems.length, 2, problems.join('\n'))
  assert.match(
    problems[0]!,
    new RegExp(`neither here nor staged as cleaned copies, first ${unmarked}`),
  )
  assert.ok(problems[1]!.includes(broken))
  assert.ok(calls.every(call => !call.includes(`/runs/${unmarked}`)))
  assert.deepEqual(readdirSync(join(dest, 'runs')), [fine])
  assert.equal(existsSync(join(dest, 'runs', fine, 'credentials')), false)
  assert.equal(existsSync(join(dest, 'runs', fine, 'kovo.sqlite-wal')), false)
  assert.deepEqual([existsSync(staged(unmarked)), existsSync(staged(broken))], [true, true])
  assert.equal(existsSync(join(dest, '.incoming/worker-1')), false)
})

test('a lost connection ends that worker only', async t => {
  const { home, state, pull } = fleet(t)
  addRun(join(home('worker-1'), 'nightly'), 'cell-1')
  addRun(join(home('worker-2'), 'nightly'), 'cell-2')
  state.before = call => {
    if (call.includes('rsync') && call.includes('worker-1:')) throw new Error('connection lost')
  }
  const { workers, problems } = await pull(['worker-1', 'worker-2'])
  assert.deepEqual(problems, ['worker-1: connection lost'])
  assert.deepEqual(
    workers.map(({ pulled }) => pulled),
    [0, 1],
  )
})

test('all workers are swept at once, one is fetched from at a time, and both times are kept', async t => {
  const dest = join(tempDir(t), 'runs')
  const workers = ['worker-1', 'worker-2', 'worker-3']
  const events: string[] = []
  const allStarted = Promise.withResolvers<void>()
  let [sweeping, fetching] = [0, 0]
  const summary = '{"refused":0,"problems":[],"diskReserve":null}'
  const runner: PullRunner = {
    async ssh(worker, command) {
      if (!command.includes('sweep.mts')) return { status: 0, stdout: '', stderr: '' }
      sweeping += 1
      if (sweeping === workers.length) allStarted.resolve()
      // Never settles unless the others start before this one is over.
      await allStarted.promise
      if (worker === 'worker-1') await setTimeout(30)
      events.push(`swept ${worker}`)
      return { status: 0, stdout: summary, stderr: '' }
    },
    async rsync(args) {
      fetching += 1
      assert.equal(fetching, 1)
      await setTimeout(20)
      fetching -= 1
      events.push(`fetched ${/ (worker-\d):/.exec(args.join(' '))?.[1]}`)
      return { status: 0, stdout: '', stderr: '' }
    },
    statfs: () => ({ bavail: 100 * GIB, bsize: 1 }),
  }
  const request = { workers, roots: '~/nightly', staging: '~/staging', remoteRepo: '~/repo' }
  const result = await pullSweep({ ...request, dest, minFreeGb: 0 }, runner)
  assert.deepEqual(result.problems, [])
  assert.deepEqual(events, [
    ...['swept worker-2', 'swept worker-3', 'swept worker-1'],
    ...['fetched worker-1', 'fetched worker-2', 'fetched worker-3'],
  ])
  assert.deepEqual(
    result.workers.map(({ worker, rsyncMs }) => [worker, rsyncMs > 0]),
    workers.map(worker => [worker, true]),
  )
  // Its own sweep only, not the wait for its turn: the last worker waited for two others.
  const [first, , last] = result.workers
  assert.ok(first!.sweepMs > last!.sweepMs, JSON.stringify(result.workers))
})

test('fetching does not start at the floor, and goes on once there is space', async t => {
  const { dest, home, calls, state, pull } = fleet(t)
  const root = join(home('worker-1'), 'nightly')
  addRun(root, 'cell-1')
  addRun(root, 'cell-2')
  state.freeBytes = 50 * GIB
  const full = await pull(['worker-1'], { minFreeGb: 50 })
  assert.deepEqual([calls, full.workers, full.problems], [[], [], []])
  const noted = readManifest(dest).diskReserve
  assert.deepEqual(noted, full.diskReserve)
  assert.deepEqual(
    [noted?.diskReserveReached, noted?.freeBytes, noted?.minFreeBytes],
    [true, 50 * GIB, 50 * GIB],
  )
  assert.ok(!Number.isNaN(Date.parse(noted!.checkedAt)))

  // The floor goes to the worker as well, whose real disk must not decide this test.
  const roomy = await pull(['worker-1'], { minFreeGb: 0 })
  assert.deepEqual([roomy.diskReserve, roomy.workers[0]?.pulled], [null, 2])
  assert.equal(readManifest(dest).diskReserve?.diskReserveReached, false)
})

test('a floor reached between two runs leaves the second one on its worker', async t => {
  const { dest, home, state, pull } = fleet(t)
  const root = join(home('worker-1'), 'nightly')
  const ids = [addRun(root, 'cell-1'), addRun(root, 'cell-2')]
  state.before = call => {
    if (call.includes('rm -rf')) state.freeBytes = 0
  }
  const { workers, diskReserve, problems } = await pull(['worker-1', 'worker-2'])
  assert.deepEqual(problems, [])
  assert.deepEqual(
    workers.map(({ worker, pulled }) => [worker, pulled]),
    [['worker-1', 1]],
  )
  assert.equal(diskReserve?.diskReserveReached, true)
  assert.equal(readManifest(dest).diskReserve?.diskReserveReached, true)
  const here = Object.keys(readManifest(dest).runs)
  assert.equal(here.length, 1)
  assert.deepEqual(
    readdirSync(join(home('worker-1'), STAGING, 'runs')),
    ids.filter(id => !here.includes(id)),
  )
})

test('a sweep stops before the run that would find the disk at its floor, and keeps the note until there is space', t => {
  const dir = tempDir(t)
  const [root, dest, workRoot] = [join(dir, 'nightly'), join(dir, 'copies'), join(dir, 'work')]
  mkdirSync(workRoot)
  addRun(root, 'cell-1')
  addRun(root, 'cell-2')
  const statuses = (free: number[]) => {
    const statfs = () => ({ bavail: free.length > 1 ? free.shift()! : free[0]!, bsize: GIB })
    const checkReserve = () => checkDiskReserve(dest, 50, 0, statfs)
    const request = { roots: [root], dest, from: 'worker-1', workRoot, checkReserve }
    return [...sweepRoots(request)].map(({ status }) => status)
  }
  assert.deepEqual(statuses([50]), ['disk_reserve_reached'])
  assert.deepEqual(readManifest(dest), {
    ...{ version: 1, runs: {}, machines: {} },
    diskReserve: {
      ...{ diskReserveReached: true, freeBytes: 50 * GIB, minFreeBytes: 50 * GIB },
      checkedAt: '1970-01-01T00:00:00.000Z',
    },
  })
  assert.deepEqual(statuses([51, 51, 49]), ['collected', 'disk_reserve_reached'])
  assert.equal(readManifest(dest).diskReserve?.freeBytes, 49 * GIB)
  assert.equal(Object.keys(readManifest(dest).runs).length, 1)
  assert.deepEqual(statuses([51]).sort(), ['already_collected', 'collected'])
  assert.equal(readManifest(dest).diskReserve?.diskReserveReached, false)
})

test('sweep.mts reports the floor without failing, and both commands refuse a floor that is no number', t => {
  const dir = tempDir(t)
  const root = join(dir, 'nightly')
  addRun(root, 'cell-1')
  const env = { ...process.env, HOME: dir, KOVO_TMPDIR: join(dir, 'work') }
  const command = (name: string, floor: string) =>
    spawnSync(
      process.execPath,
      [
        join(VIEWER, 'collect', name),
        ...['--roots', root, '--dest', join(dir, 'copies'), `--min-free-gb=${floor}`, '--json'],
      ],
      { encoding: 'utf8', env: { ...env, KOVO_DATA_DIR: join(dir, 'kovo-data') } },
    )
  const { status, stdout, stderr } = command('sweep.mts', '999999999')
  assert.equal(status, 0, stderr)
  assert.match(stderr, /^stopped: \d+ bytes free/m)
  const { collected, diskReserve } = JSON.parse(stdout)
  assert.deepEqual([collected, diskReserve.diskReserveReached], [0, true])
  assert.deepEqual(readManifest(join(dir, 'copies')).diskReserve, diskReserve)
  for (const name of ['sweep.mts', 'pull-sweep.mts'])
    for (const floor of ['-1', 'NaN', 'lots', ''])
      assert.equal(command(name, floor).status, 2, `${name} ${floor}`)
})

test('a worker with its own checkout path is swept from there, the others from the shared one', async t => {
  const { home, calls, pull } = fleet(t)
  for (const worker of ['worker-1', 'worker-2']) mkdirSync(home(worker))
  await pull(['worker-1', 'worker-2'], {
    remoteRepo: '~/shared',
    remoteRepos: { 'worker-1': '~/own' },
  })
  const sweeps = calls
    .filter(call => call.includes('sweep.mts'))
    .map(call => call.split('/tools/')[0])
  assert.deepEqual(sweeps, ['ssh worker-1 node ~/own', 'ssh worker-2 node ~/shared'])
})

test('pull-sweep.mts itself fetches over ssh and rsync', t => {
  const { dir, dest, home, env } = fleet(t)
  const id = addRun(join(home('worker-1'), 'nightly'), 'cell-1')
  const second = addRun(join(home('worker-2'), 'nightly'), 'cell-2')
  const shim = join(dir, 'bin/ssh')
  mkdirSync(dirname(shim))
  writeFileSync(
    shim,
    `#!/bin/sh
while [ "$1" = -o ]; do shift 2; done
[ -d '${dir}'/"$1" ] || { echo "no route to $1" >&2; exit 255; }
export HOME='${dir}'/"$1"
export KOVO_TMPDIR="$HOME/work" KOVO_DATA_DIR="$HOME/kovo-data"
shift
cd "$HOME" && exec sh -c "$*"
`,
    { mode: 0o755 },
  )
  const devbox = env('devbox')
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [
      ...[join(VIEWER, 'collect/pull-sweep.mts'), '--workers', 'worker-1,worker-9', '--json'],
      ...['--roots', '~/nightly', '--remote-repo', REPO, '--dest', dest, '--min-free-gb', '0'],
    ],
    { encoding: 'utf8', env: { ...devbox, PATH: `${dirname(shim)}:${devbox.PATH}` } },
  )
  assert.equal(status, 1, stderr)
  const { workers, problems, totalRuns } = JSON.parse(stdout)
  assert.deepEqual([workers[0].pulled, totalRuns, problems.length], [1, 1, 1], stderr)
  assert.match(problems[0], /^worker-9: .*no route to worker-9$/)
  assert.equal(readManifest(dest).runs[id]?.from, 'worker-1')
  const staging = join(home('worker-1'), '.local/share/kovo-run-viewer/staging')
  assert.deepEqual(readdirSync(join(staging, 'runs')), [])

  // Only worker-2's own path leads to a checkout; the option wins over the variable.
  const pullSecond = (args: string[], repos: string) =>
    spawnSync(
      process.execPath,
      [
        ...[join(VIEWER, 'collect/pull-sweep.mts'), '--workers', 'worker-2', '--json', ...args],
        ...[
          '--roots',
          '~/nightly',
          '--remote-repo',
          '~/none',
          '--dest',
          dest,
          '--min-free-gb',
          '0',
        ],
      ],
      {
        encoding: 'utf8',
        env: {
          ...{ ...devbox, PATH: `${dirname(shim)}:${devbox.PATH}` },
          KOVO_RUN_VIEWER_WORKER_REPOS: repos,
        },
      },
    )
  const byOption = pullSecond(['--worker-repo', `worker-2=${REPO}`], 'worker-2=~/none')
  assert.equal(byOption.status, 0, byOption.stderr)
  const [timed] = JSON.parse(byOption.stdout).workers
  assert.ok(timed.sweepMs > 0 && timed.rsyncMs > 0, byOption.stdout)
  assert.equal(readManifest(dest).runs[second]?.from, 'worker-2')
  const byVariable = pullSecond([], `worker-1=~/none, worker-2=${REPO}`)
  assert.equal(byVariable.status, 0, byVariable.stderr)
  assert.equal(pullSecond([], '').status, 1)
  // As the timer's unit runs it.
  const plain = spawnSync(
    process.execPath,
    [
      ...[join(VIEWER, 'collect/pull-sweep.mts'), '--workers', 'worker-1,worker-2'],
      ...['--roots', '~/nightly', '--remote-repo', REPO, '--dest', dest, '--min-free-gb', '0'],
    ],
    { encoding: 'utf8', env: { ...devbox, PATH: `${dirname(shim)}:${devbox.PATH}` } },
  )
  for (const worker of ['worker-1', 'worker-2'])
    assert.match(
      plain.stdout,
      new RegExp(
        `^${worker}: pulled 0, already here 0, sweep \\d+\\.\\ds, rsync \\d+\\.\\ds$`,
        'm',
      ),
    )
})

test('a --worker-repo for a machine that is not fetched from is refused, by both commands', t => {
  const home = tempDir(t)
  const pull = (args: readonly string[]) =>
    spawnSync(
      process.execPath,
      [join(VIEWER, 'collect/pull-sweep.mts'), '--roots', '~/runs/nightly', ...args],
      { encoding: 'utf8', env: { ...process.env, HOME: home } },
    )
  const install = (args: readonly string[]) => installDevbox(home, ['--dry-run', ...args])
  const workers = ['--workers', 'worker-1,worker-10']
  const known = ['--worker-repo', 'worker-10=~/own']
  for (const command of [pull, install])
    // Part of a name, or a name read as a pattern, is no match.
    for (const host of ['worker-2', 'worker', 'worker-1.', 'Worker-1']) {
      const args = [...workers, ...known, '--worker-repo', `${host}=~/own`]
      const { status, stderr } = command(args)
      assert.equal(status, 2, stderr)
      const reason = `--worker-repo names ${host}, which is not one of the --workers: worker-1,worker-10`
      assert.ok(stderr.includes(reason), stderr)
    }
  assert.deepEqual(readdirSync(home), [])
  const { status, stdout, stderr } = install([...workers, ...known])
  assert.equal(status, 0, stderr)
  // Once for fetching runs from it, and once for building the viewer on it.
  assert.equal(stdout.split('--worker-repo "worker-10=~/own"').length, 3, stdout)
})

test('a path on a worker is a plain one', () => {
  for (const path of ['~/guardian', '/srv/runs', '.local/share/x'])
    assert.ok(isRemotePath(path), path)
  for (const path of ['~', '/', '-x', 'a b', '$(id)', '~/a/../b', "a'b", 'a;b', '~other/x'])
    assert.equal(isRemotePath(path), false, path)
})

test('the runs list says so when collecting stopped, whichever folder it was', t => {
  const dir = tempDir(t)
  const folders = ['a', 'b', 'c'].map(name => join(dir, name))
  const [a, b, c] = folders as [string, string, string]
  for (const folder of folders) mkdirSync(folder)
  writeFileSync(manifestPath(c), JSON.stringify({ version: 1, runs: {}, machines: {} }))
  const list = (roots: string[]) => new RunIndex(roots, dir).list()
  assert.equal(list([a, c]).diskReserve, null)

  const reserve = (free: number, day: string) =>
    checkDiskReserve(dir, 50, Date.parse(day), () => ({ bavail: free, bsize: GIB }))
  recordDiskReserve(a, reserve(10, '2026-01-01'))
  recordDiskReserve(b, reserve(20, '2026-01-02'))
  assert.equal(list([a, b, c]).diskReserve?.freeBytes, 20 * GIB)
  recordDiskReserve(b, reserve(90, '2026-01-03'))
  assert.equal(list([b]).diskReserve?.diskReserveReached, false)
  assert.equal(list([b, a]).diskReserve?.freeBytes, 10 * GIB)
  assert.deepEqual(list([a, b, c]).problems, [])
})

test('the runs page shows the free space, the reserve, and that nothing was deleted', () => {
  const reserve = checkDiskReserve('/', 50, 0, () => ({ bavail: 42.5, bsize: GIB }))
  const html = renderToStaticMarkup(createElement(DiskReserveNotice, { reserve }))
  assert.match(html, /role="status"/)
  assert.match(html, /stopped: the disk has 42\.5 GiB free, and 50\.0 GiB is kept in reserve/)
  assert.match(html, /No runs were deleted/)
  const page = readFileSync(join(VIEWER, 'ui/runs-page.tsx'), 'utf8')
  assert.match(page, /list\.diskReserve\?\.diskReserveReached && <DiskReserveNotice/)
})

test('the token viewer unit serves this machine only and sees no home folder but what it is given', () => {
  const lines = readFileSync(join(DEPLOY, 'kovo-run-viewer-devbox-token.service'), 'utf8').split(
    '\n',
  )
  for (const line of [
    ...['ProtectSystem=strict', 'ProtectHome=tmpfs', 'ReadOnlyPaths=@DEST@', 'PrivateTmp=yes'],
    ...['NoNewPrivileges=yes', 'IPAddressDeny=any', 'IPAddressAllow=localhost'],
    ...['RestrictAddressFamilies=AF_INET AF_INET6', 'UMask=0077', 'Restart=on-failure'],
    ...['RestartSec=5', 'RestartPreventExitStatus=2'],
  ])
    assert.ok(lines.includes(line), line)
  const values = (name: string) =>
    lines.filter(line => line.startsWith(`${name}=`)).map(line => line.slice(name.length + 1))
  assert.deepEqual(values('BindReadOnlyPaths').sort(), [
    '@APP@',
    '@DEST@',
    '@NODE@',
    '@TOKEN_FILE@',
  ])
  assert.deepEqual(values('BindPaths').concat(values('ReadWritePaths')), [])
  assert.match(values('ExecStart')[0]!, / --host 127\.0\.0\.1 --port 4180$/)
  for (const name of readdirSync(DEPLOY))
    assert.doesNotMatch(readFileSync(join(DEPLOY, name), 'utf8'), /\/home\/\w/, name)
})

/** With the shared token; Tailscale sign-in is in run-viewer-tailscale-signin.test.ts. */
function installDevbox(home: string, args: readonly string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
  delete env.XDG_CONFIG_HOME
  const script = join(DEPLOY, 'install-devbox.sh')
  const command = [script, '--auth', 'token', '--roots', '~/runs/nightly', ...args]
  return spawnSync('bash', command, { encoding: 'utf8', env })
}

test('a dry run prints whole units and the commands to start them, and writes nothing', t => {
  const home = tempDir(t)
  const { status, stdout, stderr } = installDevbox(home, ['--dry-run', '--min-free-gb', '75'])
  assert.equal(status, 0, stderr)
  assert.doesNotMatch(stdout, /@[A-Z_]+@/)
  assert.deepEqual(readdirSync(home), [])
  const dest = join(home, '.local/share/kovo-run-viewer/runs')
  assert.ok(stdout.includes(`\nBindReadOnlyPaths=${dest}\n`))
  // The installer and the commands name the same machines when --workers is not given.
  assert.ok(DEFAULT_WORKERS.split(',').includes('kovo-worker-5'))
  assert.ok(
    stdout.includes(`pull-sweep.mts --workers "${DEFAULT_WORKERS}" --roots "~/runs/nightly"`),
  )
  assert.match(stdout, /--staging "~\/\.local\/.*" --min-free-gb "75" --remote-repo "~\/guardian"/)
  assert.match(
    stdout,
    /^OnStartupSec=5min\nOnUnitInactiveSec=30min\n\n\[Install\]\nWantedBy=timers\.target$/m,
  )
  assert.match(stdout, /^ {2}sudo systemctl enable --now kovo-run-viewer-devbox\.service$/m)
  assert.match(stdout, /^ {2}systemctl --user enable --now kovo-run-viewer-pull\.timer$/m)
  assert.match(stdout, /^ {2}tailscale serve --bg --https=4180 http:\/\/127\.0\.0\.1:4180$/m)
})

test('the devbox installer refuses other addresses and unsafe values, and keeps an unprinted token', t => {
  const home = tempDir(t)
  for (const args of [
    ...[
      ['--bind-host', '0.0.0.0'],
      ['--bind-host', '100.64.0.1'],
      ['--min-free-gb', '-1'],
    ],
    ...[
      ['--workers', 'a b'],
      ['--dest', '/srv/a b'],
      ['--dest', '/srv/a:b'],
      ['--staging', '$(id)'],
    ],
    ...[
      ['--roots', 'a%h'],
      ['--what', 'x'],
    ],
  ]) {
    const { status, stderr } = installDevbox(home, args)
    assert.equal(status, 2, args.join(' '))
    assert.match(stderr, /^install-devbox\.sh: /m)
  }
  assert.deepEqual(readdirSync(home), [])

  const first = installDevbox(home, [])
  assert.equal(first.status, 0, first.stderr)
  const config = join(home, '.config/kovo-run-viewer')
  const tokenFile = join(config, 'token.env')
  const token = readFileSync(tokenFile, 'utf8')
  assert.match(token, /^KOVO_RUN_VIEWER_TOKEN=[\w-]{32,}\n$/)
  assert.equal(lstatSync(tokenFile).mode & 0o777, 0o600)
  const unit = readFileSync(join(config, 'kovo-run-viewer-devbox.service'), 'utf8')
  assert.ok(!(first.stdout + first.stderr + unit).includes(token.trim().split('=')[1]!))
  assert.deepEqual(readdirSync(join(home, '.config/systemd/user')).sort(), [
    'kovo-run-viewer-pull.service',
    'kovo-run-viewer-pull.timer',
    'kovo-run-viewer-update.service',
    'kovo-run-viewer-update.timer',
  ])
  assert.equal(installDevbox(home, []).status, 0)
  assert.equal(readFileSync(tokenFile, 'utf8'), token)
})
