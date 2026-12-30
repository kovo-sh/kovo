/**
 * A command takes something from a lab before a step that can fail: its restart policies before Kovo leaves a Docker, its place on Docker's
 * start list, the mark of `kovo down`. When that step fails, or Kovo is killed there, the lab stands again as it stood, at once or with the
 * next `kovo up` or `kovo setup`, and the user has to know nothing about it. A lab that was held before stays held.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`; a restore is a stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, renameSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { markStoppedByDown, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { beginStart, restLab } from '../packages/cli/src/lab-stop.mjs'
import { leaveDocker } from '../packages/cli/src/lab-without-record.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName } from '../packages/cli/src/setup-jobs.mjs'
import { chooseLinuxRuntime, runtimeChoiceDeps } from '../packages/cli/src/setup-runtime.mjs'
import { loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { PROJECT, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { NONE, POLICIES } from './helpers/lab-docker.mjs'
import { native } from './helpers/native-computer.mjs'
import { startForTest } from './helpers/spawn-async.ts'
import { contextOf, twoDockers, withDesktop } from './helpers/two-dockers.mjs'

const linux = { skip: SYSTEMS.Linux.skip }
const RUNNING = { kind: 'running', progress: { label: 'restarting the lab', step: 1, total: 3 } }
const { pid: GONE } = spawnSync(process.execPath, ['-e', ''])
const jobOf = (task, more) => ({
  ...{ schema: JOB_SCHEMA, pid: GONE, identity: null, startedAt: Date.now(), task },
  ...more,
})
const restoreOf = repo => ({ kind: 'lab_restore', repo, sameApp: null })
const isMarked = (pc, project) => existsSync(join(pc.home, 'labs', `${project}.stopped-by-down`))
const standsAsBefore = pc =>
  assert.deepEqual(
    [pc.labs.runs(pc.shopProject), pc.labs.policies(pc.shopProject)],
    [true, POLICIES],
  )

/** The jobs of this computer are the tasks in `jobs`. A restore begins the lab, as the real one does. Kovo's server answers. */
function withJobs(pc) {
  const jobs = []
  pc.world.setup = {
    ...pc.world.setup,
    checkHealth: async () => ({ ok: true, status: 200 }),
    spawnJob: () => async (home, name, task, startedAt) => {
      jobs.push(task)
      const { repo } = task
      if (repo !== undefined) {
        const project = labProjectName(repo)
        await beginStart(pc.labs.engine, home, project, repo, LAB_COMPOSE_FILE)
        pc.labs.up(project)
      }
      const result = { kind: 'ready', origin: 'http://always:3000', warnings: [], note: null }
      publishJob(home, name, jobOf(task, { startedAt, kind: 'finished', result }))
      return process.pid
    },
  }
  return jobs
}
const up = pc => pc.cli('up', '--no-wait', '--json')
const reset = pc => pc.cli('setup', '--reset', '--json')

// ---- Kovo stays in the Docker that it wanted to leave ----

test('a reset that cannot stop the machine: after a restart of Docker the lab of the user is on, as before', async t => {
  const pc = await withDesktop(t)
  pc.world.stops = false
  const { envelope, said } = await reset(pc)
  assert.equal(envelope.status, 'error', said)
  standsAsBefore(pc)
  pc.labs.restart()
  assert.deepEqual([pc.labs.runs(pc.shopProject), pc.labs.runs(pc.deskProject)], [true, false])
})

test('a reset that cannot stop the machine: a lab that was held before stays held', async t => {
  for (const word of ['stopped by the user', 'stopped with Kovo']) {
    const pc = await withDesktop(t)
    if (word === 'stopped with Kovo') markStoppedByDown(pc.home, pc.shopProject, pc.shop)
    if (word === 'stopped by the user')
      await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
    else await restLab(contextOf(pc), pc.labs.engine, pc.home, pc.shopProject, 'end')
    const before = pc.labs.look(pc.shopProject)
    pc.world.stops = false
    assert.equal((await reset(pc)).envelope.status, 'error')
    assert.deepEqual(pc.labs.look(pc.shopProject), before, word)
    pc.labs.restart()
    assert.equal(pc.labs.runs(pc.shopProject), false, word)
  }
})

test(
  '--runtime with one lab that Docker does not hold: the labs before it have their policies again, and Kovo runs on',
  linux,
  async t => {
    for (const only of ['shopProject', 'deskProject']) {
      const pc = await twoDockers(t)
      // Of both labs the folder is on record.
      recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
      pc.world.system.containers.set('kovo-kovo-1', { [PROJECT]: 'kovo' })
      Object.assign(pc.native.world, { update: 'refuses', only: pc[only] })
      await assert.rejects(pc.change('vm'), /did not leave its Docker/)
      pc.native.world.update = null
      for (const project of pc.projects) assert.deepEqual(pc.native.policies(project), POLICIES)
      assert.deepEqual(pc.world.system.did, [])
    }
  },
)

test(
  "--runtime when Kovo's own Docker on Linux does not stop: the lab of the user keeps its policies",
  linux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.stops = false
    const deps = { ...runtimeChoiceDeps, probeKvm: async () => ({ kind: 'kvm' }) }
    const state = loadSetupState(pc.home, 0)
    await assert.rejects(
      chooseLinuxRuntime(contextOf(pc), { runtime: 'vm' }, deps, pc.home, state),
      /Kovo could not stop its Docker/,
    )
    assert.equal(loadSetupState(pc.home, 0).runtime.engine, 'native')
    standsAsBefore(pc)
    assert.deepEqual(pc.labs.policies(pc.deskProject), NONE)
  },
)

test('a reset that cannot stop the machine while Docker still has to start a part of the lab: the next kovo up starts it', async t => {
  const pc = await withDesktop(t)
  const jobs = withJobs(pc)
  pc.labs.shutdown()
  pc.labs.addToList(pc.shopProject)
  // The script that takes a lab off that list runs for real.
  const { runner } = pc.world
  const { sandbox } = pc.labs.engine
  pc.world.runner = (cmd, args, options) =>
    cmd === 'sh'
      ? sandbox.runner(cmd, args, { ...options, env: sandbox.env })
      : runner(cmd, args, options)
  pc.world.stops = false
  assert.equal((await reset(pc)).envelope.status, 'error')
  assert.deepEqual(pc.labs.list(), ['stopped-of-other'])
  assert.deepEqual(pc.labs.policies(pc.shopProject), POLICIES)
  assert.equal((await up(pc)).envelope.status, 'ok')
  assert.deepEqual(jobs, [restoreOf(pc.shop)])
  standsAsBefore(pc)
})

test('a reset that ended the restore of a lab and then cannot stop the machine: the next kovo up restores the lab', async t => {
  const pc = await withDesktop(t)
  const jobs = withJobs(pc)
  // The restore has begun, and no container runs yet.
  pc.labs.shutdown()
  const { child } = startForTest(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    ...{ cwd: pc.homedir, env: process.env, detached: true },
  })
  const own = { pid: child.pid, identity: identityOf(child.pid) }
  const running = jobOf(restoreOf(pc.shop), { ...RUNNING, ...own })
  publishJob(pc.home, labJobName(pc.shop), running)
  pc.world.stops = false
  assert.equal((await reset(pc)).envelope.status, 'error')
  assert.equal(readJob(pc.home, labJobName(pc.shop)), null)
  assert.equal((await up(pc)).envelope.status, 'ok')
  assert.deepEqual(jobs, [restoreOf(pc.shop)])
})

/** Kovo is killed on its way out of its Docker: while it holds the labs, or while the machine stops. */
const KILLED = {
  'while it holds the labs': async pc => {
    const { runner } = pc.world
    const never = new Promise(() => {})
    let taken = () => {}
    const isTaken = new Promise(resolve => (taken = resolve))
    const cut = async (cmd, args, options) => {
      const answer = await runner(cmd, args, options)
      const isUpdate = args.includes('update') && args.some(arg => arg.includes(pc.shopProject))
      if (!isUpdate) return answer
      taken()
      return never
    }
    void leaveDocker(contextOf(pc, cut), pc.home, () => never)
    await isTaken
  },
  'while the machine stops': pc =>
    new Promise(resolve => {
      void leaveDocker(contextOf(pc), pc.home, () => new Promise(() => resolve()))
    }),
}
for (const [when, kill] of Object.entries(KILLED))
  for (const isRestarted of [false, true])
    test(`Kovo is killed on its way out of its Docker, ${when}${isRestarted ? ', and then Docker starts anew' : ''}: the next kovo up puts the lab right`, async t => {
      const pc = await labComputer(t, SYSTEMS.macOS.make)
      const jobs = withJobs(pc)
      await kill(pc)
      assert.deepEqual(pc.labs.policies(pc.shopProject), NONE)
      if (isRestarted) pc.labs.restart()
      const { envelope, said } = await up(pc)
      assert.equal(envelope.status, 'ok', said)
      assert.deepEqual(jobs, isRestarted ? [restoreOf(pc.shop)] : [])
      standsAsBefore(pc)
      assert.deepEqual(pc.labs.policies(pc.deskProject), NONE)
      // Once: what the user stops after that stays off.
      await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
      assert.equal((await up(pc)).envelope.status, 'ok')
      assert.equal(pc.labs.runs(pc.shopProject), false)
    })

test('Kovo is killed on its way out of its Docker, and another folder is at the path of the lab by then: Docker does not start it, until its own is back', async t => {
  for (const isRestarted of [false, true]) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    const jobs = withJobs(pc)
    await KILLED['while the machine stops'](pc)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(pc.other, pc.shop)
    if (isRestarted) pc.labs.restart()
    for (const _ of [1, 2]) {
      assert.equal((await up(pc)).envelope.status, 'ok')
      assert.deepEqual([jobs, pc.labs.policies(pc.shopProject)], [[], NONE])
    }
    renameSync(pc.shop, `${pc.shop}-link`)
    renameSync(`${pc.shop}-before`, pc.shop)
    assert.equal((await up(pc)).envelope.status, 'ok')
    standsAsBefore(pc)
  }
})

test('Kovo is killed on its way out of its Docker, and the user stops the lab before any other command: it stays off', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  await KILLED['while the machine stops'](pc)
  await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
  assert.equal((await up(pc)).envelope.status, 'ok')
  pc.labs.restart()
  assert.deepEqual([jobs, pc.labs.runs(pc.shopProject)], [[], false])
})

test('Windows: a reset that ends Docker and then cannot stop the distro: the next kovo up starts the lab again', async t => {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  recordStartedStack(pc.home, { fingerprint: null, engine: 'wsl-kovo', host: null })
  pc.world.system = { containers: new Map(), did: [] }
  pc.world.stops = false
  const { envelope, said } = await reset(pc)
  assert.equal(envelope.status, 'error', said)
  assert.equal(pc.labs.runs(pc.shopProject), false)
  const jobs = withJobs(pc)
  assert.equal((await up(pc)).envelope.status, 'ok')
  assert.deepEqual(jobs, [restoreOf(pc.shop)])
  standsAsBefore(pc)
})

test(
  'once Kovo has left a Docker, no later command gives the labs there their policies back',
  linux,
  async t => {
    const pc = await twoDockers(t)
    await pc.change('vm')
    await pc.change('native')
    await pc.world.settled()
    assert.deepEqual(pc.native.policies(pc.shopProject), NONE)
    assert.ok(!existsSync(join(pc.home, 'labs', 'leaving-docker')))
  },
)

// ---- A start that was cut off ----

/** Kovo's server runs, as after a `kovo up` or a restore that was killed before it was done with the labs. */
async function serverRuns(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  const jobs = withJobs(pc)
  await restLab(contextOf(pc), pc.labs.engine, pc.home, pc.shopProject, 'end')
  return { ...pc, jobs: () => jobs.filter(({ kind }) => kind === 'lab_restore') }
}
const NEXT = { 'kovo up': up, 'kovo setup': pc => pc.cli('setup', '--json') }

for (const [name, run] of Object.entries(NEXT)) {
  test(`a restore that was killed after the start of the lab had begun is made again by ${name}`, async t => {
    const pc = await serverRuns(t)
    publishJob(pc.home, labJobName(pc.shop), jobOf(restoreOf(pc.shop), RUNNING))
    await run(pc)
    assert.deepEqual(pc.jobs(), [restoreOf(pc.shop)])
    standsAsBefore(pc)
  })

  test(`a restore that was killed is not made again by ${name} once the user has stopped the lab`, async t => {
    const pc = await serverRuns(t)
    publishJob(pc.home, labJobName(pc.shop), jobOf(restoreOf(pc.shop), RUNNING))
    await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
    await run(pc)
    assert.deepEqual([pc.jobs(), pc.labs.runs(pc.shopProject)], [[], false])
  })
}

test('a kovo up that was killed before it started the labs again: kovo setup starts them, although Kovo runs', async t => {
  const pc = await serverRuns(t)
  // It had come back before, from an earlier `kovo down`.
  const earlier = { startedAt: Date.now() - 60_000, kind: 'finished', result: { kind: 'ready' } }
  publishJob(pc.home, labJobName(pc.shop), jobOf(restoreOf(pc.shop), earlier))
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  await NEXT['kovo setup'](pc)
  assert.deepEqual(pc.jobs(), [restoreOf(pc.shop)])
  assert.deepEqual([pc.labs.runs(pc.shopProject), isMarked(pc, pc.shopProject)], [true, false])
})

test('kovo setup does not repeat a restore that failed, while Kovo runs', async t => {
  const pc = await serverRuns(t)
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  const result = { kind: 'error', reason: 'the disk is full', fixes: [] }
  publishJob(pc.home, labJobName(pc.shop), jobOf(restoreOf(pc.shop), { kind: 'finished', result }))
  await NEXT['kovo setup'](pc)
  assert.deepEqual([pc.jobs(), isMarked(pc, pc.shopProject)], [[], true])
})

// ---- A restart of the machine that did not come to its stop ----

test('a machine that cannot be stopped for a restart: the lab that runs in it goes on, and Kovo does not say that Docker started it', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  Object.assign(pc.world, { broken: true, stops: false })
  assert.notEqual((await up(pc)).code, 0)
  Object.assign(pc.world, { broken: false, stops: true })
  const { envelope, said } = await up(pc)
  assert.equal(envelope.status, 'ok', said)
  assert.doesNotMatch(said, /Docker started the lab of/)
  assert.equal(pc.labs.runs(pc.deskProject), true)
})

// ---- The user's yes ----

test('a yes that Kovo keeps for a lab that kovo down stopped: kovo up makes that start, with its flags', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const attic = join(pc.homedir, 'attic')
  pc.lab(attic)
  await pc.off()
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  renameSync(attic, `${attic}-before`)
  symlinkSync(pc.other, attic)
  const boot = ['lab', 'boot', '--repo', pc.shop, '--port', '4000', '--same-app', '--json']
  const asked = await pc.cli(...boot)
  assert.equal(asked.envelope.status, 'needs_human', asked.said)
  assert.match(asked.said, /Kovo keeps the user's yes for the lab of \S+shop/)
  renameSync(attic, `${attic}-link`)
  renameSync(`${attic}-before`, attic)
  const jobs = withJobs(pc)
  const { said, envelope } = await up(pc)
  assert.doesNotMatch(said, /its last boot failed/)
  assert.deepEqual(envelope.data.labs, [pc.shop])
  assert.deepEqual(
    jobs.map(({ kind, repo, port }) => ({ kind, repo, port })),
    [{ kind: 'lab_boot', repo: pc.shop, port: 4000 }],
  )
  assert.equal(readJob(pc.home, labJobName(pc.shop)).result.kind, 'ready')
})
