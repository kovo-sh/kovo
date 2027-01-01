// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * That a lab has to come back is one mark. It is there before a command, a job or a change of Kovo's Docker takes anything from the lab,
 * and it stays until a start that began has ended, or until the user stops or removes the lab. So whatever is killed on the way, the next
 * `kovo up` or `kovo setup` starts the lab, whether its containers have restart policies or not, and whether it is setup's own.
 * The real commands, runtimes and jobs run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { peekJob, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { markStoppedByDown, recordStart, yesTo } from '../packages/cli/src/lab-folders.mjs'
import { labContainers } from '../packages/cli/src/lab-stop.mjs'
import { leaveDocker } from '../packages/cli/src/lab-without-record.mjs'
import { labBootTask, labJobName } from '../packages/cli/src/setup-jobs.mjs'
import { labsComingBack } from '../packages/cli/src/nested-labs.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { runtimeChoiceDeps, stopSandboxBeforeReset } from '../packages/cli/src/setup-runtime.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { NONE, POLICIES } from './helpers/lab-docker.mjs'
import { atWork, jobOf, restoreOf, RUNNING, withJobs } from './helpers/lab-jobs.mjs'
import { contextOf, twoDockers, withDesktop } from './helpers/two-dockers.mjs'

const linux = { skip: SYSTEMS.Linux.skip }
const up = pc => pc.cli('up', '--no-wait', '--json')
const NEXT = { 'kovo up': up, 'kovo setup': pc => pc.cli('setup', '--json') }
const bootOf = (repo, sameApp = null) =>
  labBootTask(repo, {
    ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
    ...{ learnBuildHosts: false, force: false, sameApp },
  })
const isMarked = pc => existsSync(join(pc.home, 'labs', `${pc.shopProject}.stopped-by-down`))
const labOf = pc => [pc.labs.runs(pc.shopProject), isMarked(pc)]
const BACK = [true, false]

/** The containers of the lab have no restart policy: its lab file names none. */
async function withoutPolicies({ labs, shopProject }) {
  const ids = (await labContainers(labs.engine, shopProject)).map(({ id }) => id)
  await labs.engine.docker(['update', '--restart', 'no', ...ids])
  assert.deepEqual(labs.policies(shopProject), NONE)
}

/** Setup is finished for the app `shop`. */
function setupsOwn(pc) {
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
}

/** Kovo was off, and `kovo up` began to bring the lab back; what became of that start says `starts`. */
async function broughtBack(pc, starts) {
  const jobs = withJobs(pc)
  assert.equal((await pc.cli('down')).code, 0)
  assert.deepEqual(labOf(pc), [false, true])
  pc.world.starts = starts
  const { envelope, said } = await up(pc)
  assert.deepEqual(envelope.data?.labs, [pc.shop], said)
  delete pc.world.starts
  assert.equal(pc.labs.runs(pc.shopProject), false)
  jobs.length = 0
  return () => jobs.filter(({ repo }) => repo !== undefined)
}

const LABS = {
  "another app's lab": () => {},
  "another app's lab without restart policies": pc => withoutPolicies(pc),
  "setup's own lab": setupsOwn,
  "setup's own lab without restart policies": async pc => {
    setupsOwn(pc)
    await withoutPolicies(pc)
  },
}
const KILLS = ['killed before it begins', 'killed once it has begun']

// ---- A restore that is killed ----

for (const [which, prepare] of Object.entries(LABS))
  for (const kill of KILLS)
    for (const [name, run] of Object.entries(NEXT))
      test(`a restore ${kill}, of ${which}: ${name} makes it again, also after kovo status told of it`, async t => {
        const pc = await labComputer(t, SYSTEMS.macOS.make)
        await prepare(pc)
        const jobs = await broughtBack(pc, kill)
        await pc.cli('status', '--json')
        await run(pc)
        assert.deepEqual(jobs(), [restoreOf(pc.shop)])
        assert.deepEqual(labOf(pc), BACK)
        // Once.
        await run(pc)
        assert.equal(jobs().length, 1)
      })

test("a restore of setup's own lab that a restart of the computer made necessary is killed: kovo up makes it again", async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  setupsOwn(pc)
  await withoutPolicies(pc)
  const jobs = withJobs(pc)
  pc.labs.restart()
  for (const starts of KILLS) {
    pc.world.starts = starts
    await NEXT['kovo setup'](pc)
    assert.equal(pc.labs.runs(pc.shopProject), false)
  }
  delete pc.world.starts
  jobs.length = 0
  await up(pc)
  assert.deepEqual([jobs, labOf(pc)], [[restoreOf(pc.shop)], BACK])
})

test('a restore that failed once it had begun is not made again, and one that failed before that is', async t => {
  for (const [starts, again] of [
    ['fails once it has begun', 0],
    ['fails before it begins', 1],
  ]) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    const jobs = await broughtBack(pc, starts)
    assert.match(readJob(pc.home, labJobName(pc.shop)).result.reason, /the disk is full/)
    await up(pc)
    assert.equal(jobs().length, again, starts)
    assert.equal(pc.labs.runs(pc.shopProject), again === 1, starts)
  }
})

test('a boot of a lab that ran is killed once it has begun: the next kovo up brings the lab back', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  await withoutPolicies(pc)
  const jobs = withJobs(pc)
  pc.world.starts = 'killed once it has begun'
  const { said } = await pc.cli('lab', 'boot', '--repo', pc.shop, '--force', '--json')
  assert.match(said, /The background job stopped before it finished/)
  pc.labs.shutdown()
  delete pc.world.starts
  jobs.length = 0
  await up(pc)
  assert.deepEqual([jobs, labOf(pc)], [[restoreOf(pc.shop)], BACK])
})

test('a boot is killed together with the command that waits for it: kovo up names the lab and its command, which starts it', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  pc.labs.shutdown()
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  publishJob(pc.home, labJobName(pc.shop), jobOf(bootOf(pc.shop), RUNNING))
  for (const _ of [1, 2]) {
    const { envelope } = await up(pc)
    const command = `\`kovo lab boot --repo ${pc.shop} --json\``
    const named = envelope.warnings.find(({ message }) => message.includes(command))
    assert.match(named.message, /last boot failed\. The background job stopped before it finished/)
  }
  await pc.cli('lab', 'boot', '--repo', pc.shop, '--json')
  assert.deepEqual([jobs.map(({ kind }) => kind), labOf(pc)], [['lab_boot'], BACK])
})

// ---- The user stops the lab ----

for (const kill of KILLS)
  for (const [name, run] of Object.entries(NEXT))
    test(`a restore ${kill}, and then the user stops the lab: ${name} does not start it`, async t => {
      const pc = await labComputer(t, SYSTEMS.macOS.make)
      const jobs = await broughtBack(pc, kill)
      await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
      await run(pc)
      assert.deepEqual([jobs(), labOf(pc)], [[], [false, false]])
    })

test('kovo lab stop is killed right after it wrote down the wish of the user: nothing starts the lab', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  await up(pc)
  await NEXT['kovo setup'](pc)
  assert.deepEqual(
    [jobs.filter(({ repo }) => repo !== undefined), pc.labs.runs(pc.shopProject)],
    [[], false],
  )
})

/** People in `count` terminals wait for this lab's start, which is at work. @returns {Promise<any[]>} their answers, once it has ended */
async function waiting(t, pc, task, count) {
  publishJob(pc.home, labJobName(pc.shop), jobOf(task, RUNNING))
  await atWork(t, pc, pc.shop)
  let begun = 0
  const screen = { kind: 'plain' }
  const terminal = { interactive: true, screen, askLabVendors: async () => void (begun += 1) }
  const before = pc.world.setup
  pc.world.setup = { ...before, ...terminal }
  const waits = Array.from({ length: count }, () => pc.cli('lab', 'boot', '--repo', pc.shop))
  pc.world.setup = before
  // A restore is waited for before anything else of that call.
  while (task.kind === 'lab_boot' && begun < count) await delay(2)
  return waits
}
const stop = pc => pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
const STOPS = {
  'kovo lab stop': {
    run: stop,
    said: /The lab was stopped with `kovo lab stop`\./,
    mark: [false, false],
  },
  'kovo down': {
    run: pc => pc.cli('down'),
    said: /The lab was stopped with `kovo down`\./,
    mark: [false, true],
  },
  'kovo lab down': {
    run: pc => pc.cli('lab', 'down', '--repo', pc.shop, '--json'),
    said: /The lab boot was stopped by `kovo lab down/,
    mark: [false, false],
  },
}
for (const [name, { run, said, mark }] of Object.entries(STOPS))
  for (const count of [1, 3])
    test(`${name} ends the start that ${count} calls wait for: each says so and starts nothing, and a new boot starts`, async t => {
      const pc = await labComputer(t, SYSTEMS.macOS.make)
      const jobs = withJobs(pc)
      const waits = await waiting(t, pc, bootOf(pc.shop), count)
      const ended = await run(pc)
      assert.equal(ended.code, 0, ended.said)
      for (const answer of await Promise.all(waits)) {
        assert.equal(answer.code, 0, answer.said)
        assert.match(answer.said, said)
      }
      assert.deepEqual([jobs, labOf(pc)], [[], mark])
      assert.equal(readJob(pc.home, labJobName(pc.shop)), null, 'for everybody else it is gone')

      if (name === 'kovo down') await up(pc)
      else await pc.cli('lab', 'boot', '--repo', pc.shop, '--json')
      assert.deepEqual([jobs.filter(({ repo }) => repo !== undefined).length, labOf(pc)], [1, BACK])
    })

test('a boot that waits for a restore starts nothing when the user stops the lab meanwhile', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  const [boot] = await waiting(t, pc, restoreOf(pc.shop), 1)
  const wait = pc.cli('wait', '--json')
  await delay(50)
  assert.equal((await stop(pc)).code, 0)
  for (const answer of [await boot, await wait])
    assert.match(answer.said, STOPS['kovo lab stop'].said)
  assert.deepEqual([jobs, labOf(pc)], [[], [false, false]])
  await up(pc)
  assert.equal(pc.labs.runs(pc.shopProject), false, 'the wish of the user is still noted')
})

test('kovo down while the start of a lab ends: the next kovo up brings the lab back', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  const mark = join(pc.home, 'labs', `${pc.shopProject}.stopped-by-down`)
  // As a job does it whose start has just ended.
  const ends = `require('node:fs').rmSync(${JSON.stringify(mark)}); process.exit()`
  await atWork(t, pc, pc.shop, `process.on('SIGTERM', () => { ${ends} })`)
  assert.equal((await pc.cli('down')).code, 0)
  assert.deepEqual(labOf(pc), [false, true])
  const late = await pc.cli('wait', '--json')
  assert.doesNotMatch(late.said, STOPS['kovo down'].said, 'it has never waited for that start')
  await up(pc)
  assert.deepEqual([jobs, labOf(pc)], [[restoreOf(pc.shop)], BACK])
})

test('the user stops the lab while a boot that goes by its start still looks around: the boot says so, and kovo setup starts nothing', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const jobs = withJobs(pc)
  setupsOwn(pc)
  publishJob(pc.home, labJobName(pc.shop), jobOf(bootOf(pc.shop), RUNNING))
  await atWork(t, pc, pc.shop)
  // Because of the link, the boot asks whether Kovo's Docker is on. The user's stop comes before the answer.
  pc.link()
  const { runner } = pc.world
  let stopped = null
  pc.world.runner = async (...call) => {
    if (stopped === null) {
      stopped = stop(pc)
      assert.equal((await stopped).code, 0)
    }
    return runner(...call)
  }
  const boot = await pc.cli('lab', 'boot', '--repo', pc.shop, '--json')
  assert.match(boot.said, STOPS['kovo lab stop'].said)
  pc.putBack()
  await NEXT['kovo setup'](pc)
  assert.deepEqual([jobs.filter(({ repo }) => repo !== undefined), labOf(pc)], [[], [false, false]])
})

/** The boot of the lab behind a link is killed before it begins, with the command that waits for it. Its task has the user's yes. */
async function killedWithYes(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  withJobs(pc)
  pc.link()
  publishJob(pc.home, labJobName(pc.desk), jobOf(bootOf(pc.desk, yesTo(pc.desk)), RUNNING))
  return pc
}
const ENDS = { stop: '--app-folder', down: '--repo' }
for (const [command, flag] of Object.entries(ENDS))
  test(`kovo lab ${command} drops the yes of a boot that was killed`, async t => {
    const pc = await killedWithYes(t)
    const { envelope, said } = await pc.cli('lab', command, flag, pc.desk, '--json')
    assert.equal(envelope.status, 'ok', said)
    assert.equal(readJob(pc.home, labJobName(pc.desk)), null)
    if (command === 'down') return
    await pc.off()
    const asked = await up(pc)
    assert.equal(asked.envelope.status, 'needs_human', asked.said)
    assert.ok(asked.said.includes(`${pc.desk} is a link to ${pc.other}`), asked.said)
    assert.deepEqual(pc.world.did, [])
  })

// ---- A reset, and a change of Kovo's Docker ----

for (const [which, prepare] of Object.entries(LABS))
  test(
    `a reset with --runtime to the same sandbox ends the restore of ${which}: the lab comes back`,
    linux,
    async t => {
      const pc = await labComputer(t, SYSTEMS.Linux.make)
      await prepare(pc)
      const jobs = await broughtBack(pc, 'killed once it has begun')
      await atWork(t, pc, pc.shop)
      Object.assign(pc.world.setup, {
        probeKvm: async () => ({ kind: 'kvm' }),
        preflight: async () => ({ kind: 'ready', facts: {}, checks: [], warnings: [] }),
      })
      await pc.cli('setup', '--reset', '--runtime', 'vm', '--json')
      await up(pc)
      assert.deepEqual(jobs(), [restoreOf(pc.shop)])
      assert.deepEqual(labOf(pc), BACK)
    },
  )

for (const [which, prepare] of Object.entries(LABS))
  test(`a reset ends the restore of ${which}, and then cannot stop the machine: the lab comes back`, async t => {
    const pc = await withDesktop(t)
    await prepare(pc)
    const jobs = await broughtBack(pc, 'killed once it has begun')
    await atWork(t, pc, pc.shop)
    pc.world.stops = false
    const { envelope } = await pc.cli('setup', '--reset', '--json')
    assert.equal(envelope.status, 'error')
    assert.equal(readJob(pc.home, labJobName(pc.shop)), null)
    await up(pc)
    assert.deepEqual([jobs(), labOf(pc)], [[restoreOf(pc.shop)], BACK])
  })

for (const [which, prepare] of Object.entries({
  "another app's lab": () => {},
  "setup's own lab": setupsOwn,
}))
  test(`a reset ends the start of ${which}, which runs already, and then cannot stop the machine: after the next kovo setup Docker starts the lab again`, async t => {
    const pc = await withDesktop(t)
    await prepare(pc)
    withJobs(pc)
    markStoppedByDown(pc.home, pc.shopProject, pc.shop)
    await atWork(t, pc, pc.shop)
    pc.world.stops = false
    const reset = await pc.cli('setup', '--reset', '--json')
    assert.equal(reset.envelope.status, 'error', reset.said)
    assert.deepEqual(labOf(pc), [true, true])
    const { envelope, said } = await NEXT['kovo setup'](pc)
    assert.notEqual(envelope.status, 'error', said)
    assert.equal(envelope.data.complete, prepare === setupsOwn, said)
    assert.deepEqual(pc.labs.policies(pc.shopProject), POLICIES)
    pc.labs.restart()
    assert.equal(pc.labs.runs(pc.shopProject), true)
  })

test('a lab that the user stopped stays held when Kovo cannot leave its Docker', async t => {
  const pc = await withDesktop(t)
  const jobs = withJobs(pc)
  await pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json')
  pc.world.stops = false
  assert.equal((await pc.cli('setup', '--reset', '--json')).envelope.status, 'error')
  await NEXT['kovo setup'](pc)
  pc.labs.restart()
  assert.deepEqual(
    [jobs.filter(({ repo }) => repo !== undefined), labOf(pc), pc.labs.policies(pc.shopProject)],
    [[], [false, false], NONE],
  )
})

/** A reset ends the restore of `shop`, and the job of another lab outlives its signal. Null: the reset came to that other job first. */
async function halfEnded(t) {
  const pc = await withDesktop(t)
  const jobs = await broughtBack(pc, 'killed once it has begun')
  const zoo = join(pc.homedir, 'zoo')
  recordStart(pc.home, pc.lab(zoo), zoo, LAB_COMPOSE_FILE)
  await atWork(t, pc, pc.shop)
  await atWork(t, pc, zoo, "process.on('SIGTERM', () => {})")
  // The wait of the reset is over sooner than on a real clock.
  let waited = 0
  const slow = {
    ...contextOf(pc),
    now: () => Date.now() + waited,
    sleep: async () => {
      waited += 200
      await delay(2)
    },
  }
  await assert.rejects(
    stopSandboxBeforeReset(slow, {}, runtimeChoiceDeps, pc.home),
    /background job "lab-zoo-\S+" for the old one is still running/,
  )
  return readJob(pc.home, labJobName(pc.shop)) === null ? { pc, jobs } : null
}

test('a reset ends the restore of a lab, and another job outlives its signal: the lab comes back', async t => {
  // The order of the jobs is that of the names in a folder, which are other ones on each computer.
  let ended = null
  for (let i = 0; ended === null && i < 40; i++) ended = await halfEnded(t)
  assert.ok(ended !== null)
  const { pc, jobs } = ended
  // One restore at a time: this one follows when the other job has ended.
  const other = readJob(pc.home, labJobName(join(pc.homedir, 'zoo')))
  process.kill(other.pid, 'SIGKILL')
  while (peekJob(pc.home, labJobName(join(pc.homedir, 'zoo')), Date.now())?.kind === 'running')
    await delay(5)
  await up(pc)
  assert.ok(jobs().some(({ kind, repo }) => kind === 'lab_restore' && repo === pc.shop))
  assert.deepEqual(labOf(pc), BACK)
})

for (const hasPolicies of [true, false])
  test(`Windows: a reset ends Docker and then cannot stop the distro: a lab ${hasPolicies ? 'with' : 'without'} restart policies that ran comes back`, async t => {
    const pc = await labComputer(t, SYSTEMS.Windows.make)
    if (!hasPolicies) await withoutPolicies(pc)
    recordStartedStack(pc.home, { fingerprint: null, engine: 'wsl-kovo', host: null })
    pc.world.system = { containers: new Map(), did: [] }
    pc.world.stops = false
    assert.equal((await pc.cli('setup', '--reset', '--json')).envelope.status, 'error')
    assert.equal(pc.labs.runs(pc.shopProject), false)
    const jobs = withJobs(pc)
    await up(pc)
    assert.deepEqual([jobs, labOf(pc)], [[restoreOf(pc.shop)], BACK])
  })

test('Kovo is killed while it gives a lab back what it took: the next kovo up goes on with that', async t => {
  for (const isRestarted of [false, true]) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    const jobs = withJobs(pc)
    let taken = () => {}
    const isCut = new Promise(resolve => (taken = resolve))
    const { runner } = pc.world
    // The first policy that is given back is the last thing that this Kovo does.
    const cut = async (cmd, args, options) => {
      const answer = await runner(cmd, args, options)
      const isGiven =
        args.includes('--restart') && args.some(arg => /^(always|unless-stopped)$/.test(arg))
      if (!isGiven) return answer
      taken()
      return new Promise(() => {})
    }
    void leaveDocker(contextOf(pc, cut), pc.home, async () => {
      throw new Error('it does not stop')
    }).catch(() => {})
    await isCut
    if (isRestarted) pc.labs.shutdown()
    await up(pc)
    assert.deepEqual(jobs, isRestarted ? [restoreOf(pc.shop)] : [])
    assert.deepEqual([labOf(pc), pc.labs.policies(pc.shopProject)], [BACK, POLICIES])
  }
})

test(
  'Kovo has left the Docker of a lab whose restore it ended: it does not start that lab in the other one',
  linux,
  async t => {
    const pc = await twoDockers(t)
    const jobs = withJobs(pc)
    markStoppedByDown(pc.home, pc.shopProject, pc.shop)
    await atWork(t, pc, pc.shop)
    await pc.change('vm')
    await up(pc)
    assert.deepEqual([jobs, labOf(pc)], [[], [false, false]])
    assert.ok(pc.native.look(pc.shopProject).length > 0)
  },
)

test(
  'Kovo has left its Docker after kovo down: it brings no lab of that one back in the other one, where that is still there or not',
  linux,
  async t => {
    for (const isGone of [false, true]) {
      const pc = await twoDockers(t)
      await pc.change('vm')
      for (const project of pc.projects) pc.labs.up(project)
      assert.equal((await pc.cli('down')).code, 0)
      assert.deepEqual(labOf(pc), [false, true])
      if (isGone) rmSync(vmPaths(pc.homedir).disk)
      const { note } = await pc.change('native')
      assert.match(note, /Labs in the Kovo VM stay there with their data/)
      assert.equal(isMarked(pc), false)
      await pc.world.settled()
      assert.deepEqual(labsComingBack(contextOf(pc), pc.home), { starting: [], off: [] })
      assert.equal(pc.labs.look(pc.shopProject).length, 4)
    }
  },
)

// ---- A look that fails ----

test('Windows: the look whether Docker runs fails: a lab in a plain folder goes on, and Kovo does not say that Docker started it', async t => {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  withJobs(pc)
  pc.world.looks = false
  const { said } = await up(pc)
  assert.doesNotMatch(said, /Docker started the lab of/)
  assert.equal(pc.labs.runs(pc.deskProject), true)
})

const NO_DISTRO_RUNS = 'There are no running distributions.\r\n'
const WSL_FAILS = 'Catastrophic failure\r\nError code: Wsl/Service/E_UNEXPECTED\r\n'
/** WSL writes both to its standard output, in UTF-16. */
const wslSays = text => ({ code: 4294967295, stdout: [...text].join('\0'), stderr: '' })

test('Windows: WSL fails to say which distros run: a lab in a plain folder goes on, and Kovo does not say that Docker started it', async t => {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  withJobs(pc)
  pc.world.lists = wslSays(WSL_FAILS)
  const failed = await up(pc)
  delete pc.world.lists
  const { said } = await up(pc)
  assert.doesNotMatch(failed.said + said, /Docker started the lab of/)
  assert.equal(pc.labs.runs(pc.deskProject), true)
})

test('Windows: WSL answers with an error code because no distro runs: Kovo asks before it starts its Docker', async t => {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  await pc.offByRestart()
  pc.link()
  pc.world.lists = wslSays(NO_DISTRO_RUNS)
  const { envelope, said } = await up(pc)
  assert.equal(envelope.status, 'needs_human', said)
  assert.ok(said.includes(`${pc.desk} is a link to ${pc.other}`), said)
  assert.deepEqual(pc.world.did, [])
})

// ---- A lab that setup does not bring back ----

test("the boot of another app's lab is killed: kovo setup names the lab and its command, once in each answer", async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  withJobs(pc)
  pc.labs.shutdown()
  markStoppedByDown(pc.home, pc.shopProject, pc.shop)
  publishJob(pc.home, labJobName(pc.shop), jobOf(bootOf(pc.shop), RUNNING))
  const told = `did not start the lab of ${pc.shop} again: its last boot failed`
  const warned = async () => {
    const { envelope, said } = await NEXT['kovo setup'](pc)
    assert.equal(JSON.stringify(envelope).split(told).length - 1, 1, said)
    return envelope.warnings.find(({ message }) => message.includes(told))
  }
  const { code, message } = await warned()
  assert.equal(code, 'lab_stays_off')
  assert.ok(message.includes(`\`kovo lab boot --repo ${pc.shop} --json\``), message)
  assert.equal(pc.labs.runs(pc.shopProject), false)
  assert.ok(message.includes('The background job stopped before it finished'), message)
  // The job that started Kovo leaves it to the command that reads its end: the user may have started the lab by then.
  const result = { kind: 'ready', origin: 'http://127.0.0.1:8000', warnings: [], note: null }
  publishJob(pc.home, 'start', jobOf({ kind: 'start' }, { kind: 'finished', result }))
  assert.equal((await warned()).message, message)
  await pc.cli('lab', 'boot', '--repo', pc.shop, '--json')
  const { envelope } = await NEXT['kovo setup'](pc)
  assert.ok(!JSON.stringify(envelope).includes(told))
})
