// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * After a restart of the computer Docker starts the apps with a restart policy again, and not what Kovo adds to each lab. So a lab of an
 * app that setup is not for ran by halves until somebody booted it. Each start of Kovo brings every such lab back, setup's own first, or
 * stops what Docker has started of it; until then `kovo status` and `kovo doctor` name it. A lab of which nothing runs stays off.
 * The real commands and the real jobs run on the stand-in computer of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, renameSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { halfLabChecks } from '../packages/cli/src/doctor-checks.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { labRunning } from '../packages/cli/src/lab-helpers.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { beginStart, runningLabJobs } from '../packages/cli/src/lab-stop.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { jobDeps, labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { atWork, jobOf, restoreOf, RUNNING, withJobs } from './helpers/lab-jobs.mjs'
import { drawOrders } from './helpers/lab-orders.mjs'
import { contextOf } from './helpers/two-dockers.mjs'

const HELPERS = ['kovo-egress', 'kovo-ext']
const up = pc => pc.cli('up', '--no-wait', '--json')
const setup = pc => pc.cli('setup', '--json')
const bootOf = repo => `\`kovo lab boot --repo ${repo} --json\``

/**
 * Setup is finished for `shop`, and `zoo` and `app` (its path comes first) have labs too; all run, with Kovo's helpers. `jobs`: the labs
 * in the order of their starts.
 */
async function computer(t) {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  pc.labs.remove(pc.deskProject)
  const [app, zoo] = ['app', 'zoo'].map(name => join(pc.homedir, name))
  const projects = new Map([[pc.shop, pc.shopProject]])
  for (const repo of [app, zoo]) {
    projects.set(repo, pc.lab(repo))
    recordStart(pc.home, projects.get(repo), repo, LAB_COMPOSE_FILE)
  }
  for (const project of projects.values()) {
    const record = readLabRecord(pc.home, project)
    const services = Object.fromEntries(HELPERS.map(name => [name, {}]))
    const restore = { ...record.restore, override: JSON.stringify({ services }) }
    writeLabRecord(pc.home, project, { ...record, restore })
    pc.labs.helpers.set(project, HELPERS)
    pc.labs.up(project)
  }
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  const tasks = withJobs(pc)
  const standOf = async repo => {
    const { restore } = readLabRecord(pc.home, projects.get(repo))
    const running = await labRunning(pc.labs.engine, projects.get(repo), restore)
    return running.kind === 'app_off' && running.ids.length === 0 ? 'off' : running.kind
  }
  // As the real look has it: an app whose helpers are off is no live lab.
  pc.world.setup.labLive = async (_ctx, _engine, _home, repo) => {
    const kind = await standOf(repo)
    return kind === 'whole' ? { kind: 'live' } : { kind: 'down', reason: kind }
  }
  return {
    ...{ ...pc, app, zoo, project: repo => projects.get(repo) },
    stands: async () => Promise.all([pc.shop, app, zoo].map(standOf)),
    restores: () => tasks.filter(({ repo }) => repo !== undefined).map(({ repo }) => repo),
    isMarked: repo => existsSync(join(pc.home, 'labs', `${projects.get(repo)}.stopped-by-down`)),
  }
}
const WHOLE = ['whole', 'whole', 'whole']

for (const [name, run] of Object.entries({ 'kovo setup': setup, 'kovo up': up })) {
  test(`after a restart ${name} brings every lab back that runs by halves, setup's own first`, async t => {
    const pc = await computer(t)
    pc.labs.restart()
    assert.deepEqual(await pc.stands(), ['part_off', 'part_off', 'part_off'])
    const { envelope, said } = await run(pc)
    assert.equal(envelope.status, 'ok', said)
    assert.deepEqual(pc.restores(), [pc.shop, pc.app, pc.zoo])
    assert.deepEqual(await pc.stands(), WHOLE)
    if (run === up) assert.deepEqual(envelope.data.labs, [pc.shop, pc.app, pc.zoo])
    // Once.
    await run(pc)
    assert.equal(pc.restores().length, 3)
  })

  test(`${name} leaves a lab off of which nothing runs, and brings back those that kovo down stopped`, async t => {
    const pc = await computer(t)
    // Without a restart policy, no start of Docker starts any of it.
    const ids = pc.labs.look(pc.project(pc.zoo)).map(({ id }) => id)
    await pc.labs.engine.docker(['update', '--restart', 'no', ...ids])
    pc.labs.restart()
    const before = pc.labs.look(pc.project(pc.zoo))
    assert.deepEqual(await pc.stands(), ['part_off', 'part_off', 'off'])
    const isLeftAlone = async () => {
      assert.deepEqual(await pc.stands(), ['whole', 'whole', 'off'])
      assert.deepEqual(pc.labs.look(pc.project(pc.zoo)), before)
      assert.equal(pc.isMarked(pc.zoo), false)
      const status = await pc.cli('status', '--json')
      assert.ok(!status.said.includes(pc.zoo), status.said)
    }
    const { envelope, said } = await run(pc)
    assert.equal(envelope.status, 'ok', said)
    assert.ok(!said.includes(pc.zoo), said)
    assert.deepEqual(pc.restores(), [pc.shop, pc.app])
    await isLeftAlone()

    assert.equal((await pc.cli('down')).code, 0)
    assert.deepEqual(await pc.stands(), ['off', 'off', 'off'])
    await run(pc)
    assert.deepEqual(pc.restores(), [pc.shop, pc.app, pc.shop, pc.app])
    await isLeftAlone()
  })
}

test('the job that starts Kovo brings the other labs back after the one of setup', async t => {
  const pc = await computer(t)
  pc.labs.restart()
  const order = []
  const labRestore = async (_ctx, { repo }) => {
    order.push([repo, await pc.stands()])
    pc.labs.up(pc.project(repo))
    return {
      kind: 'ready',
      origin: 'http://always:3000',
      projectId: 'p',
      services: [],
      warnings: [],
    }
  }
  const deps = {
    ...{ ...jobDeps, ...pc.world.setup, labRestore, labEngine: () => pc.labs.engine },
    runtime: () => ({
      ensureRunning: async () => ({ kind: 'ready', engine: 'native', dockerHost: null }),
    }),
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
    loadImages: async () => {},
  }
  // Each in a process of its own, which goes on when this one has ended.
  const ends = []
  deps.spawnJob = ctx => async (home, name, task, startedAt) => {
    ends.push(runJobTask(ctx, home, name, task, deps, startedAt))
    return process.pid
  }
  await runJobTask(contextOf(pc), pc.home, 'start', { kind: 'start' }, deps, Date.now())
  await Promise.all(ends)
  assert.equal(
    readJob(pc.home, 'start').result.kind,
    'ready',
    JSON.stringify(readJob(pc.home, 'start')),
  )
  assert.deepEqual(order, [
    [pc.shop, ['part_off', 'part_off', 'part_off']],
    [pc.app, ['whole', 'part_off', 'part_off']],
    [pc.zoo, ['whole', 'whole', 'part_off']],
  ])
})

for (const [name, run] of Object.entries({ 'kovo setup': setup, 'kovo up': up }))
  test(`${name} leaves a lab off that the user stopped, and stops a lab whose folder is another one now`, async t => {
    const pc = await computer(t)
    assert.equal((await pc.cli('lab', 'stop', '--app-folder', pc.app, '--json')).code, 0)
    renameSync(pc.zoo, `${pc.zoo}-before`)
    mkdirSync(pc.zoo)
    pc.labs.restart()
    assert.deepEqual(await pc.stands(), ['part_off', 'off', 'part_off'])
    const { envelope, said } = await run(pc)
    assert.equal(envelope.status, 'ok', said)
    assert.deepEqual([pc.restores(), await pc.stands()], [[pc.shop], ['whole', 'off', 'off']])
    assert.equal(pc.labs.runs(pc.project(pc.zoo)), false)
    const about = envelope.warnings.filter(({ message }) => message.includes(pc.zoo))
    assert.match(JSON.stringify([about, envelope.data.message]), /topped the lab of [^ ]+zoo/, said)
    assert.ok(!said.includes(`lab of ${pc.app}`), said)
    // Docker starts nothing of it with the next restart either.
    pc.labs.restart()
    assert.equal(pc.labs.runs(pc.project(pc.zoo)), false)
  })

test('until then kovo status and kovo doctor name each lab that runs without its helpers, and start nothing', async t => {
  const pc = await computer(t)
  pc.labs.restart()
  const status = await pc.cli('status', '--json')
  const named = status.envelope.warnings.filter(({ code }) => code === 'lab_part_off')
  assert.deepEqual(
    named.map(({ message }) => [pc.app, pc.zoo].filter(repo => message.includes(bootOf(repo)))),
    [[pc.app], [pc.zoo]],
    status.said,
  )
  assert.match(named[0].message, /^The lab of \S+app runs without kovo-egress, kovo-ext, /)
  assert.equal(status.envelope.data.next.command, 'kovo setup --json')
  const rows = () => halfLabChecks(contextOf(pc), pc.home, pc.labs.engine.docker)
  const shown = await rows()
  assert.deepEqual(
    shown.map(({ status, required, hint }) => [status, required, hint]),
    [pc.app, pc.shop, pc.zoo].map(repo => ['WARN', false, `${bootOf(repo)} starts it as a whole.`]),
  )
  assert.deepEqual([pc.restores(), (await pc.stands()).length], [[], 3])

  await setup(pc)
  const after = await pc.cli('status', '--json')
  assert.deepEqual(
    after.envelope.warnings.filter(({ code }) => code === 'lab_part_off'),
    [],
  )
  assert.deepEqual(await rows(), [])
})

test('the memory is not enough for the second lab: it stops, the third is not tried, and both are named with their commands', async t => {
  const pc = await computer(t)
  pc.labs.restart()
  const { spawnJob } = pc.world.setup
  pc.world.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.repo !== pc.app) return spawnJob(ctx, deps)(home, name, task, startedAt)
    const labRestore = async () => {
      await beginStart(pc.labs.engine, home, pc.project(pc.app), pc.app, LAB_COMPOSE_FILE)
      pc.labs.up(pc.project(pc.app))
      return {
        ...{ kind: 'failed', stage: 'start', fixBy: 'sandbox_memory', services: [], fixes: [] },
        hint: 'web ran out of memory.',
      }
    }
    await runJobTask(ctx, home, name, task, { ...deps, labRestore }, startedAt)
    return process.pid
  }
  for (const run of [setup, pc => pc.cli('status', '--json')]) {
    const { envelope, said } = await run(pc)
    for (const repo of [pc.app, pc.zoo])
      assert.ok(
        envelope.warnings.some(({ message }) => message.includes(bootOf(repo))),
        said,
      )
    assert.match(said, /zoo.*ran out of memory when Kovo started the lab of \S+app/)
  }
  assert.deepEqual([pc.restores(), await pc.stands()], [[pc.shop], ['whole', 'off', 'off']])
  await up(pc)
  pc.labs.restart()
  assert.equal(
    [pc.app, pc.zoo].some(repo => pc.labs.runs(pc.project(repo))),
    false,
  )
  assert.deepEqual([pc.app, pc.zoo].map(pc.isMarked), [false, false])
})

test('a restore that fails before it begins leaves no half of the lab on, and the next kovo up makes it again', async t => {
  const pc = await computer(t)
  pc.labs.restart()
  pc.world.starts = 'fails before it begins'
  await up(pc)
  assert.deepEqual(await pc.stands(), ['off', 'off', 'off'])
  assert.match(
    readJob(pc.home, labJobName(pc.zoo)).result.reason,
    /disk is full.* Kovo stopped the lab/,
  )
  delete pc.world.starts
  await up(pc)
  assert.deepEqual(await pc.stands(), WHOLE)
})

test('kovo down stops the restore too that another one has started at its end meanwhile, and the next start makes it', async t => {
  const pc = await computer(t)
  await pc.labs.engine.docker(['stop', ...pc.labs.look(pc.project(pc.zoo)).map(({ id }) => id)])
  let isStarted = false
  const { runner } = pc.world
  pc.world.runner = async (...call) => {
    const isLast = call[1].includes('stop') && JSON.stringify(call[1]).includes(pc.project(pc.shop))
    if (isLast && !isStarted) {
      isStarted = true
      await atWork(t, pc, pc.zoo)
    }
    return runner(...call)
  }
  const { code, said } = await pc.cli('down')
  assert.equal(code, 0, said)
  assert.deepEqual([isStarted, runningLabJobs(pc.home, Date.now())], [true, []])
  assert.match(said, /zoo/)
  assert.ok(pc.isMarked(pc.zoo))
  pc.world.runner = runner
  await up(pc)
  assert.deepEqual(await pc.stands(), WHOLE)
})

/** Until no lab has a job at work. */
const settled = async pc => {
  while (runningLabJobs(pc.home, Date.now()).length > 0) await delay(5)
}

for (const [end, by] of Object.entries({
  'kovo lab stop': pc => pc.cli('lab', 'stop', '--app-folder', pc.shop, '--json'),
  'kovo lab down': pc => pc.cli('lab', 'down', '--repo', pc.shop, '--json'),
  'a kill': async pc => ({
    code: Number(!process.kill(readJob(pc.home, labJobName(pc.shop)).pid, 'SIGKILL')),
  }),
}))
  test(`${end} of the lab that is being restored does not cost the other labs their restore`, async t => {
    const pc = await computer(t)
    assert.equal((await pc.cli('down')).code, 0)
    const { spawnJob } = pc.world.setup
    // The restore of `shop` takes its time, in a process of its own.
    pc.world.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
      if (task.repo !== pc.shop) return spawnJob(ctx, deps)(home, name, task, startedAt)
      await atWork(t, pc, pc.shop)
      return readJob(home, name).pid
    }
    const { envelope, said } = await up(pc)
    assert.deepEqual(envelope.data.labs, [pc.shop, pc.app, pc.zoo], said)
    // They wait, and say for which one.
    assert.deepEqual(await pc.stands(), ['off', 'off', 'off'])
    assert.deepEqual(readJob(pc.home, labJobName(pc.zoo)).progress.waitsFor, pc.shop)
    const ended = await by(pc)
    assert.equal(ended.code, 0, ended.said)
    await settled(pc)
    assert.deepEqual(
      [pc.app, pc.zoo].map(repo => pc.labs.runs(pc.project(repo))),
      [true, true],
    )
    assert.deepEqual(pc.restores(), [pc.app, pc.zoo])
  })

test('kovo up during a boot of the app of setup brings the other labs back, as it says', async t => {
  const pc = await computer(t)
  assert.equal((await pc.cli('down')).code, 0)
  let answer
  const labBoot = async () => {
    answer = await up(pc)
    assert.deepEqual(await pc.stands(), ['off', 'off', 'off'])
    await beginStart(pc.labs.engine, pc.home, pc.shopProject, pc.shop, LAB_COMPOSE_FILE)
    pc.labs.up(pc.shopProject)
    return {
      kind: 'ready',
      origin: 'http://always:3000',
      projectId: 'p',
      services: [],
      warnings: [],
    }
  }
  const enableLocalLab = async () => ({ kind: 'enabled' })
  const deps = {
    ...jobDeps,
    ...pc.world.setup,
    labBoot,
    enableLocalLab,
    labEngine: () => pc.labs.engine,
  }
  const task = {
    ...{
      kind: 'lab_boot',
      repo: pc.shop,
      source: { kind: 'not_copied' },
      composeFile: LAB_COMPOSE_FILE,
    },
    ...{
      service: null,
      port: null,
      projectId: null,
      learnBuildHosts: false,
      force: false,
      sameApp: null,
    },
  }
  // As `awaitJob` and the job's own process do it.
  const [name, startedAt] = [labJobName(pc.shop), Date.now()]
  const own = { pid: process.pid, identity: identityOf(process.pid), startedAt }
  publishJob(pc.home, name, jobOf(task, { ...RUNNING, ...own }))
  // `kovo lab boot` starts Kovo's machine first.
  await runJobTask(contextOf(pc), pc.home, name, task, deps, startedAt)
  for (const repo of [pc.app, pc.zoo])
    assert.match(
      answer.envelope.data.message,
      new RegExp(`The lab of ${repo} is starting again in the background`),
    )
  await settled(pc)
  assert.deepEqual(await pc.stands(), WHOLE)
})

test('kovo setup makes a restore that fails before it begins once, not twice', async t => {
  const pc = await computer(t)
  pc.labs.stop(pc.shopProject)
  pc.world.starts = 'fails before it begins'
  const { spawnJob } = pc.world.setup
  // As the real one: it returns once the process is there, which needs some time until it runs.
  const ends = []
  pc.world.setup.spawnJob =
    (ctx, deps) =>
    async (...job) => {
      ends.push(delay(50).then(() => spawnJob(ctx, deps)(...job)))
      return process.pid
    }
  const { said } = await setup(pc)
  for (const end of ends) await end
  assert.match(said, /disk is full/)
  assert.deepEqual(pc.restores(), [pc.shop])
})

test('a lab that waits for its turn stays off when the memory was not enough for the one before it', async t => {
  const pc = await computer(t)
  const ctx = contextOf(pc)
  assert.equal((await pc.cli('down')).code, 0)
  const [task, startedAt] = [restoreOf(pc.app), Date.now()]
  const own = { pid: process.pid, identity: identityOf(process.pid), startedAt }
  publishJob(pc.home, labJobName(pc.app), jobOf(task, { ...RUNNING, ...own }))
  const deps = { ...jobDeps, ...pc.world.setup, labEngine: () => pc.labs.engine }
  const full = {
    kind: 'failed',
    stage: 'start',
    fixBy: 'sandbox_memory',
    services: [],
    fixes: [],
    hint: 'web ran out of memory.',
  }
  const labRestore = async () => {
    await deps.spawnJob(ctx, deps)(pc.home, labJobName(pc.zoo), restoreOf(pc.zoo), startedAt + 1)
    assert.equal(readJob(pc.home, labJobName(pc.zoo)).progress.waitsFor, pc.app)
    return full
  }
  await runJobTask(ctx, pc.home, labJobName(pc.app), task, { ...deps, labRestore }, startedAt)
  await delay(100)
  assert.deepEqual(await pc.stands(), ['off', 'off', 'off'])
  assert.match(
    readJob(pc.home, labJobName(pc.zoo)).result.reason,
    /ran out of memory when Kovo started the lab of \S+app/,
  )
  assert.equal(pc.isMarked(pc.zoo), false)
})

test('a lab that somebody stopped with docker stop stays off after kovo up', async t => {
  const pc = await computer(t)
  pc.labs.stop(pc.project(pc.zoo))
  await up(pc)
  assert.deepEqual(await pc.stands(), ['whole', 'whole', 'off'])
})

test('after any order of commands, some at the same time, each lab is on or off as the last one about it said', async t => {
  await drawOrders(t, await computer(t), 1, 8)
})
