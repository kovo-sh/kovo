// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * After a restart of the computer Docker starts the apps with a restart policy again, and not what Kovo adds to each lab. So a lab of an
 * app that setup is not for ran by halves until somebody booted it. Each start of Kovo brings every such lab back, setup's own first, or
 * stops what Docker has started of it; until then `kovo status` and `kovo doctor` name it. A lab of which nothing runs stays off.
 * The real commands and the real jobs run on the stand-in computer of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { JOB_POLL_MS, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { halfLabChecks } from '../packages/cli/src/doctor-checks.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { giveTurn, hasTurn, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { LABS_JOB } from '../packages/cli/src/lab-held-files.mjs'
import { labRunning } from '../packages/cli/src/lab-helpers.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import {
  beginStart,
  isStartingLabs,
  letStart,
  runningLabJobs,
} from '../packages/cli/src/lab-stop.mjs'
import { waitingLabs } from '../packages/cli/src/lab-now.mjs'
import { beginTurns, startInTurn } from '../packages/cli/src/labs-after-restart.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { jobDeps, labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { waitSources } from '../packages/cli/src/wait-sources.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { atWork, GONE, jobOf, restoreOf, RUNNING, withJobs } from './helpers/lab-jobs.mjs'
import { withJobProcesses } from './helpers/lab-job-process.mjs'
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
async function computer(t, system = 'Windows', more = []) {
  const pc = await labComputer(t, SYSTEMS[system].make)
  pc.labs.remove(pc.deskProject)
  const [app, zoo] = ['app', 'zoo'].map(name => join(pc.homedir, name))
  const projects = new Map([[pc.shop, pc.shopProject]])
  const others = [app, zoo, ...more.map(name => join(pc.homedir, name))]
  for (const repo of others) {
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
    // `kovo lab down` removed it.
    if (readLabRecord(pc.home, projects.get(repo)) === null) return { kind: 'unrecorded' }
    const kind = await standOf(repo)
    return kind === 'whole' ? { kind: 'live' } : { kind: 'down', reason: kind }
  }
  return {
    ...{ ...pc, app, zoo, others, project: repo => projects.get(repo) },
    stands: async () => Promise.all([pc.shop, app, zoo].map(standOf)),
    restores: () => tasks.filter(({ repo }) => repo !== undefined).map(({ repo }) => repo),
    isMarked: repo => existsSync(join(pc.home, 'labs', `${projects.get(repo)}.stopped-by-down`)),
  }
}
const WHOLE = ['whole', 'whole', 'whole']
const lookAt = pc => ({ engineOf: () => pc.labs.engine, labLive: pc.world.setup.labLive })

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
  await settled(pc)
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
  const rows = () => halfLabChecks(contextOf(pc), pc.home, lookAt(pc))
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

/** Until no lab has a job at work, or waits for its turn. */
const settled = async pc => {
  while (isStartingLabs(pc.home, Date.now())) await delay(5)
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
    assert.deepEqual(waitingLabs(contextOf(pc), pc.home), [
      { kind: 'waits', repo: pc.app, before: pc.shop },
      { kind: 'waits', repo: pc.zoo, before: pc.shop },
    ])
    assert.deepEqual(runningLabJobs(pc.home, Date.now()), [labJobName(pc.shop)])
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
    giveTurn(pc.home, pc.project(pc.zoo))
    await beginTurns(ctx, lookAt(pc), pc.home, deps.spawnJob(ctx, deps))
    assert.deepEqual(waitingLabs(ctx, pc.home), [{ kind: 'waits', repo: pc.zoo, before: pc.app }])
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

/** The computer with a lab at `mono` too, and with one inside that folder, which the user has stopped. Folders count on this one. */
async function nested(t) {
  const names = ['mono', 'mono/web']
  const pc = await computer(t, 'macOS', names)
  const [mono, web] = names.map(name => join(pc.homedir, name))
  assert.equal((await pc.cli('lab', 'stop', '--app-folder', web, '--json')).code, 0)
  return { pc, mono, web }
}

const isRoot = process.platform === 'win32' || process.getuid() === 0
/** What the log says of the labs that wait. */
const turnLines = pc => {
  const log = join(pc.home, 'logs', 'setup.log')
  const lines = existsSync(log) ? readFileSync(log, 'utf8').split('\n') : []
  return lines.filter(line => line.includes(' lab_turn='))
}

/**
 * The job that starts labs in turn, with `app` and `zoo` in line after `kovo down`. `repair` is called after 40 pauses, and also when the
 * job has looked at the clock far more often than it does in so many rounds.
 */
async function inTurn(pc, repair = () => {}) {
  const started = []
  let [pauses, looks] = [0, 0]
  const sleep = async ms => {
    assert.equal(ms, JOB_POLL_MS)
    if (++pauses === 40) repair()
    if (pauses > 80) throw new Error('the labs wait for ever')
  }
  const now = () => {
    if (++looks === 5_000) repair()
    return Date.now()
  }
  const spawnJob = async (_home, _name, { repo }) => {
    started.push(repo)
    return GONE
  }
  await startInTurn({ ...contextOf(pc), sleep, now }, lookAt(pc), pc.home, Date.now(), spawnJob)
  return { started, pauses }
}

test('a file that this user may not read keeps its own lab off and no other one, and the log has each failure once', async t => {
  if (isRoot) return t.skip('root reads everything')
  const pc = await computer(t)
  assert.equal((await pc.cli('down')).code, 0)
  const inRun = name => join(pc.home, 'run', `${name}.json`)
  const line = () => [pc.app, pc.zoo].forEach(repo => giveTurn(pc.home, pc.project(repo)))
  const labs = join(pc.home, 'labs')
  const owner = `the user with the number ${statSync(labs).uid}`
  // As `sudo kovo lab boot` leaves them: of an app that is not in line, and of one that is.
  const closed = [inRun(labJobName(join(pc.homedir, 'fresh'))), inRun(labJobName(pc.app))]
  for (const path of closed) writeFileSync(path, '{}\n', { mode: 0 })
  writeFileSync(join(labs, 'kovo-lab-fresh.stopped-by-down'), pc.desk, { mode: 0 })

  // And one that is about every lab: no lab can start until it can be read.
  line()
  chmodSync(labs, 0)
  const held = await inTurn(pc, () => chmodSync(labs, 0o700))
  assert.deepEqual(held, { started: [pc.zoo], pauses: 42 })
  const [all, one, ...more] = turnLines(pc)
  assert.match(all, /lab_turn=error reason="EACCES: permission denied, scandir '\S+labs'"/)
  assert.ok(one.includes(`may not read ${closed[1]}, which belongs to ${owner}.`), one)
  assert.deepEqual(more, [])

  const { envelope, said } = await pc.cli('status', '--json')
  const about = envelope.warnings.filter(({ message }) => message.includes(pc.app))
  assert.equal(about.length, 1, said)
  assert.equal(about[0].code, 'lab_stays_off')
  assert.ok(one.includes(about[0].message), about[0].message)
  const first = await up(pc)
  assert.deepEqual(first.envelope.data.labs, [pc.shop, pc.zoo], first.said)
  assert.ok(first.said.includes(closed[1]), first.said)
  for (const path of closed) rmSync(path)
  assert.deepEqual((await up(pc)).envelope.data.labs, [pc.app])
  assert.deepEqual(await pc.stands(), WHOLE)
})

test('at its turn Kovo starts no lab that runs as a whole already, and stops one whose folder is another one now', async t => {
  const pc = await computer(t)
  assert.equal((await pc.cli('down')).code, 0)
  for (const repo of [pc.app, pc.zoo]) giveTurn(pc.home, pc.project(repo))
  // Starts of both have begun and were cut off. Since then all of the one runs, and of the other what Docker starts by itself.
  for (const repo of [pc.app, pc.zoo]) await letStart(pc.labs.engine, pc.home, pc.project(repo))
  pc.labs.up(pc.project(pc.app))
  pc.labs.boot()
  assert.deepEqual(await pc.stands(), ['off', 'whole', 'part_off'])
  renameSync(pc.zoo, `${pc.zoo}-before`)
  mkdirSync(pc.zoo)
  assert.deepEqual(await inTurn(pc), { started: [], pauses: 2 })
  assert.deepEqual(await pc.stands(), ['off', 'whole', 'off'])
  assert.deepEqual([pc.app, pc.zoo].map(pc.isMarked), [false, true])
  assert.match(
    turnLines(pc).join('\n'),
    /^\S+ lab_turn=stays_off reason="The folder at \S+zoo is not the one /,
  )
  // With its folder back it comes back.
  rmSync(pc.zoo, { recursive: true })
  renameSync(`${pc.zoo}-before`, pc.zoo)
  await up(pc)
  assert.deepEqual(await pc.stands(), WHOLE)
})

/**
 * {@link nested} after `kovo down`, or `stop`, and `kovo up`: the restore of `shop` does not end by itself, and `app`, `zoo` and `mono`
 * wait.
 */
async function waiting(t, stop = async pc => assert.equal((await pc.cli('down')).code, 0)) {
  const { pc, mono, web } = await nested(t)
  let jobs = 0
  withJobProcesses(t, pc, () => (jobs++ === 0 ? 600_000 : 0))
  await stop(pc)
  const { envelope, said } = await up(pc)
  assert.deepEqual(envelope.data.labs, [pc.shop, pc.app, pc.zoo, mono], said)
  const isOn = repo => pc.labs.runs(pc.project(repo))
  const kill = name => process.kill(readJob(pc.home, name).pid, 'SIGKILL')
  return {
    pc,
    mono,
    web,
    isOn,
    kill,
    warnings: async () => (await pc.cli('status', '--json')).envelope.warnings,
  }
}

test('what the user says about a lab that waits is done at once, and it is called waiting until then', async t => {
  const { pc, mono, web, isOn, kill, warnings } = await waiting(t)
  const waits = repo =>
    `The lab of ${repo} has not started yet: it waits until the lab of ${pc.shop} has started. Kovo starts it by itself then.`
  assert.deepEqual(
    (await warnings()).filter(({ code }) => code === 'lab_waits').map(({ message }) => message),
    [pc.app, pc.zoo, mono].map(waits),
  )
  const [, , jobs] = waitSources(contextOf(pc), {}, {}, pc.home)
  const going = (await jobs.look(0, new Set())).map(({ id, what }) => [id, what])
  assert.equal(going.length, 4)
  assert.match(going[0].join(), /^setup,Starting the app in the lab/)
  assert.deepEqual(going[3], [
    `job:${labJobName(mono)}`,
    `the lab of ${mono} (it waits until the lab of ${pc.shop} has started)`,
  ])

  const stop = await pc.cli('lab', 'stop', '--app-folder', pc.app, '--json')
  assert.match(stop.said, /Nothing starts it by itself/)
  assert.equal((await pc.cli('lab', 'down', '--repo', pc.zoo, '--json')).code, 0)
  const boot = await pc.cli('lab', 'boot', '--repo', web, '--json')
  assert.deepEqual([boot.envelope.status, isOn(web)], ['ok', true], boot.said)
  assert.deepEqual(
    waitingLabs(contextOf(pc), pc.home).map(({ repo }) => repo),
    [mono],
  )

  kill(labJobName(pc.shop))
  await settled(pc)
  assert.deepEqual([pc.app, pc.zoo, mono, web].map(isOn), [false, false, false, true])
  const about = async () =>
    (await warnings()).filter(({ message }) => message.includes(`of ${mono},`))
  const [once, ...more] = await about()
  assert.match(
    once.message,
    /stays off until it is started with .* contains the folder of another lab that runs/,
  )
  assert.deepEqual([more, await about()], [[], []])
  const again = await up(pc)
  assert.deepEqual(again.envelope.data.labs, [pc.shop], again.said)
})

test('kovo down ends the wait, and of two labs in one folder the one that ran last comes back', async t => {
  const { pc, mono, web, isOn } = await waiting(t)
  assert.equal((await pc.cli('lab', 'boot', '--repo', web, '--json')).code, 0)
  const { code, said } = await pc.cli('down')
  assert.equal(code, 0, said)
  for (const repo of [pc.app, pc.zoo, mono])
    assert.ok(
      said.includes(`The lab of ${repo} had not started again yet. The next \`kovo up\``),
      said,
    )
  assert.ok(said.includes(`Stopped the lab of ${web}.`), said)
  assert.deepEqual([isStartingLabs(pc.home, Date.now()), isOn(web)], [false, false])
  assert.deepEqual(waitingLabs(contextOf(pc), pc.home), [])
  await up(pc)
  await settled(pc)
  assert.deepEqual([pc.shop, pc.app, pc.zoo, mono, web].map(isOn), [true, true, true, false, true])
})

test('a lab that waits is told as running without what Kovo runs beside it when Docker started its app with the computer', async t => {
  const { pc, mono, isOn, warnings } = await waiting(t, async ({ labs }) => labs.restart())
  const waits = async () =>
    (await warnings()).filter(({ code }) => code === 'lab_waits').map(({ message }) => message)
  const runs = repo =>
    `The lab of ${repo} runs without kovo-egress, kovo-ext, which Kovo runs beside its app, until its turn: it waits until the lab of ` +
    `${pc.shop} has started. Kovo starts it as a whole by itself then. Before that, its calls to stand-ins and to allowed hosts fail.`
  assert.deepEqual([pc.app, pc.zoo, mono].map(isOn), [true, true, true])
  assert.deepEqual(await waits(), [pc.app, pc.zoo, mono].map(runs))
  pc.labs.stop(pc.project(pc.app))
  const { docker } = pc.labs.engine
  const isOfZoo = args => args.join(' ').includes(`${pc.project(pc.zoo)}`)
  pc.labs.engine.docker = async args =>
    isOfZoo(args) ? { code: 1, stdout: '', stderr: 'no answer' } : docker(args)
  const [app, zoo, last] = await waits()
  assert.match(app, /app has not started yet: it waits until/)
  assert.match(
    zoo,
    /zoo still has to come back: .* Docker did not say what runs of it now: no answer\.$/,
  )
  assert.equal(last, runs(mono))
})

test('after a restart of the computer the labs that still waited come back with the next start of Kovo', async t => {
  const { pc, mono, isOn, kill, warnings } = await waiting(t)
  for (const name of [LABS_JOB, labJobName(pc.shop)]) kill(name)
  await settled(pc)
  pc.labs.restart()
  const said = (await warnings()).filter(({ code }) => code === 'lab_waits')
  assert.deepEqual(
    said.map(({ message }) => message),
    [pc.app, pc.zoo, mono].map(
      repo =>
        `The lab of ${repo} still has to come back. The next \`kovo setup --json\` starts it.`,
    ),
  )
  // But not one whose folder is another one by then, and no answer says both.
  renameSync(pc.zoo, `${pc.zoo}-before`)
  mkdirSync(pc.zoo)
  const isSaid = async list => {
    const about = list.map(({ message }) => message).filter(message => message.includes(pc.zoo))
    assert.equal(about.length, 1, about.join('\n'))
    assert.match(
      about[0],
      /is not the one the lab was started with, so Kovo did not start it by itself/,
    )
  }
  await isSaid(await warnings())
  const { envelope } = await setup(pc)
  assert.equal(hasTurn(pc.home, pc.project(pc.zoo)), false)
  await isSaid([...envelope.warnings, envelope.data])
  await settled(pc)
  assert.equal(readJob(pc.home, labJobName(pc.zoo)), null)
  assert.deepEqual([pc.shop, pc.app, pc.zoo, mono].map(isOn), [true, true, false, true])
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

const wide = async (t, seed, steps) => {
  const { pc, mono, web } = await nested(t)
  return drawOrders(t, pc, seed, steps, { pair: [mono, web], off: [web], startMs: 300 })
}

test("so it is with labs in each other's folders, with commands while others wait, and when the computer restarts then", async t => {
  // More of them: `DRAW_SEEDS=1-300 node --test tests/labs-after-restart.test.mjs`.
  const [from, to = from] = (process.env.DRAW_SEEDS ?? '16').split('-').map(Number)
  for (let seed = from; seed <= to; seed++)
    t.diagnostic(`seed ${seed}: ${JSON.stringify(await wide(t, seed, 8))}`)
})
