// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * What `kovo up` and `kovo setup` do and say while labs of other apps wait for their turn, with the real commands and jobs on the stand-in
 * computer; only the start of the containers is a stand-in.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { publishJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { jobOf, withJobs } from './helpers/lab-jobs.mjs'

const READY = {
  ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
  ...{ services: [{ name: 'always', healthy: true }], warnings: [], blockedHosts: [] },
  ...{ baseImageRegistries: [], credentialChecks: [], externalServices: [] },
  ...{ database: { kind: 'none' }, buildHosts: { kind: 'not_built' } },
}

/**
 * Setup is finished for `shop`; `app` and `zoo` have labs too, and `kovo down` stopped all three. A job runs beside the command that
 * starts it, as the detached process does. `hold(repo)`: what the restore of that lab waits for.
 */
async function threeLabs(t, hold, contextOfJob = ctx => ctx) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  pc.labs.remove(pc.deskProject)
  const [app, zoo] = ['app', 'zoo'].map(name => join(pc.homedir, name))
  const projects = new Map([[pc.shop, pc.shopProject]])
  for (const repo of [app, zoo]) {
    projects.set(repo, pc.lab(repo))
    recordStart(pc.home, projects.get(repo), repo, LAB_COMPOSE_FILE)
  }
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  const { cli } = pc
  withJobs(pc)
  // The command alone, without the wait for the jobs that the helper adds.
  pc.cli = cli
  const ends = []
  const { spawnJob } = pc.world.setup
  pc.world.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.repo === undefined && task.kind !== 'labs')
      return spawnJob(ctx, deps)(home, name, task, startedAt)
    const start = async (_ctx, { repo }) => {
      await hold(repo)
      await beginStart(pc.labs.engine, home, projects.get(repo), repo, LAB_COMPOSE_FILE)
      pc.labs.up(projects.get(repo))
      return READY
    }
    const scanWorkerReady = async () => ({ kind: 'started' })
    const ports = {
      ...deps,
      labBoot: start,
      labRestore: start,
      labEngine: () => pc.labs.engine,
      scanWorkerReady,
    }
    ends.push(
      delay(1).then(() => runJobTask(contextOfJob(ctx), home, name, task, ports, startedAt)),
    )
    return process.pid
  }
  const isOn = repo => pc.labs.runs(projects.get(repo))
  const jobsEnd = async () => {
    for (const end of ends) await end
  }
  assert.equal((await pc.cli('down')).code, 0)
  return { pc, app, zoo, isOn, jobsEnd }
}

test('a job record that cannot be read while labs wait does not make a background job go round without a pause', async t => {
  let letGo
  const held = new Promise(resolve => (letGo = resolve))
  const LIMIT = 2_000
  let record = null
  let looks = 0
  let since = 0
  // Such a loop never lets go of the event loop, so the clock that it reads ends the fault after many looks.
  const contextOfJob = ctx => ({
    ...ctx,
    now: () => {
      if (record !== null && ++looks === LIMIT) {
        t.diagnostic(`${LIMIT} looks at the clock in ${Date.now() - since} ms`)
        chmodSync(record, 0o600)
      }
      return ctx.now()
    },
  })
  const { pc, app, zoo, jobsEnd } = await threeLabs(
    t,
    repo => (repo === pc.shop ? held : null),
    contextOfJob,
  )
  const { envelope, said } = await pc.cli('up', '--no-wait', '--json')
  assert.deepEqual(envelope.data.labs, [pc.shop, app, zoo], said)
  // `sudo kovo lab boot` of one more app, where sudo keeps HOME (as on a Mac): its job's record is root's, mode 600.
  const other = labJobName(pc.other)
  publishJob(
    pc.home,
    other,
    jobOf(
      { kind: 'lab_restore', repo: pc.other, sameApp: null },
      { kind: 'finished', result: READY },
    ),
  )
  since = Date.now()
  chmodSync(join(pc.home, 'run', `${other}.json`), 0)
  record = join(pc.home, 'run', `${other}.json`)
  await delay(300)
  letGo()
  await delay(300)
  const log = join(pc.home, 'logs', 'setup.log')
  const lines = existsSync(log)
    ? readFileSync(log, 'utf8')
        .split('\n')
        .filter(line => line.includes('EACCES'))
    : []
  t.diagnostic(`${looks} looks, ${lines.length} lines in setup.log, the last one: ${lines.at(-1)}`)
  chmodSync(record, 0o600)
  await jobsEnd()
  // A loop that pauses as it does everywhere else (`JOB_POLL_MS`) makes a few.
  assert.ok(lines.length < 200, `${lines.length} lines of the same error in setup.log`)
})

test('kovo setup does not say that a lab has not started yet which runs when setup answers', async t => {
  const { pc, app, zoo, isOn, jobsEnd } = await threeLabs(t, () => delay(20))
  // The check of a scan worker that setup itself makes comes after the labs, and takes longer than they do.
  pc.world.setup.scanWorkerReady = async () => {
    for (let i = 0; i < 400 && ![app, zoo].every(isOn); i++) await delay(10)
    await jobsEnd()
    return { kind: 'started' }
  }
  const { envelope, said } = await pc.cli('setup', '--json')
  assert.equal(envelope.status, 'ok', said)
  assert.deepEqual([pc.shop, app, zoo].map(isOn), [true, true, true])
  const untrue = (envelope.warnings ?? []).filter(({ message }) =>
    message.includes('has not started yet'),
  )
  assert.deepEqual(untrue, [])
})
