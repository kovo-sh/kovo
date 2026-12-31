// `kovo status --json` while Kovo or the lab is being restored after setup finished: it reports the running job without
// using up its result, and says what is down once nothing restores it. A first lab boot never takes the "ready" of a lab
// that went down since. Hermetic: the real CLI and job records run over the shared setup harness with stubbed ports.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { keepStartedFiles } from './helpers/started-files.mjs'

const WAIT = 'kovo wait --json'
const SETUP = 'kovo setup --json'
const readyLab = origin => ({
  kind: 'ready',
  origin,
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
  hostPorts: { kind: 'ports', ports: [] },
})
const STALE = readyLab('http://stale:3000')
const FRESH = readyLab('http://fresh:3000')
const PROGRESS = { label: 'starting the containers', step: 2, total: 3 }

/** `world` says what runs now; a boot or a restore brings the lab up. */
function labWorld(t) {
  const h = harness(t)
  const world = { kovo: true, lab: 'live', did: [] }
  const bring = what => async () => {
    world.did.push(what)
    world.lab = 'live'
    return FRESH
  }
  Object.assign(h.setup, {
    checkHealth: async () => (world.kovo ? { ok: true, status: 200 } : { ok: false, status: 0 }),
    labLive: async () => ({ kind: world.lab, reason: 'the lab containers exited' }),
    labBoot: bring('boot'),
    labRestore: bring('restore'),
  })
  const names = { start: 'start', lab_boot: labJobName(h.repo) }
  const bootTask = {
    ...{ kind: 'lab_boot', repo: h.repo, source: { kind: 'host', path: h.repo } },
    ...{ composeFile: '.kovo/lab.compose.yml', service: null, port: null },
    ...{ projectId: null, learnBuildHosts: false },
  }
  const tasks = { start: { kind: 'start' }, lab_boot: { kind: 'lab_restore', repo: h.repo } }
  const publish = (step, record, task = tasks[step]) => {
    const owner = { schema: JOB_SCHEMA, pid: process.pid, identity: identityOf(process.pid) }
    publishJob(h.home, names[step], { ...owner, task, startedAt: Date.now(), ...record })
  }
  const setup = () => h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  const status = () => h.cli(['status', '--json'])
  const job = step => readJob(h.home, names[step])
  return { ...h, world, publish, bootTask, runSetup: setup, status, job }
}

async function finishedSetup(t) {
  const h = labWorld(t)
  const done = await h.runSetup()
  assert.equal(done.data.complete, true, done.stdout)
  h.world.did.length = 0
  return h
}

/** A process that has ended, so a `running` record naming it is a crashed job. */
const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid

const RESTORES = [
  {
    what: 'the lab',
    step: 'lab_boot',
    down: { lab: 'down' },
    live: { kind: 'lab_down' },
    result: FRESH,
  },
  {
    ...{
      what: 'Kovo itself',
      step: 'start',
      down: { kovo: false, lab: 'down' },
      live: { kind: 'down' },
    },
    result: { kind: 'ready', origin: 'http://127.0.0.1:8000' },
  },
]

for (const { what, step, down, live, result } of RESTORES) {
  test(`status reports a running restore of ${what} and leaves the job alone`, async t => {
    const h = await finishedSetup(t)
    Object.assign(h.world, down)
    h.publish(step, { kind: 'running', progress: PROGRESS })
    const before = h.job(step)

    for (let poll = 0; poll < 2; poll++) {
      const out = await h.status()
      assert.equal(out.envelope.status, 'ok', out.stdout)
      assert.equal(out.data.complete, false)
      assert.deepEqual(out.data.next, { kind: 'running', step, command: WAIT })
      assert.equal(out.data.job.kind, 'running')
      assert.deepEqual(out.data.job.progress, PROGRESS)
      assert.equal(out.data.live, undefined, 'a restore under way is not reported as down')
      assert.match(out.data.message, /starting the containers \(step 2 of 3\)/)
    }
    assert.deepEqual(h.job(step), before)

    // The job ends: status sees everything live again, and the result is still there for setup.
    h.publish(step, { kind: 'finished', result })
    Object.assign(h.world, { kovo: true, lab: 'live' })
    const ended = await h.status()
    assert.equal(ended.data.complete, true, ended.stdout)
    assert.deepEqual(h.job(step).result, result)
  })

  test(`status sends the agent to setup when the restore of ${what} crashed`, async t => {
    const h = await finishedSetup(t)
    Object.assign(h.world, down)
    h.publish(step, { kind: 'running', pid: deadPid(), progress: PROGRESS })
    const out = await h.status()
    assert.equal(out.data.complete, false, out.stdout)
    assert.deepEqual(out.data.next, { kind: 'run', step, command: SETUP })
    assert.deepEqual(out.data.live, live)
    assert.equal(out.data.job.kind, 'crashed')
    assert.match(out.data.message, /stopped before it finished/)
    assert.ok(h.job(step), 'setup still reads the crash')
  })

  test(`a crashed restore of ${what} is history once everything runs again`, async t => {
    const h = await finishedSetup(t)
    h.publish(step, { kind: 'running', pid: deadPid(), progress: PROGRESS })
    const out = await h.status()
    assert.equal(out.data.complete, true, out.stdout)
  })
}

test('status reports an unread "ready" of a lab that is down again as lab_down', async t => {
  const h = await finishedSetup(t)
  h.publish('lab_boot', { kind: 'finished', result: STALE })
  h.world.lab = 'down'
  const out = await h.status()
  assert.deepEqual(out.data.live, { kind: 'lab_down' })
  assert.deepEqual(out.data.next, { kind: 'run', step: 'lab_boot', command: SETUP })
  assert.equal(out.data.job, undefined)
  assert.deepEqual(h.job('lab_boot').result, STALE)
})

const recordedBoot = h => JSON.parse(readFileSync(h.stateFile, 'utf8')).steps.lab_boot

for (const lab of ['down', 'unrecorded']) {
  for (const kind of ['lab_boot', 'lab_restore']) {
    test(`a first lab boot drops the unread ${kind} "ready" of a lab now ${lab} and boots afresh`, async t => {
      const h = labWorld(t)
      const task = kind === 'lab_boot' ? h.bootTask : undefined
      h.publish('lab_boot', { kind: 'finished', result: STALE }, task)
      h.world.lab = lab
      const out = await h.runSetup()
      assert.deepEqual(h.world.did, ['boot'])
      assert.equal(out.data.complete, true, out.stdout)
      assert.equal(recordedBoot(h).details.origin, FRESH.origin)
    })
  }
}

test('a first lab boot takes the unread "ready" of a lab that still runs', async t => {
  const h = labWorld(t)
  h.publish('lab_boot', { kind: 'finished', result: STALE }, h.bootTask)
  keepStartedFiles(h.home, h.repo, STALE)
  const out = await h.runSetup()
  assert.deepEqual(h.world.did, [])
  assert.equal(out.data.complete, true, out.stdout)
  assert.equal(recordedBoot(h).details.origin, STALE.origin)
})

test('a first lab boot still reports an unread failure before it boots again', async t => {
  const h = labWorld(t)
  const result = { kind: 'error', reason: 'the web container exited', fixes: [] }
  h.publish('lab_boot', { kind: 'finished', result }, h.bootTask)
  h.world.lab = 'down'
  const out = await h.runSetup()
  assert.equal(out.envelope.status, 'lab_boot_failed', out.stdout)
  assert.match(out.data.message, /the web container exited/)
  assert.deepEqual(h.world.did, [])
})
