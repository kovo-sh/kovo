// `kovo status --json` while Kovo or the lab is being restored after setup finished: it reports the running job without
// using up its result, and says what is down once nothing restores it. A first lab boot never takes the "ready" of a lab
// that went down since. Hermetic: the real CLI and job records run over the shared setup harness with stubbed ports.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs, { readFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { dirname } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { recordedLabs } from '../packages/cli/src/lab-record.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { imageDiskFull } from '../packages/cli/src/full-disk.mjs'
import { cmdSetupStatus } from '../packages/cli/src/setup-status.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { followWork } from '../packages/cli/src/server-refusal.mjs'
import { waitForHealth } from '../packages/cli/src/stack.mjs'
import { unhealthyError } from '../packages/cli/src/stack-back.mjs'
import { resolveStackConfig } from '../packages/cli/src/stack-engine.mjs'
import { writeState } from '../packages/cli/src/stack-files.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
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

/** The disk has this many free blocks from now on. */
function freeBlocks(t, bavail) {
  const mock = t.mock.method(fs, 'statfsSync', () => ({ bavail, bsize: 4096 }))
  syncBuiltinESMExports()
  t.after(() => {
    mock.mock.restore()
    syncBuiltinESMExports()
  })
}

test('a full disk is told in one sentence, whoever met it: Docker, Node.js, or a job that could not write down why it stopped', async t => {
  const h = await finishedSetup(t)
  const sentence = `The disk with Kovo's folder (${h.home}) is too full for Kovo to go on. Make room on it, then go on.`
  const own = { home: h.home, engine: 'kovo-rootless-docker' }
  const docker = 'docker: write /home/ines/.kovo/x: no space left on device'
  assert.equal(imageDiskFull(`Pulling\n${docker}\n`, own), `${sentence} Docker said: "${docker}"`)
  assert.equal(imageDiskFull('manifest unknown', own), null)

  h.world.kovo = false
  h.setup.startStack = async () => {
    const said = 'ENOSPC: no space left on device, write'
    throw Object.assign(new Error(said), { code: 'ENOSPC' })
  }
  const node = await h.runSetup()
  assert.equal(node.envelope.status, 'error', node.stdout)
  assert.ok(node.data.message.includes(sentence), node.stdout)
  assert.doesNotMatch(node.stdout, /ENOSPC/)

  const label = "downloading Kovo's images (1 of 2, 505 MB)"
  const crash = { kind: 'running', pid: deadPid(), progress: { label, step: 0, total: null } }
  h.publish('start', crash)
  const roomy = await h.status()
  assert.match(roomy.data.message, /stopped before it finished \(it was downloading/)
  assert.doesNotMatch(roomy.data.message, /too full/)
  freeBlocks(t, 1)
  const full = await h.status()
  assert.ok(full.data.message.includes(`505 MB)). ${sentence}`), full.stdout)
  // Setup does not start a job again that could only end the same way.
  h.publish('start', { ...crash, startedAt: Date.now() + 1 })
  h.setup.startStack = async () => assert.fail('started again on a full disk')
  const setup = await h.runSetup()
  assert.equal(setup.envelope.status, 'error', setup.stdout)
  assert.ok(setup.data.message.includes(sentence), setup.stdout)
})

test('status does not call setup complete while the server is still the one from before an update', async t => {
  const h = await finishedSetup(t)
  const running = { kind: 'labeled', revision: null, version: 'v0.0.1' }
  const pinned = { kind: 'release', tag: 'v0.0.1' }
  writeState(h.home, { tag: 'v0.0.1', server: { pinned, running } })
  const out = await h.status()
  assert.equal(out.data.complete, false, out.stdout)
  assert.deepEqual(out.data.next, { kind: 'run', step: 'start', command: SETUP })
  assert.match(out.data.message, /An update of Kovo is not finished: its server is still v0\.0\.1/)
})

test('status names the update whose server refused to start, why, and what goes on with it', async t => {
  const h = await finishedSetup(t)
  Object.assign(h.world, { kovo: false, lab: 'down' })
  const refusal = 'The disk got full.'
  writeState(h.home, { refusal, formerServers: { from: 7, byForm: {} } })
  const out = await h.status()
  assert.deepEqual(out.data.next, { kind: 'run', step: 'start', command: SETUP })
  assert.ok(
    out.data.message.startsWith(
      `An update of Kovo is not finished: its new server did not start. ${refusal} Once this is solved, \`${SETUP}\` goes on.`,
    ),
    out.data.message,
  )
  const fix = { text: 'Install Kovo v0.0.1', command: 'npx @kovo-sh/cli@0.0.1 up' }
  writeState(h.home, { versionBefore: { text: 'Until then, v0.0.1 works.', fixes: [fix] } })
  const withBack = await h.status()
  assert.ok(withBack.data.message.includes(`\`${SETUP}\` goes on. Until then, v0.0.1 works.`))
  assert.deepEqual(
    withBack.envelope.remediation.map(({ command }) => command),
    [SETUP, fix.command],
  )
  writeState(h.home, { formerServers: { from: null, byForm: {} } })
  const over = await h.status()
  assert.match(
    over.data.message,
    /^Kovo is not running: its server did not start\. The disk got full\./,
  )
  assert.doesNotMatch(over.stdout, /0\.0\.1/)
  writeState(h.home, { refusal: null })
  assert.match(
    (await h.status()).data.message,
    /^Kovo is not running \(for example after a restart\)/,
  )
})

test('right after a power cut in an update, status says that it is unfinished and what goes on with it', async t => {
  const h = await finishedSetup(t)
  Object.assign(h.world, { kovo: false, lab: 'down' })
  const progress = { label: 'starting the Kovo server', step: 3, total: 3 }
  const cut = { kind: 'running', pid: deadPid(), progress }
  const before = { from: 7, byForm: {} }
  const old = { kind: 'labeled', revision: null, version: 'v0.0.1' }
  const states = [
    [{ formerServers: before }, /^An update of Kovo is not finished[:.]/],
    [
      { formerServers: { ...before, from: null }, tag: 'v0.0.1', server: { running: old } },
      /^An update of Kovo is not finished: its server is still v0\.0\.1/,
    ],
  ]
  for (const [state, says] of states) {
    writeState(h.home, state)
    for (const isJob of [false, true]) {
      if (isJob) h.publish('start', { ...cut, startedAt: Date.now() + 1 })
      const { data, stdout } = await h.status()
      assert.match(data.message, says, stdout)
      assert.ok(data.message.includes(`\`${SETUP}\` goes on with it.`), stdout)
      assert.equal(/stopped before it finished/.test(data.message), isJob)
      assert.deepEqual(data.next, { kind: 'run', step: 'start', command: SETUP })
    }
    h.publish('start', { kind: 'finished', result: { kind: 'ready', origin: '', note: null } })
  }
})

test('setup and status tell an update that is still at work on the database from one whose server was stopped', async t => {
  const h = await finishedSetup(t)
  Object.assign(h.world, { kovo: false, lab: 'down' })
  writeState(h.home, { formerServers: { from: 7, byForm: {} } })
  let onWait = async () => {}
  const server = {
    isOn: true,
    log: '{"code":"DATABASE_CHANGE","stage":"change","step":2,"of":3}\n',
  }
  const runner = async (_cmd, args) => {
    const ok = (stdout, stderr = '') => ({ code: 0, stdout, stderr })
    if (args.includes('{{json .State}}'))
      return ok(`{"Running":${server.isOn},"Restarting":false,"StartedAt":"2026-12-31T00:00:00Z"}`)
    if (args.includes('{{json .RestartCount}}')) return ok('0\n')
    if (args.includes('logs')) return ok('', server.log)
    if (args.includes('stop')) server.isOn = false
    if (args.at(-1) === 'look') return ok('{"kind":"database","form":8,"copy":null,"refusal":null}')
    return ok('')
  }
  h.setup.startStack = async ctx => {
    let waited = 0
    const on = {
      ...{ ...ctx, stackRuntime: h.readyRuntime, runner },
      pollMs: 1_000,
      ...{ now: () => Date.now() + waited, request: async () => assert.fail('no server') },
      sleep: async ms => {
        waited += ms
        await onWait(waited)
      },
    }
    const config = resolveStackConfig(on, h.home)
    const work = followWork(on, config, { json: true })
    await waitForHealth(on, config, 180, async () => null, work)
    throw await unhealthyError(on, config, 'up', { json: true }, 'Too late', 'Look.')
  }
  const status = async () => {
    let stdout = ''
    const say = { stdout: text => (stdout += text), stderr: () => {} }
    const homedir = dirname(h.home)
    const ctx = createContext({ env: {}, homedir, cwd: h.repo, platform: 'linux', runner, ...say })
    await cmdSetupStatus({ ...ctx, stackRuntime: h.readyRuntime }, { json: true }, h.setup)
    return JSON.parse(stdout)
  }

  const atWork = /still at work on Kovo's database, and it is at step 2 of 3 of the change/
  // A call of `kovo up` has ended, and the server goes on.
  const between = (await status()).data.message
  assert.match(between, atWork)
  assert.match(
    between,
    /^An update of Kovo is not finished: .* `kovo setup --json` goes on waiting/,
  )

  // The job of setup waits, also longer than the usual time, and every answer meanwhile says for what.
  const meanwhile = []
  onWait = async waited => {
    if (waited !== 200_000) return
    meanwhile.push(await status(), (await h.runSetup()).envelope)
    server.log = ''
  }
  const failed = JSON.stringify((await h.runSetup()).envelope)
  assert.equal(meanwhile.length, 2, failed)
  for (const { status: how, exitCode, data } of meanwhile) {
    assert.deepEqual([how, exitCode], ['ok', 0])
    assert.deepEqual(data.next, { kind: 'running', step: 'start', command: WAIT })
    assert.match(data.message, atWork)
  }
  assert.match(failed, /The update changed Kovo's database/)
  assert.match(failed, /Kovo stopped the new server/)
  assert.match(
    (await status()).data.message,
    /^An update of Kovo is not finished: its new server is stopped, .*`kovo setup --json` starts it again\./,
  )
})

test('a lab of another app that stands still without its gate is named by status, and every setup lets it go on', async t => {
  const h = await finishedSetup(t)
  writeState(h.home, { labCopyGate: true })
  const other = 'kovo-lab-other-0123abcd'
  fs.mkdirSync(`${h.home}/labs`, { recursive: true })
  fs.writeFileSync(`${h.home}/labs/${other}.json`, '{}')
  assert.ok(recordedLabs(h.home).includes(other))
  let paused = true
  const { labEngine } = h.setup
  h.setup.labEngine = (ctx, home) => {
    const engine = labEngine(ctx, home)
    const docker = async (args, ...rest) => {
      const line = args.join(' ')
      const ok = stdout => ({ code: 0, stdout, stderr: '' })
      if (line.includes('service=lab-copy-gate')) return ok('')
      if (line.includes('status=paused')) return ok(paused ? `c1 ${other}\n` : '')
      if (args[0] !== 'unpause') return engine.docker(args, ...rest)
      assert.deepEqual(args, ['unpause', 'c1'])
      paused = false
      return ok('')
    }
    return { ...engine, docker }
  }
  const named = ({ envelope }) =>
    envelope.warnings.filter(({ code }) => code === 'lab_stands_still')
  const [warning, ...more] = named(await h.status())
  assert.deepEqual(more, [])
  assert.match(
    warning.message,
    /^The lab of \S+ stands still: .*`kovo setup --json` lets it go on\.$/,
  )
  assert.equal(paused, true, 'status changes nothing')
  const done = await h.runSetup()
  assert.equal(paused, false)
  assert.match(done.data.message, /Kovo let the lab of \S+ go on/)
  assert.deepEqual(named(await h.status()), [])
})
