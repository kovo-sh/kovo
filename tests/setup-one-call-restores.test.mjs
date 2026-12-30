// After a restart one `kovo setup --json` brings back Kovo and the lab: one background job owns the whole recovery, and
// setup calls and status polls only report on it, with no gap between the two parts. Also what `--model-key` suggests
// next, what an uninstall says it leaves behind, and what a lab restart says when Docker refuses a container.
// Hermetic: the real CLI, job records and restore code run over fakes, a fake clock and temp dirs.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { setupLogFile } from '../packages/cli/src/setup-log.mjs'
import { harness, signInUrl, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'
import { recordStartedLab } from './helpers/started-lab.mjs'

const SETUP = 'kovo setup --json'
const WAIT = 'kovo wait --json'
const STATUS = 'kovo status --json'
const READY_LAB = {
  kind: 'ready',
  origin: 'http://web:3000',
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
}

/** A door the test opens: whoever waits at it says so first. */
function door() {
  const make = () => {
    let done
    const promise = new Promise(resolve => (done = resolve))
    return { promise, done }
  }
  const [reached, opened] = [make(), make()]
  const pass = async () => {
    reached.done()
    await opened.promise
  }
  return { pass, reached: reached.promise, open: opened.done }
}

/**
 * A finished setup after a computer restart: Kovo and the lab are down, and jobs run beside the calls that start them,
 * each part waiting at its door.
 */
async function afterRestart(t, { lab = 'down', restored = READY_LAB } = {}) {
  const h = harness(t)
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  h.calls.length = 0
  const world = { kovo: false, lab, restored, restores: 0, spawned: [], jobs: [] }
  const doors = { start: door(), probe: door(), lab: door() }
  let probed = false
  const bringLab = async () => {
    world.restores++
    await doors.lab.pass()
    if (world.restored.kind === 'ready') world.lab = 'live'
    return world.restored
  }
  Object.assign(h.setup, {
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      world.spawned.push(name)
      world.jobs.push(runJobTask(ctx, home, name, task, deps, startedAt))
      return process.pid
    },
    checkHealth: async () => (world.kovo ? { ok: true, status: 200 } : { ok: false, status: 0 }),
    startStack: async () => {
      await doors.start.pass()
      world.kovo = true
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
    // The first probe after the restart is the job's own.
    labLive: async () => {
      if (!probed) {
        probed = true
        await doors.probe.pass()
      }
      return { kind: world.lab, reason: 'the lab containers exited' }
    },
    labRestore: bringLab,
    labBoot: async () => {
      h.calls.push('lab_boot')
      return bringLab()
    },
  })
  // A call's waiting costs no real time.
  let now = Date.now()
  const clock = {
    now: () => now,
    sleep: async ms => {
      now += ms
      await new Promise(resolve => setImmediate(resolve))
    },
  }
  const setup = (...flags) => h.cli(['setup', '--json', ...flags], clock)
  const status = () => h.cli(['status', '--json'], clock)
  return { ...h, world, doors, runSetup: setup, status, labJob: labJobName(h.repo) }
}

function assertRunning(out, step, command) {
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.equal(out.data.complete, false, out.stdout)
  assert.deepEqual(out.data.next, { kind: 'running', step, command }, out.stdout)
  assert.equal(out.data.job.kind, 'running')
  assert.equal(out.data.live, undefined, 'never reported as down while it is being restored')
}

/** Poll status while `until` is pending: every poll says running. */
async function runningUntil(h, until) {
  let over = false
  until.then(() => (over = true))
  while (!over) {
    const out = await h.status()
    // The part may have ended during the poll: `until` is settled by then.
    if (!over) assert.equal(out.data.next.kind, 'running', out.stdout)
    await new Promise(resolve => setImmediate(resolve))
  }
}

test('one setup call, then only status polls, brings back Kovo and the lab', async t => {
  const h = await afterRestart(t)
  const first = await h.runSetup()
  assertRunning(first, 'start', SETUP)
  assertRunning(await h.status(), 'start', STATUS)

  h.doors.start.open()
  await runningUntil(h, h.doors.probe.reached)
  // Kovo answers again, and the job still looks at the lab.
  assert.equal(h.world.kovo, true)
  const between = await h.status()
  assertRunning(between, 'start', STATUS)
  assert.match(between.data.message, /checking the lab/)

  h.doors.probe.open()
  await runningUntil(h, h.doors.lab.reached)
  assertRunning(await h.status(), 'lab_boot', STATUS)

  h.doors.lab.open()
  await Promise.all(h.world.jobs)
  const done = await h.status()
  assert.equal(done.data.complete, true, done.stdout)
  assert.equal(h.world.lab, 'live')
  assert.deepEqual(h.world.spawned, ['start'], 'one job did everything')
  assert.equal(h.world.restores, 1)
  assert.equal((await h.runSetup()).data.complete, true)
  assert.deepEqual(h.world.spawned, ['start'])
})

test('the lab job is running before the start job ends', async t => {
  const h = await afterRestart(t)
  const seen = []
  const { labRestore: restore } = h.setup
  h.setup.labRestore = async () => {
    seen.push(readJob(h.home, 'start')?.kind, readJob(h.home, h.labJob)?.kind)
    return restore()
  }
  await h.runSetup()
  h.doors.start.open()
  await h.doors.probe.reached
  assert.equal(readJob(h.home, 'start').kind, 'running')
  h.doors.probe.open()
  await h.doors.lab.reached
  assert.deepEqual(seen, ['finished', 'running'])
  h.doors.lab.open()
  await Promise.all(h.world.jobs)
})

test('a second setup call during the recovery starts nothing new, whichever part is under way', async t => {
  const h = await afterRestart(t)
  await h.runSetup()
  assertRunning(await h.runSetup(), 'start', SETUP)
  h.doors.start.open()
  await h.doors.probe.reached
  assertRunning(await h.runSetup(), 'start', SETUP)
  h.doors.probe.open()
  await h.doors.lab.reached
  assertRunning(await h.runSetup(), 'lab_boot', SETUP)
  assert.deepEqual(h.world.spawned, ['start'])
  assert.equal(h.world.restores, 1)
  h.doors.lab.open()
  await Promise.all(h.world.jobs)
  assert.equal((await h.runSetup()).data.complete, true)
  assert.deepEqual(h.world.spawned, ['start'])
})

/** Open every door and let the recovery the first setup call started run to its end. */
async function recovered(h) {
  await h.runSetup()
  for (const each of Object.values(h.doors)) each.open()
  await Promise.all(h.world.jobs)
}

test('a lab that cannot be restored is reported as failed once', async t => {
  const restored = { kind: 'error', reason: 'the web container exited', fixes: [] }
  const h = await afterRestart(t, { restored })
  await recovered(h)
  const down = await h.status()
  assert.deepEqual(down.data.live, { kind: 'lab_down' }, down.stdout)
  assert.deepEqual(down.data.next, { kind: 'run', step: 'lab_boot', command: SETUP })

  const failed = await h.runSetup()
  assert.equal(failed.envelope.status, 'lab_boot_failed', failed.stdout)
  assert.match(failed.data.message, /the web container exited/)
  assert.equal(failed.data.complete, false)
  assert.equal(h.world.restores, 1, 'the failure of the background restore, not of another one')

  h.world.restored = READY_LAB
  const again = await h.runSetup()
  assert.equal(again.data.complete, true, again.stdout)
  assert.equal(h.world.restores, 2)
})

test('a lab without a record whose files changed is not booted: setup asks, as before', async t => {
  const h = await afterRestart(t, { lab: 'unrecorded' })
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(join(h.repo, LAB_COMPOSE_FILE), 'services: {}\n')
  await recovered(h)
  assert.deepEqual((await h.status()).data.live, { kind: 'lab_down' })
  const asked = await h.runSetup()
  assert.equal(asked.envelope.status, 'ok', asked.stdout)
  assert.match(asked.data.message, /did not boot the lab on its own.*\.kovo\/lab\.compose\.yml/)
  assert.deepEqual(asked.data.next, {
    kind: 'run',
    step: 'lab_boot',
    command: 'kovo lab boot --json',
  })
  assert.deepEqual(
    h.calls.filter(call => call === 'lab_boot'),
    [],
  )
  assert.deepEqual(h.world.spawned, ['start'])
})

test('a lab without a record whose files are unchanged is booted again by the same job', async t => {
  const h = await afterRestart(t, { lab: 'unrecorded' })
  await recovered(h)
  assert.deepEqual(
    h.calls.filter(call => call === 'lab_boot'),
    ['lab_boot'],
  )
  assert.deepEqual(h.world.spawned, ['start'])
  assert.equal((await h.status()).data.complete, true)
})

test('a `kovo lab boot` after the recovery boots the lab, and never answers with the "ready" of that restore', async t => {
  const h = await afterRestart(t)
  await recovered(h)
  assert.equal(readJob(h.home, h.labJob).result.kind, 'ready')
  const boot = await h.cli(['lab', 'boot', '--json'])
  assert.equal(boot.envelope.status, 'ok', boot.stdout)
  assert.deepEqual(
    h.calls.filter(call => call === 'lab_boot'),
    ['lab_boot'],
  )
})

// ---- `--model-key`

test('every way to check the key again after `--model-key` keeps `--model-key`; with a link the agent waits first', async t => {
  const h = harness(t)
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  const WITH_KEY = `${SETUP} --model-key`
  const remote = {
    kind: 'remote',
    reason: 'No browser here.',
    action: 'Run it.',
    command: 'kovo setup --key-prompt',
  }
  const blocked = {
    kind: 'blocked',
    reason: 'It broke.',
    remediation: [{ title: 'Retry the sign-in', command: SETUP }],
  }
  for (const signIn of [
    await waitingSignIn(),
    { ...(await waitingSignIn()), url: signInUrl },
    remote,
    blocked,
  ]) {
    h.setup.browserSignIn = async () => signIn
    const out = await h.cli(['setup', '--json', '--model-key'])
    const commands = out.envelope.remediation.map(fix => fix.command)
    // `kovo-wait.test.mjs`: the end of that wait names WITH_KEY.
    const expected = signIn.url ? WAIT : WITH_KEY
    assert.equal(out.data.next.command, expected, out.stdout)
    assert.ok(commands.includes(expected), commands.join('\n'))
    assert.ok(!commands.includes(SETUP), 'a plain setup call would say setup is complete')
  }
})

test('during setup the agent waits for the key', async t => {
  const h = harness(t)
  h.setup.browserSignIn = waitingSignIn
  const out = await h.cli(['setup', '--json'])
  assert.equal(out.data.next.command, WAIT)
  assert.equal(out.envelope.remediation[0].command, WAIT)
})

// ---- Uninstall

const NO = { code: 1, stdout: '', stderr: '' }
const YES = { code: 0, stdout: '', stderr: '' }

async function installed(t, platform, { env = true } = {}) {
  const h = harness(t, platform)
  if (platform === 'win32')
    h.setup.preflight = async () => ({ kind: 'ready', facts: {}, checks: [], warnings: [] })
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  if (env) writeFileSync(join(h.repo, '.kovo', '.env'), 'A=b\n')
  return h
}

test('an uninstall names the lab files it leaves in the app, and only when they are there', async t => {
  for (const platform of ['linux', 'darwin', 'win32']) {
    const runner = async (cmd, _args, options) => {
      if (cmd !== 'powershell') return NO
      runScheduledRemoval(options)
      return YES
    }
    const h = await installed(t, platform)
    const out = await h.cli(['uninstall', '--purge', '--json'], { runner })
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.ok(
      out.data.message.includes(`${join(h.repo, '.kovo')} (the lab files of your app`),
      out.data.message,
    )
    assert.match(out.data.message, /secrets in its \.env/)
    // The random name of the folder can spell the word.
    assert.doesNotMatch(
      out.data.message.replaceAll(h.repo, '<repo>').replaceAll(h.home, '<home>'),
      /WSL/,
    )
    assert.ok(existsSync(join(h.repo, '.kovo', '.env')) && !existsSync(h.home))

    const plain = await installed(t, platform, { env: false })
    assert.doesNotMatch(
      (await plain.cli(['uninstall', '--purge', '--json'], { runner })).data.message,
      /\.env/,
    )

    const bare = await installed(t, platform)
    rmSync(join(bare.repo, '.kovo'), { recursive: true })
    const nothing = await bare.cli(['uninstall', '--purge', '--json'], { runner })
    assert.equal(nothing.data.message, 'Kovo was uninstalled.')
  }
})

test('an uninstall that keeps the data names its folder', async t => {
  const h = await installed(t, 'linux')
  const out = await h.cli(['uninstall', '--json'], { runner: async () => NO })
  assert.ok(out.data.message.includes(`${h.home} (Kovo's settings and scan data`), out.data.message)
  assert.ok(existsSync(h.home))
})

test('an uninstall on Windows names WSL only when Kovo turned it on and it is still there', async t => {
  for (const [ours, there] of [
    [true, true],
    [true, false],
    [false, true],
  ]) {
    const h = await installed(t, 'win32')
    if (ours) writeFileSync(join(h.home, 'wsl-turned-on'), '')
    const runner = async (cmd, args) =>
      cmd === 'powershell' || (cmd === 'wsl' && args[0] === '--version' && there) ? YES : NO
    const out = await h.cli(['uninstall', '--purge', '--json'], { runner })
    assert.equal(out.envelope.status, 'ok', out.stdout)
    const named = /Windows Subsystem for Linux \(WSL\), which Kovo turned on/.test(out.data.message)
    assert.equal(named, ours && there, out.data.message)
  }
})

// ---- A restart Docker refuses

const CPU_ERROR =
  'Error response from daemon: NanoCPUs can not be set, as your kernel does not support CPU CFS scheduler or the cgroup is not mounted'
const SECRET = 'lab-only-password-41c7'

/** Restart a recorded lab of `web` and `db` whose `compose up` prints `stderr(project)` and exits 1. */
async function refusedRestart(t, stderr) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-refused-restart-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  writeFileSync(join(repo, '.kovo', '.env'), `DB_PASSWORD=${SECRET}\n`)
  const project = labProjectName(repo)
  const service = { image: 'app-a', networks: { default: null } }
  const model = {
    name: project,
    services: { web: { ...service, expose: ['3000'] }, db: service },
    networks: { default: { name: `${project}_default` } },
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) return { code: 1, stdout: '', stderr: stderr(project) }
      return ok()
    },
    docker: async args => ok(args.join(' ').startsWith('ps -q --filter') ? 'kovo0000f00d\n' : ''),
  })
  const restore = {
    ...{
      args: ['-p', project],
      override: '{"services":{}}',
      service: 'web',
      network: `${project}_default`,
    },
    ...{ alias: 'app-a-web', root: repo, composeFile: '.kovo/lab.compose.yml' },
  }
  const projectId = '00000000-0000-4000-8000-0000000000eb'
  recordStartedLab(home, project, repo, {
    projectId,
    origin: 'http://app-a-web:3000',
    restore,
    hostPorts: [],
  })
  const clock = { now: () => 0, sleep: async () => {} }
  const labSource = async () => ({ kind: 'host', path: repo })
  const result = await labRestore(clock, {
    repo,
    labSource,
    engine,
    rpc: noProjects,
    home,
    onProgress: () => {},
  })
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  return { result, log: readFileSync(setupLogFile(home), 'utf8') }
}

test("a restart whose container cannot start names the service and shows Docker's error", async t => {
  const { result, log } = await refusedRestart(t, project =>
    [
      ` Container ${project}-web-1 Started `,
      ` Container ${project}-db-1 Starting `,
      `${CPU_ERROR} ${SECRET}`,
      'see the docs',
    ].join('\n'),
  )
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'compose_file')
  assert.ok(
    result.hint.startsWith('Creating or starting the container of db failed (exit 1): '),
    result.hint,
  )
  assert.ok(result.hint.includes(CPU_ERROR), result.hint)
  assert.match(
    result.hint,
    /Fix db in \.kovo\/lab\.compose\.yml, then run `kovo lab boot --json`\./,
  )
  assert.deepEqual(
    result.services.map(s => s.name),
    ['db'],
  )
  assert.match(log, /lab restart: `docker compose up` failed \(exit 1\):/)
  assert.ok(log.includes(CPU_ERROR))
  assert.ok(!log.includes(SECRET) && !JSON.stringify(result).includes(SECRET))
})

test("a restart that fails on one of Kovo's own containers is not blamed on the lab file", async t => {
  const { result } = await refusedRestart(
    t,
    project => ` Container ${project}-kovo-ext-1 Starting \n${CPU_ERROR}`,
  )
  assert.equal(result.fixBy, 'kovo')
  assert.match(result.hint, /container of kovo-ext failed .*NanoCPUs/)
})
