// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * What a user hears of a lab without a start record, whichever way Kovo comes to it. The real commands and runtimes run on the stand-in
 * computers of `helpers/lab-computer.mjs` and `helpers/native-computer.mjs`.
 *
 *   After `kovo setup --reset` nothing says which Docker was Kovo's own. The one on this computer counts: Kovo asks before it starts that
 *   one, and looks at what it started. A Docker of the user's that setup would take is never Kovo's.
 *   A question that comes up in a background job is the question of the command that reads the end of that job.
 *   Such a lab is off for the same reason everywhere, also when its folder is gone or nobody can say where its path leads.
 */
import assert from 'node:assert/strict'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { describeStackSocket } from '../packages/cli/src/doctor-isolation.mjs'
import { doctorRuntimeProfile } from '../packages/cli/src/doctor-engine-profile.mjs'
import { foldersCheck } from '../packages/cli/src/doctor-scan-checks.mjs'
import { clearLeftovers } from '../packages/cli/src/lab-copy-leftovers.mjs'
import { dropEndedStarts } from '../packages/cli/src/lab-held-files.mjs'
import {
  isDockerStartNoted,
  markStoppedByDown,
  markStoppedByUser,
  yesTo,
} from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { mayStartLab } from '../packages/cli/src/lab-shared-names.mjs'
import { labsComingBack, placeToStart, whyOff } from '../packages/cli/src/nested-labs.mjs'
import { hasOlderImages, removeOlderImages } from '../packages/cli/src/older-images.mjs'
import { writePulledImageIds } from '../packages/cli/src/pulled-image-ids.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { ownDockerOff } from '../packages/cli/src/sandbox-stop.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, reset, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import {
  checkChromiumSandbox,
  resolveStackConfig,
  stackPaths,
  writeState,
} from '../packages/cli/src/stack.mjs'
import { detectActiveScans } from '../packages/cli/src/active-scans.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { withJobs } from './helpers/lab-jobs.mjs'
import { native } from './helpers/native-computer.mjs'

const onLinux = { skip: SYSTEMS.Linux.skip }
const ALL = { ...SYSTEMS, 'Linux without a machine': { make: native, skip: SYSTEMS.Linux.skip } }

/** Setup's ports of a computer without a real server: jobs run in this process, and the server answers while Docker is on. */
const portsOf = world => ({
  spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
    await runJobTask(ctx, home, name, task, deps, startedAt)
    return process.pid
  },
  preflight: async () => ({ kind: 'ready', facts: {}, checks: [], warnings: [] }),
  checkHealth: async () => ({ ok: world.on && !world.broken, status: world.on ? 200 : 0 }),
  ...{ loadImages: async () => {}, imageDownloads: async () => [] },
  startStack: async () => {
    world.did.push('Kovo started')
    return { config: { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' }, note: null }
  },
  readContainerSessionToken: async () => 'b'.repeat(64),
  browserSignIn: waitingSignIn,
})

const contextOf = pc =>
  createContext({
    env: { PATH: join(pc.homedir, 'no-programs') },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
    ...{ runner: pc.world.runner, stdout: () => {}, stderr: () => {} },
  })

function writeLab(repo) {
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  fs.utimesSync(join(repo, LAB_COMPOSE_FILE), 1, 1)
}

/** The answer is the question about the lab of `desk`, with its command and without a warning about a lab. */
function asks(pc, { code, envelope, said }) {
  assert.deepEqual([code, envelope.status], [0, 'needs_human'], said)
  const { message } = envelope.data
  assert.match(message, /Kovo did not start its Docker/)
  assert.ok(message.includes(`${pc.desk} is a link to ${pc.other}`), message)
  const commands = envelope.remediation.map(({ command }) => command)
  assert.ok(commands.includes(`kovo lab boot --repo ${pc.desk} --same-app --json`), said)
  assert.deepEqual(
    envelope.warnings.filter(({ code }) => code.startsWith('lab_')),
    [],
  )
}

test(
  "Linux without a machine: after a reset, setup asks before it starts Kovo's Docker, and stops what that Docker started",
  onLinux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.setup = portsOf(pc.world)
    pc.world.on = false
    pc.labs.shutdown()
    // The computer was restarted: nobody ran `kovo down`.
    pc.labs.asOlderKovoLeftIt(pc.deskProject)
    pc.link()
    pc.world.did.length = 0
    const setup = (...args) => pc.cli('setup', ...args, '--runtime', 'native', '--json')
    for (const args of [['--reset'], []]) {
      asks(pc, await setup(...args))
      assert.deepEqual([pc.world.on, pc.world.did], [false, []])
    }
    assert.equal(existsSync(join(pc.home, 'run', 'stack-started.json')), false)

    pc.putBack()
    let noted = false
    const { runner } = pc.world
    pc.world.runner = async (...call) => {
      noted ||= isDockerStartNoted(pc.home)
      return runner(...call)
    }
    const { said, envelope } = await setup('--reset')
    assert.ok(pc.world.did.includes('its Docker started'), said)
    assert.deepEqual([noted, isDockerStartNoted(pc.home)], [true, false])
    assert.ok(pc.world.did.includes('the lab of desk stopped'), said)
    assert.equal(pc.labs.runs(pc.deskProject), false)
    const stopped = envelope.warnings.filter(({ code }) => code === 'lab_stopped')
    assert.equal(stopped.length, 1, said)
    assert.match(stopped[0].message, /^Docker started the lab of \S+desk together with itself/)
  },
)

/** Kovo forgets which Docker it ran in, as a reset does, and setup goes on with a state of its own. */
function forget(pc) {
  const { runtime } = loadSetupState(pc.home, 0)
  const fresh = reset(pc.home, 0)
  recordStartedStack(pc.home, null)
  saveSetupState(pc.home, runtime === undefined ? fresh : { ...fresh, runtime })
}

/** A Docker of the user's answers on this computer. */
const USERS = {
  Windows: pc => (pc.world.system = { containers: new Map(), did: [] }),
  macOS: pc => {
    const { runner } = pc.world
    const socket = join(pc.homedir, '.docker', 'run', 'docker.sock')
    mkdirSync(dirname(socket), { recursive: true })
    writeFileSync(socket, '')
    const answers = { info: '29.0.0\n', compose: '2.40.0\n', buildx: 'buildx v0.30.0 abc\n' }
    pc.world.runner = async (cmd, args, options) =>
      args.includes(`unix://${socket}`)
        ? { code: 0, stdout: answers[args.find(arg => arg in answers)] ?? '', stderr: '' }
        : runner(cmd, args, options)
  },
  'Linux without a machine': pc => (pc.world.users.on = true),
}
/** Nothing of Kovo's own Docker is on this computer. */
const REMOVED = {
  Linux: pc => rmSync(vmPaths(pc.homedir).disk),
  macOS: pc => {
    const p = macPaths({ homedir: () => pc.homedir, env: {} })
    for (const path of [p.colimaProfileDir, p.dataDisk]) rmSync(path, { recursive: true })
  },
  Windows: pc => rmSync(join(pc.home, 'wsl'), { recursive: true }),
  'Linux without a machine': pc => rmSync(linuxPaths(pc.homedir, {}).root, { recursive: true }),
}

for (const [system, { make, skip }] of Object.entries(ALL)) {
  const isNative = make === native

  test(
    `${system}: after a reset Kovo's own Docker that is off counts as off, and one that is on, or not there, does not`,
    { skip },
    async t => {
      const pc = await labComputer(t, make)
      const isOff = () => ownDockerOff(contextOf(pc), pc.home)
      forget(pc)
      assert.equal(await isOff(), false)
      if (isNative) pc.world.on = false
      else await pc.offByRestart()
      forget(pc)
      assert.equal(await isOff(), true)
      if (isNative) {
        // Its data is started again once its programs are back.
        rmSync(linuxPaths(pc.homedir, {}).manifest)
        assert.equal(await isOff(), true)
      }
      assert.deepEqual(
        pc.world.did.filter(what => /started/.test(what)),
        [],
      )
      REMOVED[system](pc)
      assert.equal(await isOff(), false)
    },
  )

  if (system in USERS)
    test(
      `${system}: after a reset a Docker of the user's that answers is the one setup takes, and never Kovo's own`,
      { skip },
      async t => {
        const pc = await labComputer(t, make)
        if (isNative) pc.world.on = false
        else await pc.offByRestart()
        forget(pc)
        USERS[system](pc)
        assert.equal(await ownDockerOff(contextOf(pc), pc.home), false)
      },
    )
}

test(
  'a reset that would move Kovo out of its Docker asks before it starts that Docker, and resets nothing',
  onLinux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.setup = { ...portsOf(pc.world), probeKvm: async () => ({ kind: 'kvm' }) }
    pc.world.on = false
    pc.link()
    const before = readFileSync(join(pc.home, 'setup-state.json'), 'utf8')
    asks(pc, await pc.cli('setup', '--reset', '--json'))
    assert.deepEqual([pc.world.on, pc.world.did], [false, []])
    assert.equal(readFileSync(join(pc.home, 'setup-state.json'), 'utf8'), before)
  },
)

for (const system of ['Linux', 'macOS'])
  test(
    `${system}: a machine that is on and does not work: the question of the start job is the answer of setup`,
    { skip: SYSTEMS[system].skip },
    async t => {
      const pc = await labComputer(t, SYSTEMS[system].make)
      pc.world.setup = portsOf(pc.world)
      pc.link()
      pc.world.broken = true
      pc.world.did.length = 0
      asks(pc, await pc.cli('setup', '--skip-model-key', '--json'))
      assert.ok(!pc.world.did.includes('the machine stopped'))
      assert.equal(readJob(pc.home, 'start'), null)
      const plain = await pc.cli('setup')
      assert.equal(plain.code, 0, plain.said)
      assert.ok(plain.said.includes(`${pc.desk} is a link to ${pc.other}`), plain.said)
      assert.doesNotMatch(plain.said, /failed/)
    },
  )

test(
  'Linux without a machine: the question before a restart for container limits is the answer of setup',
  onLinux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.setup = portsOf(pc.world)
    pc.labs.shutdown()
    pc.world.containers.clear()
    pc.world.limited = false
    const state = loadSetupState(pc.home, 0)
    const open = { runtime: { status: 'pending' }, start: { status: 'pending' } }
    saveSetupState(pc.home, { ...state, steps: { ...state.steps, ...open } })
    pc.link()
    asks(pc, await pc.cli('setup', '--skip-model-key', '--json'))
    assert.equal(pc.world.on, true)
  },
)

const COMMAND = 'kovo lab boot --repo /apps/desk --same-app --json'
const question = () =>
  new CliError('Whose lab is it?', {
    status: 'needs_human',
    remediation: [{ code: 'lab_through_link', message: 'Start the lab', command: COMMAND }],
  })
function isQuestion({ code, envelope, stdout }) {
  assert.deepEqual([code, envelope.status], [0, 'needs_human'], stdout)
  assert.match(envelope.data.message, /Whose lab is it\?/)
  assert.deepEqual(
    envelope.remediation.map(({ command }) => command),
    [COMMAND],
  )
}
const throws = async () => {
  throw question()
}
/** Which background job asks: how, and the command that reads its end. */
const JOBS = {
  runtime: [h => (h.setup.runtime = () => ({ install: throws })), 'setup'],
  start: [h => (h.setup.startStack = throws), 'setup'],
  'lab, for setup': [h => (h.setup.labBoot = throws), 'setup'],
  'lab, for kovo lab boot': [h => (h.setup.labBoot = throws), 'lab boot'],
}
for (const [job, [make, command]] of Object.entries(JOBS))
  test(`a question in the job of the ${job} is the answer of kovo ${command}`, async t => {
    const h = harness(t)
    writeLab(h.repo)
    if (command === 'lab boot')
      assert.equal(
        (await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])).data.complete,
        true,
      )
    make(h)
    const args =
      command === 'setup' ? ['setup', '--skip-model-key', '--app-current'] : command.split(' ')
    isQuestion(await h.cli([...args, '--json']))
    // It is asked again as long as nothing has changed.
    isQuestion(await h.cli([...args, '--json']))
  })

test('the setup window shows a question of a job as something for the user, not as a failure', async t => {
  const h = harness(t, 'win32')
  h.setup.runtime = () => ({ install: throws })
  await h.cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  const answer = JSON.parse(readFileSync(join(h.home, 'run', 'setup-answer.json'), 'utf8'))
  assert.deepEqual(answer, { status: 'needs_human' })
  assert.deepEqual(
    h.toasts.map(({ title }) => title),
    ['Kovo setup needs you'],
  )
})

test('kovo status asks the question of a job that has ended since the last call, once', async t => {
  const h = harness(t)
  assert.equal(
    (await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])).data.complete,
    true,
  )
  const fixes = [{ text: 'Start the lab', command: COMMAND }]
  publishJob(h.home, 'start', {
    ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: 0, kind: 'finished' },
    task: { kind: 'start' },
    result: { kind: 'error', reason: 'Whose lab is it?', fixes, status: 'needs_human' },
  })
  isQuestion(await h.cli(['status', '--json']))
  assert.equal((await h.cli(['status', '--json'])).envelope.status, 'ok')
})

for (const [system, { make, skip }] of Object.entries(ALL)) {
  const isNative = make === native
  const turnOff = async pc => {
    if (!isNative) return pc.offByRestart()
    pc.world.on = false
    pc.world.did.length = 0
  }

  test(
    `${system}: kovo uninstall asks before it starts Kovo's Docker, and removes nothing`,
    { skip },
    async t => {
      const pc = await labComputer(t, make)
      await turnOff(pc)
      pc.link()
      asks(pc, await pc.cli('uninstall', '--json'))
      assert.deepEqual([pc.world.on, pc.world.did], [false, []])
      for (const path of [stackPaths(pc.home).compose, join(pc.home, 'setup-state.json')])
        assert.ok(existsSync(path), path)
    },
  )

  test(
    `${system}: kovo doctor asks too, and does not call the question a failed check`,
    { skip },
    async t => {
      const pc = await labComputer(t, make)
      await turnOff(pc)
      pc.link()
      asks(pc, await pc.cli('doctor', '--json'))
      assert.deepEqual([pc.world.on, pc.world.did], [false, []])
    },
  )
}

for (const system of ['Linux', 'macOS'])
  test(
    `${system}: a machine that is on and does not work: kovo doctor asks what its first probe has to ask`,
    { skip: SYSTEMS[system].skip },
    async t => {
      const pc = await labComputer(t, SYSTEMS[system].make)
      pc.link()
      pc.world.broken = true
      pc.world.did.length = 0
      asks(pc, await pc.cli('doctor', '--json'))
      assert.equal(pc.world.on, true)
      assert.ok(!pc.world.did.includes('the machine stopped'))
      const plain = await pc.cli('doctor')
      assert.equal(plain.code, 0, plain.said)
      assert.ok(plain.said.includes(`${pc.desk} is a link to ${pc.other}`), plain.said)
      assert.doesNotMatch(plain.said, /FAIL/)
    },
  )

const ENDS = {
  'was stopped by Kovo, so that Docker does not start it': {
    turnOff: async pc => {
      assert.equal((await pc.cli('down', '--json')).envelope.status, 'ok')
    },
    ran: false,
  },
  'has the restart policies that an older Kovo left it': { turnOff: pc => pc.off(), ran: true },
}
for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  for (const [what, { turnOff, ran }] of Object.entries(ENDS))
    test(
      `${system}: the kovo lab down of the question removes a lab that ${what}, and from then on Kovo starts`,
      { skip },
      async t => {
        const pc = await labComputer(t, make)
        await turnOff(pc)
        pc.link()
        const asked = await pc.cli('up', '--no-wait', '--json')
        asks(pc, asked)
        const [command] = asked.envelope.remediation
          .map(fix => fix.command)
          .filter(one => one.startsWith('kovo lab down'))
        assert.equal(command, `kovo lab down --repo ${pc.desk} --json`)
        assert.ok(asked.envelope.data.message.includes(`\`${command}\``), asked.said)
        assert.match(asked.envelope.data.message, /deletes the data of that lab for good/)

        let hasRun = false
        const { runner } = pc.world
        pc.world.runner = async (...call) => {
          const answer = await runner(...call)
          hasRun ||= pc.labs.runs(pc.deskProject)
          return answer
        }
        const down = await pc.cli(...command.split(' ').slice(1))
        assert.equal(down.envelope.status, 'ok', down.said)
        assert.match(down.envelope.data.message, /Removed the lab \(4 container\(s\)\)/)
        assert.deepEqual([pc.labs.look(pc.deskProject), hasRun], [[], ran])
        // It was off before, and is off again.
        assert.equal(pc.world.on, false)
        // The lab of `shop` comes back. Its job would still write here when the test has ended.
        pc.world.setup = { spawnJob: () => async () => process.pid }
        const up = await pc.cli('up', '--no-wait', '--json')
        assert.equal(up.envelope.status, 'ok', up.said)
        assert.equal(pc.world.on, true)
      },
    )

/** What meets the question on its way, and does its work without a failure of its own. */
const engineThatAsks = { kovoProject: 'kovo', docker: throws, compose: throws }
const PASSES_ON = {
  'the look for names that two labs share': (_t, ctx) => {
    const docker = args =>
      args.includes('label=com.docker.compose.service=kovo') ? kovoIs : throws()
    const kovoIs = Promise.resolve({ code: 0, stdout: 'kovo1\n', stderr: '' })
    const lab = { project: 'kovo-lab-a', projectId: null, model: { services: { web: {} } } }
    return mayStartLab(ctx, { ...engineThatAsks, docker }, async () => ({}), '/none', lab)
  },
  'the check of the addresses of the projects': (_t, ctx) => {
    const docker = async args => ({
      ...{ code: 0, stderr: '' },
      stdout: args.includes('label=com.docker.compose.service=kovo') ? 'kovo1\n' : '',
    })
    const lab = { project: 'kovo-lab-a', projectId: null, model: { services: { web: {} } } }
    return mayStartLab(ctx, { ...engineThatAsks, docker }, throws, '/none', lab)
  },
  'the look for what private copies left': (_t, _ctx) => {
    let asked = 0
    const docker = async () => (++asked > 2 ? throws() : { code: 0, stdout: '', stderr: '' })
    const names = { home: '/none', project: 'kovo' }
    return clearLeftovers({ home: '/none', docker, project: 'kovo', names, say: () => {} })
  },
}
/** Kovo on Windows, whose engine cannot be found before the user has answered. */
function onWindows(t, ctx) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-question-'))
  t.after(() => rmSync(home, { recursive: true }))
  const asks = () => {
    throw question()
  }
  const windows = { ...ctx, platform: 'win32', env: {}, homedir: home, err: () => {} }
  return { home, ctx: Object.defineProperty(windows, 'stackRuntime', { get: asks }) }
}
PASSES_ON['the look for what ended starts left in the WSL distro of Kovo'] = (t, ctx) => {
  const pc = onWindows(t, ctx)
  return dropEndedStarts(pc.ctx, pc.home, null)
}
PASSES_ON['the look of kovo doctor at the engine on Windows'] = (t, ctx) => {
  const pc = onWindows(t, ctx)
  return doctorRuntimeProfile(pc.ctx, resolveStackConfig(pc.ctx, pc.home), { dockerCtx: pc.ctx })
}
PASSES_ON['the look for scans that an upgrade would interrupt'] = (t, ctx) => {
  const pc = onWindows(t, ctx)
  pc.ctx.request = async () => ({ status: 200, text: '{"status":"ok"}' })
  return detectActiveScans(pc.ctx, resolveStackConfig(pc.ctx, pc.home))
}
for (const [what, meets] of Object.entries(PASSES_ON))
  test(`${what} passes the question on, and does not call it a failure`, async t => {
    const ctx = { platform: 'linux', now: () => 0, sleep: async () => {} }
    await assert.rejects(async () => meets(t, ctx), /Whose lab is it\?/)
  })

/** The checks of `kovo up` and `kovo doctor` that find the engine themselves. */
const CHECKS = {
  'the Chromium sandbox': checkChromiumSandbox,
  "the Docker socket that Kovo's proxy uses": (ctx, config) =>
    describeStackSocket(ctx, config, null),
  'the folders that the sandbox shares': foldersCheck,
  'the older images of Kovo': (ctx, { home }) => {
    writePulledImageIds(home, [{ id: 'sha256:1', ref: 'ghcr.io/kovo-sh/kovo:0.0.1', engine: 'e' }])
    assert.equal(hasOlderImages(ctx, home), true)
    return removeOlderImages(ctx, home)
  },
}
for (const [what, check] of Object.entries(CHECKS))
  test(
    `the check of ${what} passes on the question of a machine that does not work`,
    onLinux,
    async t => {
      const pc = await labComputer(t, SYSTEMS.Linux.make)
      pc.link()
      pc.world.broken = true
      const ctx = contextOf(pc)
      const config = resolveStackConfig(ctx, pc.home)
      await assert.rejects(async () => check(ctx, config), /Kovo did not start its Docker/)
    },
  )

test('a question at the check of a scan worker is the end of the job that brought Kovo back', async t => {
  const h = harness(t)
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  h.setup.scanWorkerReady = throws
  h.setup.labLive = async () => ({ kind: 'live' })
  const ctx = createContext({
    ...{ env: { KOVO_HOME: h.home }, homedir: dirname(h.home), cwd: h.repo, platform: 'linux' },
    runner: async () => ({ code: 0, stdout: '', stderr: '' }),
    ...{ sleep: async () => {}, stdout: () => {}, stderr: () => {} },
  })
  await runJobTask(ctx, h.home, 'start', { kind: 'start' }, h.setup, 0)
  const { result } = readJob(h.home, 'start')
  assert.deepEqual([result.kind, result.status], ['error', 'needs_human'], JSON.stringify(result))
})

test(
  'Linux without a machine: kovo down asks before it starts the Docker that it would stop',
  onLinux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.on = false
    pc.link()
    pc.world.did.length = 0
    asks(pc, await pc.cli('down', '--json'))
    assert.deepEqual([pc.world.on, pc.world.did], [false, []])
  },
)

test("macOS: a purge deletes Kovo's own machine without the question, and starts nothing for it", async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  await pc.offByRestart()
  pc.link()
  const { said, envelope } = await pc.cli('uninstall', '--purge', '--json')
  assert.notEqual(envelope.status, 'needs_human', said)
  const stop = envelope.data.steps.find(({ step }) => step === 'stop_stack')
  assert.match(stop.result.reason, /deleted without starting it/)
  assert.ok(!pc.world.did.includes('the machine started'), said)
})

/** Nobody can say where this path leads, although a folder is there. */
function hidePlace(t, repo) {
  const { native: real } = fs.realpathSync
  fs.realpathSync.native = path => {
    if (String(path) === repo) throw Object.assign(new Error('EIO'), { code: 'EIO' })
    return real(path)
  }
  t.after(() => {
    fs.realpathSync.native = real
  })
}
const PLACES = {
  'whose folder is gone': [(_t, pc) => renameSync(pc.desk, `${pc.desk}-before`), 'No folder is at'],
  'whose real place is not known': [
    (t, pc) => hidePlace(t, pc.desk),
    'The system does not say where it leads',
  ],
}
for (const [what, [change, says]] of Object.entries(PLACES)) {
  test(`kovo up does not bring back a lab without a start record ${what}, and says one thing about it`, async t => {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    pc.world.setup = { spawnJob: () => async () => assert.fail('no restore begins') }
    // Else it would come back: it ran before.
    markStoppedByUser(pc.home, pc.shopProject)
    pc.labs.shutdown()
    markStoppedByDown(pc.home, pc.deskProject, pc.desk)
    change(t, pc)
    const { said, envelope } = await pc.cli('up', '--no-wait', '--json')
    assert.equal(envelope.status, 'ok', said)
    assert.deepEqual(envelope.data.labs, [])
    assert.doesNotMatch(said, /starting again/)
    const about = envelope.warnings.filter(({ message }) => message.includes(pc.desk))
    assert.equal(about.length, 1, said)
    assert.ok(about[0].message.includes(says), said)

    const ctx = { platform: 'darwin' }
    const { starting, off } = labsComingBack(ctx, pc.home)
    assert.deepEqual([starting, off.length], [[], 1])
    const why = await whyOff(ctx, () => assert.fail('its files tell'), pc.home, pc.desk)
    assert.equal(why.reason, off[0].reason)
    // `kovo down` does not promise to bring it back either.
    pc.labs.asOlderKovoLeftIt(pc.deskProject)
    pc.labs.up(pc.deskProject)
    const down = await pc.cli('down')
    assert.match(down.said, /Stopped the lab of \S+desk\..* To start it again, run `kovo lab boot/)
  })

  test(`setup does not restore its own lab without a start record ${what}: setup and status ask the user`, async t => {
    const h = harness(t)
    const pc = { desk: h.repo }
    writeLab(h.repo)
    await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    writeLabRecord(h.home, labProjectName(h.repo), {
      ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
      ...{ hostPorts: [], database: { kind: 'none' } },
      restore: {
        ...{ args: ['-p', 'x'], override: '{}', service: 'web', network: 'n', alias: 'a' },
        ...{ root: h.repo, composeFile: LAB_COMPOSE_FILE },
      },
    })
    h.setup.labLive = async () => ({ kind: 'down', reason: 'it exited' })
    h.setup.labRestore = async () => assert.fail('no restore begins')
    change(t, pc)
    const run = { cwd: h.home, runner: async () => ({ code: 0, stdout: '', stderr: '' }) }
    for (const command of ['status', 'setup']) {
      const { envelope, stdout } = await h.cli([command, '--json'], run)
      assert.equal(envelope.status, 'needs_human', stdout)
      assert.ok(envelope.data.message.includes(says), stdout)
      assert.deepEqual(envelope.data.live, { kind: 'lab_folder_unclear' })
    }

    // An update that was refused, for example for want of room, stands beside the question.
    const server = {
      pinned: { kind: 'release', tag: 'v0.0.1' },
      running: { kind: 'labeled', revision: null, version: 'v0.0.1' },
    }
    writeState(h.home, { tag: 'v0.0.1', server })
    const { envelope, stdout } = await h.cli(['status', '--json'], run)
    assert.equal(envelope.status, 'needs_human', stdout)
    assert.ok(envelope.data.message.includes(says), stdout)
    const update = envelope.warnings.find(({ code }) => code === 'update_unfinished')
    assert.match(
      update.message,
      /its server is still v0\.0\.1.*`kovo setup --json` goes on with it/,
    )
    assert.ok(
      envelope.remediation.some(({ command }) => command === 'kovo setup --json'),
      stdout,
    )
  })
}

/** Nobody can even say which links are on the path of `desk`. Each gives what makes it readable again. */
const UNREAD = {
  'the links on it lead in a circle': {
    skip: false,
    hide: ({ desk }) => {
      renameSync(desk, `${desk}-before`)
      symlinkSync(`${desk}-2`, desk)
      symlinkSync(desk, `${desk}-2`)
      return () => {}
    },
  },
  'the system does not let Kovo read a folder on it (EACCES)': {
    skip: process.platform === 'win32' || process.getuid() === 0,
    hide: ({ desk }) => {
      const locked = join(dirname(desk), 'locked')
      mkdirSync(locked)
      renameSync(desk, join(locked, 'desk'))
      symlinkSync(join(locked, 'desk'), desk)
      chmodSync(locked, 0)
      return () => chmodSync(locked, 0o700)
    },
  },
}
for (const [why, { skip, hide }] of Object.entries(UNREAD))
  test(
    `an old lab whose path cannot be checked, because ${why}, is alone in that: every other lab goes on, and Kovo does not start it`,
    { skip },
    async t => {
      const pc = await labComputer(t, SYSTEMS.macOS.make)
      withJobs(pc)
      const show = hide(pc)
      try {
        const told = ({ envelope, said }) => {
          assert.equal(envelope.status, 'ok', said)
          const about = envelope.warnings.filter(({ message }) => message.includes(pc.desk))
          for (const { message } of about)
            assert.ok(message.includes(`its path could not be checked, because ${why}`), message)
          return about.map(({ code }) => code)
        }
        assert.deepEqual(told(await pc.cli('status', '--json')), ['lab_to_stop'])
        assert.equal(pc.labs.runs(pc.deskProject), true)
        const boot = await pc.cli('lab', 'boot', '--repo', pc.shop, '--force', '--json')
        assert.equal(boot.envelope.status, 'ok', boot.said)
        // Nobody can say whose app it ran with.
        assert.equal(pc.labs.runs(pc.deskProject), false)

        pc.labs.shutdown()
        markStoppedByDown(pc.home, pc.shopProject, pc.shop)
        const up = await pc.cli('up', '--no-wait', '--json')
        assert.deepEqual([told(up), up.envelope.data.labs], [['lab_stays_off'], [pc.shop]])
        assert.deepEqual(told(await pc.cli('status', '--json')), ['lab_stays_off'])
        assert.deepEqual(
          [pc.shopProject, pc.deskProject].map(project => pc.labs.runs(project)),
          [true, false],
        )
        // The user's yes does not say either what is there.
        const start = await placeToStart(
          ...[contextOf(pc), pc.labs.engine, pc.home, pc.desk, yesTo(pc.desk)],
        )
        assert.equal(start.kind, 'refused')
        assert.match(start.reason, /its path could not be checked/)
      } finally {
        show()
      }
    },
  )
