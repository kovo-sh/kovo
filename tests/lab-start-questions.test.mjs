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
import fs, { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  isDockerStartNoted,
  markStoppedByDown,
  recordStart,
} from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labsComingBack, whyOff } from '../packages/cli/src/nested-labs.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { ownDockerOff } from '../packages/cli/src/sandbox-stop.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, reset, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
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
    recordStart(pc.home, pc.shopProject, pc.shop, LAB_COMPOSE_FILE)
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
    for (const [command, status] of [
      ['status', 'ok'],
      ['setup', 'needs_human'],
    ]) {
      const { envelope, stdout } = await h.cli([command, '--json'], run)
      assert.equal(envelope.status, status, stdout)
      assert.ok(envelope.data.message.includes(says), stdout)
      assert.deepEqual(envelope.data.live, { kind: 'lab_folder_unclear' })
    }
  })
}
