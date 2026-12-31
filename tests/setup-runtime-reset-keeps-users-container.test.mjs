// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * `kovo setup --reset` moves Kovo from its own machine to a Docker of the user's that answers, and on Linux `--runtime native` does, with
 * and without `--reset`. A container of the user's in that machine goes on, as with `kovo down`: Kovo and its labs stop there, the machine
 * stays on, and the answer names what keeps it on. A machine that is off stays off, and one whose first start never ended holds nothing of
 * the user's.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { existsSync, rmSync, writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { guestWallCommand, labWallScript } from '../packages/cli/src/runtime/lab-wall.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { vmPaths, vmProvenOff } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { wslIsGone } from '../packages/cli/src/runtime/windows-features.mjs'
import { loadSetupState, setupStatePath } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { sandboxJobAtWork } from './helpers/lab-jobs.mjs'
import { PROJECT, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { NONE, POLICIES } from './helpers/lab-docker.mjs'
import { backInMachine, contextOf, withDesktop } from './helpers/two-dockers.mjs'

/** A Windows computer where Kovo ran in its own distro, and where a Docker of the user's answers. */
async function windowsWithDocker(t) {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  recordStartedStack(pc.home, { fingerprint: null, engine: 'wsl-kovo', host: null })
  pc.world.system = { containers: new Map(), did: [] }
  return pc
}

/** A Linux computer where Kovo ran in its VM, which holds the port of the dashboard, and where a Docker of the user's answers. */
async function linuxWithDocker(t) {
  const pc = await linuxPortFree(t)
  const { publish } = await runtimeFor(contextOf(pc), false).ensureRunning()
  await publish({ hostPort: 8000, guestPort: 8000 })
  assert.deepEqual(pc.world.ports(), [8000])
  return pc
}

/** {@link linuxWithDocker}, but the VM does not hold that port. */
async function linuxPortFree(t) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  pc.world.system = { containers: new Map(), did: [] }
  const { runner } = pc.world
  pc.world.runner = async (cmd, ...rest) =>
    cmd === 'uname' ? { code: 0, stdout: 'x86_64\n', stderr: '' } : runner(cmd, ...rest)
  return pc
}

const reset = async pc => {
  const answer = await pc.cli(...pc.leave, '--json')
  await pc.world.settled?.()
  return answer
}
const RESET = ['setup', '--reset']
const NATIVE = ['--runtime', 'native']
const WAYS = {
  macOS: { make: withDesktop, leave: RESET },
  Windows: { make: windowsWithDocker, leave: RESET },
  'Linux, --reset': { make: linuxWithDocker, leave: [...RESET, ...NATIVE] },
  'Linux, no --reset': { make: linuxWithDocker, leave: ['setup', ...NATIVE] },
}
/** The computers of {@link WAYS}, each with how Kovo leaves its machine there. */
const ways = Object.entries(WAYS).map(([system, { make, leave }]) => ({
  system,
  leave,
  skip: make === linuxWithDocker && SYSTEMS.Linux.skip,
  make: async t => ({ ...(await make(t)), leave }),
}))
const STAYS_ON =
  /still runs and uses memory, because something that is not Kovo's runs in it: my-registry\./

for (const { system, skip, make } of ways) {
  /** The new Kovo gets the port of the dashboard. */
  const portsAreFree = ({ world }) => assert.deepEqual(world.ports?.() ?? [], [])
  for (const isDown of [false, true])
    test(
      `${system}: a reset${isDown ? ' after kovo down' : ''} leaves the machine on for a container of the user's, and names it`,
      { skip },
      async t => {
        const pc = await make(t)
        const { world, labs } = pc
        world.containers.set('my-registry', { [PROJECT]: 'mine' })
        if (isDown) assert.equal((await pc.cli('down')).code, 0)
        const { said } = await reset(pc)
        assert.equal(world.on, true, said)
        assert.deepEqual([...world.containers.keys()], ['my-registry'], said)
        assert.ok(!world.did.includes('the machine stopped'), world.did.join('\n'))
        assert.match(said, STAYS_ON)
        assert.match(said, /stay there with their data|its data there is kept/)
        portsAreFree(pc)
        for (const project of [pc.deskProject, pc.shopProject])
          assert.deepEqual([labs.runs(project), labs.policies(project)], [false, NONE])
      },
    )

  test(
    `${system}: a reset stops the machine when only Kovo's own containers run in it`,
    { skip },
    async t => {
      const pc = await make(t)
      pc.world.containers.set('worker-1', { 'dev.kovo.run': 'r-1', 'kovo.owner_pid': '7' })
      const { said } = await reset(pc)
      assert.equal(pc.world.on, false, said)
      assert.doesNotMatch(said, /still runs and uses memory/)
      portsAreFree(pc)
    },
  )

  test(`${system}: a reset leaves a machine off that was off`, { skip }, async t => {
    const pc = await make(t)
    const { world, labs } = pc
    await pc.offByRestart()
    labs.asOlderKovoLeftIt(pc.shopProject)
    // Docker would start it together with itself.
    world.containers.set('my-registry', { [PROJECT]: 'mine' })
    const comeBack = backInMachine(pc)
    // Another Docker has the port of the dashboard already.
    world.takePort?.(8000)
    const { said } = await reset(pc)
    assert.deepEqual([world.on, world.did.includes('the machine started')], [false, false], said)
    assert.doesNotMatch(said, /may start/)

    // Once Kovo starts it again, what Docker starts of its labs stops, and none of them starts by itself any more.
    world.freePort?.(8000)
    const back = await comeBack()
    assert.equal(world.on, true, back.said)
    assert.match(
      back.said,
      /Docker started the lab of \S+shop together with itself, because this machine was off when Kovo left it\. Kovo stopped it/,
    )
    for (const project of [pc.deskProject, pc.shopProject])
      assert.deepEqual([labs.runs(project), labs.policies(project)], [false, NONE], project)
    assert.ok(world.containers.has('my-registry'))
    // Once: a lab that was started since is one like any other.
    labs.asOlderKovoLeftIt(pc.shopProject)
    labs.up(pc.shopProject)
    await pc.cli('up', '--no-wait', '--json')
    assert.deepEqual([labs.runs(pc.shopProject), labs.policies(pc.shopProject)], [true, POLICIES])
  })

  test(
    `${system}: Docker in the machine does not say what runs in it: nothing stops, and nothing is reset`,
    { skip },
    async t => {
      const pc = await make(t)
      pc.world.silent = true
      const { said, envelope } = await reset(pc)
      assert.equal(envelope.status, 'error', said)
      assert.equal(pc.world.on, true)
      assert.equal(loadSetupState(pc.home, 0).steps.start.status, 'done')
    },
  )
}

const onLinux = { skip: SYSTEMS.Linux.skip }

test(
  'Linux: a reset whose record cannot be read leaves the VM on for a container of the user too',
  onLinux,
  async t => {
    const pc = { ...(await linuxWithDocker(t)), leave: [...RESET, ...NATIVE] }
    pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
    writeFileSync(setupStatePath(pc.home), '{')
    const { said } = await reset(pc)
    assert.deepEqual([pc.world.on, [...pc.world.containers.keys()]], [true, ['my-registry']], said)
    assert.match(said, STAYS_ON)
    assert.deepEqual(pc.world.ports(), [])
  },
)

test(
  'Linux: Kovo cannot look into the VM without its programs: the VM stays on, and nothing is reset',
  onLinux,
  async t => {
    const pc = { ...(await linuxWithDocker(t)), leave: [...RESET, ...NATIVE] }
    pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
    rmSync(linuxPaths(pc.homedir, {}).compose)
    const { said, envelope } = await reset(pc)
    assert.equal(envelope.status, 'error', said)
    assert.match(said, /does not know whether something that is not Kovo's runs in it/)
    assert.equal(pc.world.on, true)
    assert.equal(loadSetupState(pc.home, 0).steps.start.status, 'done')
  },
)

// ---- What Kovo has written down about its VM ----

for (const { system, skip, make } of ways.filter(way => way.system.startsWith('Linux')))
  for (const [what, { firstStart, provisioned, leaves }] of Object.entries({
    'is in its very first boot': { firstStart: true, provisioned: false, leaves: true },
    'boots again, once provisioned': { provisioned: true, leaves: false },
    'has lost the record that it was provisioned': { provisioned: false, leaves: false },
  }))
    test(
      `${system}: the VM ${what}, and Docker in it does not answer: Kovo ${leaves ? 'leaves it' : 'stays'}`,
      { skip },
      async t => {
        const pc = await make(t)
        const { instance, provisioned: record } = vmOf(pc)
        writeFileSync(instance, JSON.stringify({ instanceId: 'kovo-1', firstStart }))
        if (!provisioned) rmSync(record)
        pc.world.broken = true
        const job = await sandboxJobAtWork(t, pc)
        const { said, envelope } = await reset(pc)
        assert.equal(await job.isOver(), true, 'the job that starts it ends first')
        assert.equal(pc.world.on, !leaves, said)
        assert.equal(envelope.status === 'error', !leaves, said)
        if (leaves) assert.doesNotMatch(said, /may start/)
        if (!leaves)
          assert.match(said, /does not know whether something that is not Kovo's runs in it/)
        else assert.notEqual(loadSetupState(pc.home, 0).runtime?.engine, 'vm')
      },
    )

for (const [what, { isOn, container }] of Object.entries({
  'is off': { isOn: false, container: true },
  'runs with only the containers of Kovo': { isOn: true, container: false },
  'runs with a container of the user': { isOn: true, container: true },
}))
  test(
    `Linux: a reset whose record cannot be read, while Kovo in native Docker holds the port of the dashboard: the VM ${what}`,
    onLinux,
    async t => {
      const pc = { ...(await linuxPortFree(t)), leave: [...RESET, ...NATIVE] }
      const { world } = pc
      if (!isOn) await pc.offByRestart()
      if (container) world.containers.set('my-registry', { [PROJECT]: 'mine' })
      recordStartedStack(pc.home, { fingerprint: null, engine: 'docker', host: null })
      world.takePort(8000)
      writeFileSync(setupStatePath(pc.home), '{')
      const { said, envelope } = await reset(pc)
      assert.notEqual(envelope.status, 'error', said)
      assert.doesNotMatch(said, /may start/)
      assert.deepEqual(
        [world.on, world.did.includes('the machine started')],
        [isOn && container, false],
      )
      if (isOn && container) assert.match(said, STAYS_ON)
    },
  )

// ---- Kovo does not know what runs in the machine, or cannot stop there: the machine stays on ----

const FAILS = { code: 1, stdout: '', stderr: 'it broke' }
const colimaOf = pc => macPaths({ homedir: () => pc.homedir, env: {} })
/** Commands that `fails` names end with an error; the computer is offline. */
function breaks(t, pc, fails) {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new TypeError('fetch failed')
  })
  const { runner } = pc.world
  pc.world.runner = async (cmd, args, options) =>
    fails(cmd, args, options) ? FAILS : runner(cmd, args, options)
}
const composeOfKovo = (cmd, args) =>
  args.includes('compose') && (args.includes('version') || args.includes('down'))

/** Docker stops no lab. */
const LAB_STAYS = [
  () => (_cmd, args) => args.includes('stop') && args.some(arg => arg.includes('kovo-lab-')),
  /could not stop the lab of/,
]

const vmOf = pc => vmPaths(pc.homedir)

/** By system: what breaks while Docker in the machine runs, and what the answer says of it. */
const BROKEN = {
  macOS: {
    'a lab does not stop': LAB_STAYS,
    'the compose of Kovo is broken and the computer is offline': [
      () => composeOfKovo,
      /could not ask Docker in it what still runs.*docker compose/s,
    ],
    'a step that prepares the running machine fails': [
      pc => (cmd, args) => cmd === colimaOf(pc).colima && args[0] === 'ssh',
      /could not ask Docker in it what still runs.*Chromium's sandbox/s,
    ],
    'neither Colima nor a docker program says whether the machine runs': [
      pc => (cmd, args) =>
        (cmd === colimaOf(pc).colima && args[0] === 'status') || args.includes(colimaOf(pc).docker),
      /could not ask Docker in it what still runs/,
    ],
    'Docker in the machine does not answer': [
      pc => {
        pc.world.broken = true
        return () => false
      },
      /could not ask Docker in it what still runs.*needs a restart, which would end what runs in it/s,
    ],
    'the setup file is gone, and the docker command reaches another Docker': [
      pc => {
        rmSync(join(pc.home, 'setup-state.json'))
        pc.world.system = { containers: new Map(), did: [] }
        return () => false
      },
      /reached another Docker than the one in it/,
    ],
  },
  Windows: {
    'a lab does not stop': LAB_STAYS,
    'the compose of Kovo is broken and the computer is offline': [
      () => composeOfKovo,
      /my-registry, and Kovo could not stop itself there.*it broke/s,
    ],
    'a step that prepares the running machine fails': [
      () => (cmd, _args, options) => cmd === 'wsl' && options?.input === labWallScript('labs'),
      /could not ask Docker in it what still runs.*it broke/s,
    ],
  },
  Linux: {
    'a lab does not stop': LAB_STAYS,
    'the compose of Kovo is broken and the computer is offline': [
      () => composeOfKovo,
      /could not ask Docker in it what still runs.*client tools are missing or damaged/s,
    ],
    'Kovo does not stop': [
      () => (_cmd, args) => args.includes('compose') && args.includes('down'),
      /my-registry, and Kovo could not stop itself there.*it broke/s,
    ],
    'a step that prepares the running machine fails': [
      () => (cmd, args) => cmd === 'ssh' && args.at(-1) === guestWallCommand(),
      /could not ask Docker in it what still runs.*it broke/s,
    ],
    'the pidfile names another process': [
      pc => {
        writeFileSync(vmOf(pc).pidfile, `${process.pid}\n`)
        // The disk is in use, so no second QEMU starts on it.
        return (cmd, args) => cmd.includes('ld-musl') && args.includes('-daemonize')
      },
      /could not ask Docker in it what still runs.*QEMU did not start: it broke/s,
    ],
    'the machine works for Kovo only after a restart': [
      pc => {
        rmSync(vmOf(pc).runState)
        return () => false
      },
      /could not ask Docker in it what still runs.*needs a restart, which would end what runs in it/s,
    ],
  },
}

for (const { system, leave, skip, make } of ways)
  for (const [what, [breakIt, why]] of Object.entries(BROKEN[system.split(',')[0]]))
    test(
      `${system}: ${what}: the machine stays on with the container of the user's, and the answer says why`,
      { skip },
      async t => {
        const pc = await make(t)
        pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
        breaks(t, pc, breakIt(pc))
        const { said, envelope } = await reset(pc)
        assert.equal(envelope.status, 'error', said)
        assert.equal(pc.world.on, true, said)
        assert.ok(pc.world.containers.has('my-registry'), said)
        assert.ok(pc.world.containers.has('kovo-kovo-1'), said)
        assert.ok(!pc.world.did.includes('the machine stopped'), pc.world.did.join('\n'))
        if (leave.includes('--reset')) assert.match(said, /which stays on, and nothing was reset/)
        else {
          assert.match(said, /which stays on, and Kovo did not change its sandbox/)
          assert.doesNotMatch(said, /reset/)
        }
        assert.match(said.replaceAll('\\n', '\n'), why)
        assert.match(said, /restart this computer/)
        const isStopped = !pc.labs.runs(pc.deskProject) && !pc.labs.runs(pc.shopProject)
        assert.equal(/The labs in it have stopped, and `kovo lab boot`/.test(said), isStopped, said)
      },
    )

test(
  'Linux: the VM does not give its ports back: nothing is reset, and the answer says that Kovo and the labs stopped',
  onLinux,
  async t => {
    const pc = { ...(await linuxWithDocker(t)), leave: [...RESET, ...NATIVE] }
    pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
    breaks(t, pc, (_cmd, args) => {
      if (args.includes('compose') && args.includes('down')) rmSync(vmOf(pc).runState)
      return false
    })
    const { said, envelope } = await reset(pc)
    assert.equal(envelope.status, 'error', said)
    assert.deepEqual([pc.world.on, [...pc.world.containers.keys()]], [true, ['my-registry']], said)
    assert.match(said, /which stays on, and nothing was reset.*did not give the ports of Kovo back/)
    assert.match(said, /Kovo has stopped\. The labs in it have stopped, and `kovo lab boot`/)
    assert.equal(loadSetupState(pc.home, 0).steps.start.status, 'done')
  },
)

test(
  'Linux: the VM is proven off only when no process has its disk and nobody answers on its socket',
  onLinux,
  async () => {
    const refuses = code => async () => {
      throw Object.assign(new Error(code), { code })
    }
    const off = (connectUnix, more = {}) =>
      vmProvenOff({ fs: { ...fs, ...more }, net: { connectUnix }, homedir: '/no-such-home' })
    assert.equal(await off(refuses('ENOENT')), true)
    assert.equal(await off(refuses('ECONNREFUSED')), true)
    assert.equal(await off(refuses('EACCES')), false)
    assert.equal(await off(async () => ({ destroy: () => {} })), false)
    assert.equal(await off(refuses('ENOENT'), { readdir: refuses('EACCES') }), false, 'no /proc')
  },
)

test("Windows: wsl does not list the distros that run: a container of the user's still keeps the machine on", async t => {
  const pc = { ...(await windowsWithDocker(t)), leave: RESET }
  pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
  pc.world.lists = { code: -1, stdout: '', stderr: 'spawn wsl EAGAIN' }
  const { said } = await reset(pc)
  assert.equal(pc.world.on, true, said)
  assert.deepEqual([...pc.world.containers.keys()], ['my-registry'], said)
  assert.match(said, STAYS_ON)
})

// ---- Windows without a WSL that works ----

const distroDiskOf = pc => join(pc.homedir, '.kovo', 'wsl', 'ext4.vhdx')
const isReset = pc => loadSetupState(pc.home, 0).steps.start.status !== 'done'

test('Windows: WSL was removed: the reset goes on and names the disk of the old distro, which a purge deletes', async t => {
  const pc = { ...(await windowsWithDocker(t)), leave: RESET }
  Object.assign(pc.world, { on: false, engine: false, noWsl: true })
  const { said, envelope } = await reset(pc)
  assert.ok(isReset(pc), said)
  assert.ok(existsSync(distroDiskOf(pc)), said)
  assert.ok(envelope.data.message.includes(`${distroDiskOf(pc)} (1 MB)`), said)
  assert.match(
    said,
    /Only `kovo uninstall --purge` deletes it, together with everything else of Kovo/,
  )
  const purged = await pc.cli('uninstall', '--purge', '--json')
  const sandbox = purged.envelope.data.steps.find(({ step }) => step === 'runtime_cleanup:win32')
  assert.equal(sandbox.result.kind, 'done', purged.said)
  assert.equal(existsSync(distroDiskOf(pc)), false, purged.said)
})

test('Windows: neither WSL nor the registry says whether the distro is there: a purge keeps the folder and names the retry', async t => {
  const pc = { ...(await windowsWithDocker(t)), leave: RESET }
  const { runner } = pc.world
  Object.assign(pc.world, { on: false, engine: false })
  pc.world.runner = async (cmd, ...rest) =>
    ['wsl', 'powershell'].includes(cmd) ? FAILS : runner(cmd, ...rest)
  const { said, envelope } = await pc.cli('uninstall', '--purge', '--json')
  assert.equal(envelope.status, 'error', said)
  assert.match(envelope.data.message, /could not find out .*`wsl --list` failed/)
  assert.ok(
    envelope.remediation.some(({ command }) => /^kovo uninstall --purge\b/.test(command)),
    said,
  )
  assert.ok(existsSync(distroDiskOf(pc)), said)
  assert.ok(existsSync(join(pc.home, 'setup-state.json')), said)
})

test('Windows: a WSL that is there and fails does not say that the distro is off: nothing is reset', async t => {
  const pc = { ...(await windowsWithDocker(t)), leave: RESET }
  const { runner } = pc.world
  pc.world.runner = async (cmd, ...rest) => (cmd === 'wsl' ? FAILS : runner(cmd, ...rest))
  const { said, envelope } = await reset(pc)
  assert.equal(envelope.status, 'error', said)
  assert.match(said, /which stays on, and nothing was reset/)
  assert.equal(isReset(pc), false)
})

test('Windows: while WSL does not answer, nothing is reset, and nothing is once it is ended', async t => {
  const pc = { ...(await windowsWithDocker(t)), leave: RESET }
  const { runner } = pc.world
  const asked = Promise.withResolvers()
  const ended = Promise.withResolvers()
  pc.world.runner = async (cmd, ...rest) => {
    if (cmd !== 'wsl') return runner(cmd, ...rest)
    asked.resolve()
    return ended.promise
  }
  const answer = reset(pc)
  await asked.promise
  assert.equal(isReset(pc), false)
  ended.resolve({ code: 1, stdout: '', stderr: '' })
  const { said, envelope } = await answer
  assert.equal(envelope.status, 'error', said)
  assert.equal(isReset(pc), false)
})

test('Windows: WSL is gone only when Windows was asked to the end and has neither its service nor its processes', async () => {
  const gone = (stdout, code = 0) =>
    wslIsGone({ exec: async () => ({ code, stdout, stderr: '' }), log: () => {} })
  assert.equal(await gone('KOVO_WSL=looked\r\n'), true)
  assert.equal(await gone('KOVO_WSL=service LxssManager\r\nKOVO_WSL=looked\r\n'), false)
  assert.equal(await gone('KOVO_WSL=process vmmemWSL\r\nKOVO_WSL=looked\r\n'), false)
  assert.equal(await gone(''), false)
  assert.equal(await gone('KOVO_WSL=looked\r\n', 1), false)
})
