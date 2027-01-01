// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * Who only looks starts nothing: `kovo status`, with and without `--url`, and `kovo wait`, with Kovo's machine on, starting, off and without
 * its disk, whether or not something answers as Kovo's server, and while a job starts Kovo. Every command that would start something is
 * counted. Of the labs they say what Kovo's files say, and that Docker did not say the rest. The real commands and runtimes on stand-in
 * computers.
 */
import assert from 'node:assert/strict'
import { renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { liveProof } from '../packages/cli/src/live-proof.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { takeTurn } from '../packages/cli/src/setup-lock.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack, stackFingerprint } from '../packages/cli/src/stack-fingerprint.mjs'
import { onlyLooking, resolveStackConfig, stackRuntime } from '../packages/cli/src/stack-engine.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { sandboxJobAtWork, withJobs } from './helpers/lab-jobs.mjs'
import { native } from './helpers/native-computer.mjs'
import { contextOf } from './helpers/two-dockers.mjs'

const onLinux = { skip: SYSTEMS.Linux.skip }
const URL_OF_KOVO = 'http://127.0.0.1:8000'
const LOOKS = [
  ['status', '--json'],
  ['status', '--url', URL_OF_KOVO, '--json'],
  ['wait', '--json'],
]
const VM = "Kovo's virtual machine"
const COMPUTERS = {
  Linux: { ...SYSTEMS.Linux, disk: pc => vmPaths(pc.homedir).disk },
  'Linux without a machine': { ...onLinux, make: native, machine: "Kovo's Docker", disk: null },
  macOS: {
    ...SYSTEMS.macOS,
    disk: pc => macPaths({ homedir: () => pc.homedir, env: {} }).dataDisk,
  },
  Windows: { ...SYSTEMS.Windows, disk: pc => join(pc.home, 'wsl', 'ext4.vhdx') },
}

/** Would this command start the machine, its Docker, a container or Kovo? */
function wouldStart(world, cmd, args) {
  const words = args.slice(args.findIndex(word => /docker(\.exe)?$/.test(word)) + 1)
  return (
    (cmd.includes('ld-musl') && !args.some(arg => arg.endsWith('/qemu-img'))) ||
    (cmd.endsWith('colima') && args[0] === 'start') ||
    (cmd === 'systemctl' && ['start', 'restart', 'enable'].some(word => args.includes(word))) ||
    (cmd === 'wsl' && args[0] === '-d' && !world.on) ||
    args.join(' ').includes('kovo-dockerd-up') ||
    ['start', 'restart', 'run', 'unpause'].includes(words[0]) ||
    (words[0] === 'compose' && ['up', 'start', 'restart'].some(word => words.includes(word)))
  )
}

/** Setup is finished for `shop`, and `zoo` has a lab too. `looks()`: each command that only looks, in this state of the computer. */
async function computer(t, make) {
  const pc = await labComputer(t, make)
  pc.labs.remove(pc.deskProject)
  const zoo = join(pc.homedir, 'zoo')
  recordStart(pc.home, pc.lab(zoo), zoo, LAB_COMPOSE_FILE)
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  withJobs(pc)
  const { world } = pc
  const { labLive } = world.setup
  // As the real one: it asks Docker first.
  world.setup.labLive = async (ctx, engine, ...of) => {
    await engine.docker(['version'])
    return labLive(ctx, engine, ...of)
  }
  const started = []
  const { runner } = world
  world.runner = async (cmd, args, options) => {
    if (wouldStart(world, cmd, args)) started.push([cmd, ...args].join(' '))
    return runner(cmd, args, options)
  }
  /** @returns {Promise<any[]>} their answers, as in {@link LOOKS} */
  const looks = async (what, isUp) => {
    world.setup.checkHealth = async () => ({ ok: isUp, status: isUp ? 200 : 0 })
    world.healthy = isUp
    const was = [world.on, world.engine]
    const answers = []
    for (const look of LOOKS) {
      started.length = world.did.length = 0
      const { envelope, said } = await pc.cli(...look)
      const about = `kovo ${look.join(' ')}, ${what}, ${isUp ? 'something' : 'nothing'} answers\n${said}`
      assert.deepEqual([started, world.did, world.on, world.engine], [[], [], ...was], about)
      answers.push({ ...envelope, said: about })
    }
    return answers
  }
  return { ...pc, zoo, looks }
}

/** What an earlier setup wrote down of the Docker that it saw: a later call asks that one without a look whether it is on. */
async function seenBefore(pc) {
  const ctx = contextOf(pc)
  const runtime = await stackRuntime(ctx, resolveStackConfig(ctx, pc.home))
  const host = 'dockerHost' in runtime ? runtime.dockerHost : null
  const fingerprint = stackFingerprint({ ...ctx, stackRuntime: runtime }, pc.home)
  recordStartedStack(pc.home, { fingerprint, engine: runtime.engine, host })
  const containers = [{ id: `always-of-${labProjectName(pc.shop)}`, startedAt: 'then' }]
  await liveProof.save(ctx, pc.home, pc.shop, { origin: 'http://always:3000', containers })
  pc.world.setup.liveProof = liveProof
  const record = {
    ...{ schema: 'kovo.scan-worker/v2', worker: { kind: 'started' } },
    ...{ ref: resolveStackConfig(ctx, pc.home).workerImage, container: 'kovo1 then', image: 'i' },
    ...{ engine: 'e', runtime: { engine: runtime.engine, dockerHost: host } },
  }
  record.runtime.docker = runtime.dockerArgv([])
  writeFileSync(join(pc.home, 'run', 'scan-worker.json'), JSON.stringify(record))
}

for (const [system, { make, machine, skip, disk }] of Object.entries(COMPUTERS))
  test(
    `${system}: status and wait start nothing, with Kovo's Docker on, starting, off and without its disk`,
    { skip },
    async t => {
      const pc = await computer(t, make)
      const { world } = pc
      await seenBefore(pc)
      const both = async (what, check) => {
        for (const isUp of [true, false]) check(await pc.looks(what, isUp), isUp)
      }
      await both('on', ([status, url], isUp) => {
        assert.equal(status.data.live?.kind, isUp ? undefined : 'down', status.said)
        assert.equal(url.data.composeError, null, url.said)
      })

      // The machine is on and its Docker is not up yet. On Linux the command that starts the VM has its turn.
      const isNative = make === native
      const endTurn =
        system === 'Linux'
          ? await takeTurn(join(pc.home, 'run', 'vm-start.lock'), delay, () => {})
          : () => {}
      Object.assign(world, isNative ? { mute: true } : { engine: false })
      const silent = isNative
        ? "Kovo's Docker is on, and it does not answer"
        : `${machine} is on, and its Docker does not answer`
      /** What they say while Docker may not be started: that it is so, and what starts Kovo. */
      const saysWhy =
        why =>
        ([status, url, wait], isUp) => {
          const { warnings, data } = status
          assert.equal(url.data.composeError, `${why}.`, url.said)
          const fixes = isUp ? [] : ['kovo up --json']
          assert.deepEqual(
            url.remediation.map(({ command }) => command),
            fixes,
          )
          assert.equal(data.next.command, 'kovo setup --json', status.said)
          assert.equal(data.live?.kind, isUp ? undefined : 'down', status.said)
          assert.match(wait.data.message, /There is nothing to wait for now\./)
          if (!isUp) return
          const lab = warnings.find(({ code }) => code === 'lab_down')
          assert.equal(lab.message, `${why}.`, status.said)
        }
      const { ending } = world
      world.ending = () => assert.fail('it waits for what starts')
      await both('starting', saysWhy(silent))
      world.ending = ending
      endTurn()
      Object.assign(world, { mute: false, engine: true })
      await world.runner('docker', ['ps'])

      await pc.offByRestart()
      if (isNative) world.on = false
      await both('off', saysWhy(`${machine} is off`))

      // A job that starts Kovo is at work, and is killed while `kovo wait` waits for it.
      const job = await sandboxJobAtWork(t, pc)
      world.did.length = 0
      const status = await pc.cli('status', '--json')
      assert.equal(status.envelope.data.next.kind, 'running', status.said)
      // Nobody waits for the end of the machine any more, so a sleep is one again.
      world.ending = undefined
      const waited = pc.cli('wait', '--json')
      job.kill()
      assert.match((await waited).said, /stopped before it finished/)
      assert.deepEqual([world.did, world.on], [[], false])

      if (disk === null) return
      renameSync(disk(pc), `${disk(pc)}-before`)
      for (const isUp of [true, false]) await pc.looks('its disk is gone', isUp)
    },
  )

test('of a lab that did not come back, status says with the machine off what it says when Docker does not answer', async t => {
  const pc = await computer(t, SYSTEMS.Windows.make)
  Object.assign(pc.world, { starts: 'fails before it begins', onlyOf: pc.zoo })
  assert.equal((await pc.cli('down')).code, 0)
  await pc.cli('up', '--no-wait', '--json')
  const aboutLabs = async () => {
    const [{ warnings, said }] = await pc.looks('a lab failed', true)
    const message = warnings.find(({ code }) => code === 'lab_stays_off')?.message
    assert.ok(message, said)
    return message
  }
  assert.match(await aboutLabs(), /^Kovo could not bring back the lab of \S+zoo, which stays off/)
  Object.assign(pc.world, { on: false, engine: false })
  assert.equal(await aboutLabs(), "Kovo could not check which labs run: Kovo's WSL distro is off.")
})

test(
  'status makes the way to Docker in the VM again that a sleep of the computer ended, unless a command starts the VM',
  onLinux,
  async t => {
    const pc = await computer(t, SYSTEMS.Linux.make)
    const { runner } = pc.world
    let hasWay = false
    pc.world.runner = async (cmd, args, options) => {
      if (cmd === 'sh' && args.includes('-L')) hasWay = true
      const isClient = args.some(arg => arg.endsWith('docker')) && args.includes('info')
      if (isClient && !hasWay) return { code: 1, stdout: '', stderr: 'no way' }
      return runner(cmd, args, options)
    }
    const endTurn = await takeTurn(join(pc.home, 'run', 'vm-start.lock'), delay, () => {})
    const during = await pc.cli('status', '--url', URL_OF_KOVO, '--json')
    endTurn()
    assert.deepEqual(
      [hasWay, during.envelope.data.composeError],
      [false, `${VM} is on, and its Docker does not answer.`],
    )
    const after = await pc.cli('status', '--url', URL_OF_KOVO, '--json')
    assert.deepEqual([hasWay, after.envelope.data.composeError], [true, null], after.said)
    assert.deepEqual(pc.world.did, [])
  },
)

test('what starts Docker does not take the context of a command that only looks', () => {
  const ctx = onlyLooking(/** @type {any} */ ({ platform: 'win32', homedir: '/nowhere', env: {} }))
  assert.throws(() => runtimeFor(ctx, false), /only looks starts no Docker/)
})
