/**
 * `kovo setup --reset` moves Kovo from its own machine to a Docker of the user's that answers. A container of the user's in that machine
 * goes on, as with `kovo down`: Kovo and its labs stop there, the machine stays on, and the answer names what keeps it on.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { labWallScript } from '../packages/cli/src/runtime/lab-wall.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { PROJECT, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { NONE } from './helpers/lab-docker.mjs'
import { withDesktop } from './helpers/two-dockers.mjs'

/** A Windows computer where Kovo ran in its own distro, and where a Docker of the user's answers. */
async function windowsWithDocker(t) {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  recordStartedStack(pc.home, { fingerprint: null, engine: 'wsl-kovo', host: null })
  pc.world.system = { containers: new Map(), did: [] }
  return pc
}

const reset = pc => pc.cli('setup', '--reset', '--json')
const STAYS_ON =
  /still runs and uses memory, because something that is not Kovo's runs in it: my-registry\./

for (const [system, make] of Object.entries({ macOS: withDesktop, Windows: windowsWithDocker })) {
  for (const isDown of [false, true])
    test(`${system}: a reset${isDown ? ' after kovo down' : ''} leaves the machine on for a container of the user's, and names it`, async t => {
      const pc = await make(t)
      const { world, labs } = pc
      world.containers.set('my-registry', { [PROJECT]: 'mine' })
      if (isDown) assert.equal((await pc.cli('down')).code, 0)
      const { said } = await reset(pc)
      assert.equal(world.on, true, said)
      assert.deepEqual([...world.containers.keys()], ['my-registry'], said)
      assert.ok(!world.did.includes('the machine stopped'), world.did.join('\n'))
      assert.match(said, STAYS_ON)
      assert.match(said, /stay there with their data/)
      for (const project of [pc.deskProject, pc.shopProject])
        assert.deepEqual([labs.runs(project), labs.policies(project)], [false, NONE])
    })

  test(`${system}: a reset stops the machine when only Kovo's own containers run in it`, async t => {
    const pc = await make(t)
    pc.world.containers.set('worker-1', { 'dev.kovo.run': 'r-1', 'kovo.owner_pid': '7' })
    const { said } = await reset(pc)
    assert.equal(pc.world.on, false, said)
    assert.doesNotMatch(said, /still runs and uses memory/)
  })

  test(`${system}: a reset leaves a machine off that was off`, async t => {
    const pc = await make(t)
    await pc.offByRestart()
    // Docker starts it together with itself, when Kovo starts the machine to look at its labs.
    pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
    const { said } = await reset(pc)
    assert.equal(pc.world.on, false, said)
  })

  test(`${system}: Docker in the machine does not say what runs in it: nothing stops, and nothing is reset`, async t => {
    const pc = await make(t)
    pc.world.silent = true
    const { said, envelope } = await reset(pc)
    assert.equal(envelope.status, 'error', said)
    assert.equal(pc.world.on, true)
    assert.equal(loadSetupState(pc.home, 0).steps.start.status, 'done')
  })
}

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
}

for (const [system, make] of Object.entries({ macOS: withDesktop, Windows: windowsWithDocker }))
  for (const [what, [breakIt, why]] of Object.entries(BROKEN[system]))
    test(`${system}: ${what}: the machine stays on with the container of the user's, and the answer says why`, async t => {
      const pc = await make(t)
      pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
      breaks(t, pc, breakIt(pc))
      const { said, envelope } = await reset(pc)
      assert.equal(envelope.status, 'error', said)
      assert.equal(pc.world.on, true, said)
      assert.ok(pc.world.containers.has('my-registry'), said)
      assert.ok(pc.world.containers.has('kovo-kovo-1'), said)
      assert.ok(!pc.world.did.includes('the machine stopped'), pc.world.did.join('\n'))
      assert.match(said, /which stays on, and nothing was reset/)
      assert.match(said.replaceAll('\\n', '\n'), why)
      assert.match(said, /restart this computer/)
    })

test("Windows: wsl does not list the distros that run: a container of the user's still keeps the machine on", async t => {
  const pc = await windowsWithDocker(t)
  pc.world.containers.set('my-registry', { [PROJECT]: 'mine' })
  pc.world.lists = { code: -1, stdout: '', stderr: 'spawn wsl EAGAIN' }
  const { said } = await reset(pc)
  assert.equal(pc.world.on, true, said)
  assert.deepEqual([...pc.world.containers.keys()], ['my-registry'], said)
  assert.match(said, STAYS_ON)
})
