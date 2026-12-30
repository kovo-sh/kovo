/**
 * `kovo setup --reset` moves Kovo from its own machine to a Docker of the user's that answers. A container of the user's in that machine
 * goes on, as with `kovo down`: Kovo and its labs stop there, the machine stays on, and the answer names what keeps it on.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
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
