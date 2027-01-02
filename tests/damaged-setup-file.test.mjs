/**
 * Only setup reports that its file is damaged. On macOS and Windows, `kovo up`, `kovo login` and `kovo logs` work without it, also with a
 * lab of which only the lab's own record names the app folder.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'

const damage = pc => writeFileSync(join(pc.home, 'setup-state.json'), '{')

for (const [command, ...flags] of [['up', '--no-wait'], ['login'], ['logs']])
  for (const system of ['macOS', 'Windows'])
    test(`${system}: with a damaged setup file, kovo ${command} starts Kovo and names the folder of a lab from its record`, async t => {
      const pc = await labComputer(t, SYSTEMS[system].make)
      await pc.offByRestart()
      rmSync(join(pc.home, 'labs', `${pc.deskProject}.folder`))
      damage(pc)
      const { said } = await pc.cli(command, ...flags)
      assert.doesNotMatch(said, /setup-state\.json/)
      assert.ok(pc.world.did.includes('its Docker started'), said)
      assert.ok(said.includes(`Docker started the lab of ${pc.desk} together with itself`), said)
      const setup = await pc.cli('setup', '--json')
      assert.match(setup.said, /setup-state\.json is not valid JSON/)
    })

for (const command of ['up', 'login', 'logs'])
  test(`with a damaged setup file, kovo ${command} says that the user's Docker, which Kovo runs in, does not answer`, async t => {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    const host = `unix://${join(pc.homedir, 'users.sock')}`
    recordStartedStack(pc.home, { fingerprint: null, engine: 'DOCKER_HOST', host })
    const { runner } = pc.world
    pc.world.runner = async (cmd, args, options) =>
      args.includes(host)
        ? { code: 1, stdout: '', stderr: 'no engine' }
        : runner(cmd, args, options)
    damage(pc)
    const { said } = await pc.cli(command)
    assert.doesNotMatch(said, /setup-state\.json/)
    assert.match(said, /does not answer/)
  })
