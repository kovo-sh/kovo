// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * The machine of Kovo's Docker and that Docker are two things: the machine can be on while Docker in it is off, and a Docker that gives no
 * answer can still run. Kovo asks about a lab behind a link before each start of its Docker, whatever state the machine is in, and stops
 * what that Docker then started with it. A lab that has run all the time is left alone.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { recordStartedStack } from '../packages/cli/src/stack-fingerprint.mjs'
import { put, SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { native } from './helpers/native-computer.mjs'

const linux = { skip: SYSTEMS.Linux.skip }
const COMMANDS = {
  'kovo up': ['up', '--no-wait', '--json'],
  'kovo setup': ['setup', '--json'],
  'kovo down': ['down', '--json'],
}
const RAN = /Docker started the lab of \S+desk together with itself/

for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  for (const [name, command] of Object.entries(COMMANDS))
    test(
      `${system}: the machine is on and its Docker is off: ${name} asks about a lab behind a link, and starts no Docker`,
      { skip },
      async t => {
        const pc = await labComputer(t, make)
        await pc.engineOff()
        pc.link()
        // The jobs of setup run in this process, on the same computer.
        pc.world.setup = {
          spawnJob: (ctx, deps) => async (home, job, task, startedAt) => {
            await runJobTask(ctx, home, job, task, deps, startedAt)
            return process.pid
          },
        }
        const { envelope, said } = await pc.cli(...command)
        assert.equal(envelope.status, 'needs_human', said)
        assert.ok(said.includes(`${pc.desk} is a link to ${pc.other}`), said)
        assert.deepEqual([pc.world.on, pc.world.engine], [true, false])
        for (const what of ['its Docker started', 'the machine stopped', 'Kovo started'])
          assert.ok(!pc.world.did.includes(what), what)
      },
    )

test('Windows: a typed boot of another lab asks too while the distro is on and its Docker is off', async t => {
  const pc = await labComputer(t, SYSTEMS.Windows.make)
  await pc.engineOff()
  pc.link()
  const { envelope, said } = await pc.cli('lab', 'boot', '--repo', pc.shop, '--json')
  assert.equal(envelope.status, 'needs_human', said)
  assert.deepEqual([pc.world.engine, pc.world.did], [false, []])
})

for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  test(
    `${system}: the machine is on and its Docker is off: what that Docker started with itself in a plain folder stops, and the user reads it`,
    { skip },
    async t => {
      const pc = await labComputer(t, make)
      await pc.engineOff()
      const { envelope, said } = await pc.cli(...COMMANDS['kovo up'])
      assert.equal(envelope.status, 'ok', said)
      assert.ok(pc.world.did.includes('its Docker started'), said)
      assert.match(said, RAN)
      assert.equal(pc.labs.runs(pc.deskProject), false)
    },
  )

/** `desk` has run all the time: Kovo has nothing to say of Docker, and stops nothing. */
async function runsOn(pc) {
  const { envelope, said } = await pc.cli(...COMMANDS['kovo up'])
  assert.equal(envelope.status, 'ok', said)
  assert.doesNotMatch(said, RAN)
  assert.equal(pc.labs.runs(pc.deskProject), true)
  assert.ok(!pc.world.did.includes('the lab of desk stopped'))
}

test('both are on, and Colima does not say so: a lab that runs goes on', async t => {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStartedStack(pc.home, { fingerprint: null, engine: 'Kovo Colima profile', host: null })
  pc.world.noColima = true
  await runsOn(pc)
})

test(
  "Kovo's own Docker on Linux runs and gives no answer for a moment: a lab that runs goes on",
  linux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.mute = true
    await runsOn(pc)
  },
)

test(
  "Kovo's own Docker on Linux still stops, for a command that was interrupted: Kovo asks before it starts it again",
  linux,
  async t => {
    const pc = await labComputer(t, native)
    pc.world.stopping = true
    pc.link()
    const { envelope, said } = await pc.cli(...COMMANDS['kovo up'])
    assert.equal(envelope.status, 'needs_human', said)
    assert.ok(said.includes(`${pc.desk} is a link to ${pc.other}`), said)
    assert.ok(!pc.world.did.includes('the machine started'))
    assert.ok(!existsSync(join(pc.home, 'labs', 'docker-started')))
  },
)

test(
  "Kovo's own Docker on Linux runs where Kovo does not look for it any more: Kovo asks before it ends it and starts it again",
  linux,
  async t => {
    const pc = await labComputer(t, native)
    const { pidfile, engineDir } = linuxPaths(pc.homedir, {})
    put(pidfile, '77\n')
    put(engineDir, '/run/user/before\n')
    pc.world.mute = true
    pc.link()
    const { envelope, said } = await pc.cli(...COMMANDS['kovo up'])
    assert.equal(envelope.status, 'needs_human', said)
    assert.ok(said.includes(`${pc.desk} is a link to ${pc.other}`), said)
    assert.ok(!pc.world.calls.some(call => call.startsWith('kill ')))
  },
)
