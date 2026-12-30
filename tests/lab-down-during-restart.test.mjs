// `kovo down` stops a lab for good, also while Kovo's Docker still starts that lab again, and also when one of its containers
// could not start. The stop is the one of `kovo down` and the script is the engine's own; only the docker program is a fake.
// The same for a change of app, `kovo lab down` and an uninstall, and for Kovo's own VM: there the guest's scripts run in a temp
// folder, and ssh is a shell.
// A container that Docker takes long to launch: Kovo waits without a limit, on a clock that runs a thousand times too fast.
// Every step waits for the one before it, by the locks of the scripts and never by a time, so a busy computer changes nothing.
// Each case has a home of its own, and mostly waits for its processes: the cases run beside each other.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import { labDown, labDownAll } from '../packages/cli/src/lab-down.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { PROJECT_LABEL } from '../packages/cli/src/lab-network.mjs'
import {
  restLab,
  stopAndKeepLabs,
  stopLab,
  stopRunningLabs,
} from '../packages/cli/src/lab-stop.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { stopLeftLabs } from '../packages/cli/src/setup-app.mjs'
import { loadSetupState } from '../packages/cli/src/setup-state.mjs'
import {
  DONE,
  engine,
  fastClock,
  FORCE,
  LAB,
  LAUNCH,
  launching,
  onLinux,
  slowLine,
  vmEngine,
} from './helpers/lab-start-engine.mjs'
import { startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

describe('a stop while Docker starts the labs again', { concurrency: true }, () => {
  test(
    'control: a lab that kovo down stopped stays stopped over the next stop and start of Docker',
    onLinux,
    async t => {
      const pc = engine(t)
      await pc.script('start')
      assert.deepEqual(pc.running(), ['a', 'b', 'c'])
      assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
      await pc.script('stop')
      await pc.script('start')
      assert.deepEqual(pc.running(), [])
    },
  )

  test('a container that could not start does not come back after kovo down', onLinux, async t => {
    const pc = engine(t)
    pc.set('broken-b')
    await pc.script('start')
    assert.deepEqual(pc.running(), ['a', 'c'])
    assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
    pc.clear('broken-b')
    await pc.script('stop')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
  })

  test(
    'kovo down while Docker still starts the lab: nothing of it runs afterwards',
    onLinux,
    async t => {
      const pc = engine(t)
      pc.set('slow-b')
      const start = pc.script('start')
      await pc.waits()
      const down = pc.down()
      await pc.stopQueues()
      pc.clear('slow-b')
      assert.equal((await down).labs[0]?.stop.kind, 'stopped')
      await start
      assert.deepEqual(pc.running(), [])
    },
  )

  /** `stop` comes while b is starting. When it is done, the start goes on to its end, and Docker stops and starts once more. */
  async function duringStart(pc, stop) {
    pc.set('slow-b')
    const start = pc.script('start')
    await pc.waits()
    const stopping = stop()
    await pc.stopQueues()
    pc.clear('slow-b')
    const answer = await stopping
    assert.deepEqual(pc.running(), [], 'it runs no more when Kovo says so')
    await start
    await pc.script('stop')
    await pc.script('start')
    assert.deepEqual(pc.running(), [])
    return answer
  }

  test(
    'a change of app during the start stops the lab of the app before, for good',
    onLinux,
    async t => {
      const path = join(tmpdir(), 'shop')
      const pc = engine(t, { lab: labProjectName(path) })
      const said = []
      const deps = { restLab, labEngine: () => pc.port }
      const state = { ...loadSetupState(pc.home, pc.ctx.now()), leftLabs: [path] }
      const next = await duringStart(pc, () =>
        stopLeftLabs(pc.ctx, pc.home, state, deps, text => said.push(text)),
      )
      assert.deepEqual(next.leftLabs ?? [], [])
      assert.deepEqual(said, [`The lab of ${path} is stopped, and its data was kept.`])
    },
  )

  test(
    'an uninstall that keeps the labs, during the start, stops them for good',
    onLinux,
    async t => {
      const pc = engine(t)
      const docker = async args =>
        args[0] === 'volume' ? { code: 0, stdout: '', stderr: '' } : pc.port.docker(args)
      const kept = await duringStart(pc, () =>
        stopAndKeepLabs(pc.ctx, { ...pc.port, docker }, pc.home, () => true),
      )
      assert.deepEqual(kept.labs, [{ project: LAB, repo: null, stop: { kind: 'stopped' } }])
    },
  )

  for (const [what, remove] of [
    ['kovo lab down', (engine, home) => labDown(engine, home, LAB, 'keep')],
    ['an uninstall with --purge', async (engine, home) => (await labDownAll(engine, home))[0]],
  ])
    test(
      `${what} during the start removes the lab once no container of it is starting`,
      onLinux,
      async t => {
        const pc = engine(t)
        const removing = []
        const docker = async args => {
          const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
          if (args[0] === 'rm') {
            removing.push(pc.running(), pc.toStart())
            pc.save(pc.containers().filter(c => !args.includes(c.id)))
          }
          if (args[0] === 'ps' && args[1] !== '-aq') return pc.port.docker(args)
          // The lab has only containers: no network, volume, port relay or builder.
          const ofLab = args[0] === 'ps' && args.at(-1) === `label=${PROJECT_LABEL}=${LAB}`
          return ok(
            ofLab
              ? pc
                  .containers()
                  .map(c => c.id)
                  .join('\n')
              : '',
          )
        }
        const result = await duringStart(pc, () =>
          remove({ ...pc.port, docker, kovoProject: 'kovo' }, pc.home),
        )
        assert.deepEqual(result, { kind: 'down', project: LAB, removed: ['3 container(s)'] })
        assert.deepEqual(removing, [['a', 'b'], []])
      },
    )

  test(
    'kovo down finds a lab of which nothing runs yet, and the start goes on with a lab that nobody stopped',
    onLinux,
    async t => {
      const other = 'kovo-lab-blog-3c4d'
      const pc = engine(t, { others: { x: other, y: other } })
      pc.set('slow-a')
      const start = pc.script('start')
      await pc.waits()
      const stop = stopLab(pc.ctx, pc.port, pc.home, LAB)
      pc.set('slow-x')
      await pc.stopQueues()
      pc.clear('slow-a')
      assert.deepEqual(await stop, { kind: 'stopped' })
      assert.deepEqual(pc.toStart(), ['x', 'y'])
      pc.clear('slow-x')
      await start
      assert.deepEqual(pc.running(), ['x', 'y'], 'the other lab is whole')

      const none = engine(t)
      for (const id of ['a', 'b', 'c']) none.set(`broken-${id}`)
      await none.script('start')
      assert.deepEqual(
        (await none.down()).labs.map(({ name, stop }) => [name, stop.kind]),
        [[LAB, 'stopped']],
      )
      assert.deepEqual(none.toStart(), [])
    },
  )

  test(
    'a lab that Kovo cannot take off the list is not reported as stopped, but what runs of it stops',
    onLinux,
    async t => {
      const pc = engine(t)
      pc.set('broken-b')
      await pc.script('start')
      const runner = async () => ({ code: 1, stdout: '', stderr: 'No space left on device\n' })
      const sandbox = { ...pc.port.sandbox, runner }
      // KOVO_HOME can be another folder than the one with the engine's files.
      const stop = await stopLab(pc.ctx, { ...pc.port, sandbox }, join(pc.dir, 'elsewhere'), LAB)
      assert.deepEqual(stop, {
        kind: 'failed',
        reason: "Kovo's Docker may start it again: No space left on device",
      })
      assert.deepEqual([pc.running(), pc.toStart()], [[], ['b']])
    },
  )

  test(
    'an engine that does not say where its files are stops no lab: Kovo never guesses the usual folder',
    onLinux,
    async t => {
      const pc = engine(t)
      const { sandbox: _none, ...port } = pc.port
      for (const end of [
        () => stopLab(pc.ctx, port, pc.home, LAB),
        () => stopRunningLabs(pc.ctx, port, pc.home, true),
        () => labDown(port, pc.home, LAB, 'keep'),
      ])
        await assert.rejects(end(), TypeError, String(end))
      assert.deepEqual(pc.toStart(), ['a', 'b', 'c'])
      assert.equal(pc.containers().length, 3)
    },
  )

  test(
    'in the VM: kovo down while the guest still starts the lab, and nothing of it runs afterwards',
    onLinux,
    async t => {
      const pc = vmEngine(t)
      pc.set('slow-b')
      assert.equal((await pc.connect()).code, 0)
      await pc.waits()
      const down = pc.down()
      await pc.stopQueues()
      pc.clear('slow-b')
      assert.equal((await down).labs[0]?.stop.kind, 'stopped')
      assert.deepEqual([pc.running(), pc.toStart()], [[], []])
      // The stop waits for the end of the start.
      await pc.script('stop')
      await pc.script('start')
      assert.deepEqual(pc.running(), [])
    },
  )

  test(
    'in the VM: a container that could not start does not come back after kovo down',
    onLinux,
    async t => {
      const pc = vmEngine(t)
      pc.set('broken-b')
      await pc.connect()
      await pc.until(() => pc.toStart().join() === 'b')
      await pc.startEnds()
      assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
      pc.clear('broken-b')
      await pc.script('stop')
      await pc.script('start')
      assert.deepEqual(pc.running(), [])
    },
  )

  test(
    'in the VM: a guest that cannot be asked is a failure, and a VM that does not run is not asked',
    onLinux,
    async t => {
      const pc = vmEngine(t)
      pc.world.answers = false
      assert.deepEqual(await pc.down(), { kind: 'failed', reason: 'Connection refused' })
      rmSync(vmPaths(pc.dir).pidfile)
      assert.deepEqual(await pc.down(), { kind: 'done', labs: [] })
    },
  )

  test(
    'a launch of ten minutes that ends: kovo down waits for it, says so, and nothing comes back',
    onLinux,
    async t => {
      const { pc, time, ended, stop } = await launching(t)
      time.at(10, async () => {
        await pc.stopQueues()
        pc.clear('slow-b')
      })
      assert.deepEqual(await stop(), { kind: 'stopped' })
      assert.ok(time.minutes() >= 10)
      assert.deepEqual(time.said, [LAUNCH, slowLine(FORCE), DONE])
      await ended
      assert.deepEqual([pc.running(), pc.toStart()], [[], []])
    },
  )

  test(
    'a launch that never ends: Kovo waits on and names the command, and once that has ended it goes on',
    onLinux,
    async t => {
      const { pc, time, start, stop } = await launching(t)
      let still = null
      time.at(180, () => {
        still = pc.toStart()
        // What the command does to the start script and the docker program under it. Neither gives the turn back.
        process.kill(-start.child.pid, 'SIGKILL')
      })
      assert.deepEqual(await stop(), { kind: 'stopped' })
      assert.ok(time.minutes() >= 180)
      assert.deepEqual(still, ['b', 'c'], 'the lab is whole on the list as long as Kovo waits')
      assert.deepEqual(time.said, [LAUNCH, slowLine(FORCE), DONE])
      assert.deepEqual([pc.running(), pc.toStart()], [[], []])
      pc.clear('slow-b')
      await pc.script('start')
      assert.deepEqual(pc.running(), [])
    },
  )

  test('what a start that has gone left does not make the next stop wait', onLinux, async t => {
    const { pc, time, start, ended, stop } = await launching(t)
    process.kill(-start.child.pid, 'SIGKILL')
    await ended
    assert.deepEqual(await stop(), { kind: 'stopped' })
    assert.deepEqual([time.said, pc.toStart()], [[], []])
  })

  test(
    'what a start that has gone left is never told as a launch that takes long, however long the turn takes to come',
    onLinux,
    async t => {
      const { pc, time, start, ended, stop } = await launching(t)
      process.kill(-start.child.pid, 'SIGKILL')
      await ended
      // Another stop has the turn meanwhile.
      pc.set('held')
      const turn = `${pc.p.labsToStart}.turn`
      const wait = `: >${pc.dir}/has-turn; while [ -e ${pc.dir}/held ] && ${THE_TEST_RUNS}; do sleep 0.02; done`
      const other = pc.exec('flock', [turn, 'sh', '-c', wait])
      await pc.until(() => existsSync(join(pc.dir, 'has-turn')))
      time.at(10, () => pc.clear('held'))
      assert.deepEqual(await stop(), { kind: 'stopped' })
      await other
      assert.ok(time.minutes() >= 10)
      assert.deepEqual([time.said, pc.toStart()], [[], []])
    },
  )

  /**
   * ssh as a program of its own, which lives on when Kovo is killed: its guest is the temp folder. The command arrives as it is: the
   * `echo` of some shells (dash) makes another character of a `\0` in it.
   */
  const sshTo = guest => `#!/bin/sh
for command; do :; done
sh -c "$(printf '%s\\n' "$command" | sed 's#/var/lib/kovo#${guest}#g')"
`

  for (const where of ["Kovo's Docker", "Kovo's VM"])
    test(
      `a stop in ${where} whose Kovo is killed while it waits changes nothing: the lab stays on the list, and starts`,
      onLinux,
      async t => {
        const pc = where === "Kovo's VM" ? vmEngine(t) : engine(t)
        pc.set('slow-b')
        const starting = pc.guest === undefined ? pc.script('start') : pc.connect()
        await pc.waits()
        const programs = join(pc.dir, 'programs')
        mkdirSync(programs)
        writeFileSync(join(programs, 'ssh'), sshTo(pc.guest), { mode: 0o755 })
        const source = name =>
          JSON.stringify(new URL(`../packages/cli/src/${name}.mjs`, import.meta.url))
        const script = `const { takeOffStartList } = await import(${source('lab-start-list')})
const { createContext } = await import(${source('util')})
const { spawnSync } = await import('node:child_process')
const [dir, docker, lab] = process.argv.slice(1)
const engine = { docker: async args => {
  const { status, stdout, stderr } = spawnSync(docker, args, { encoding: 'utf8' })
  return { code: status, stdout, stderr }
}, sandbox: createContext({ homedir: dir, sleep: ms => new Promise(done => setTimeout(done, ms / 50)) }) }
await takeOffStartList(engine, lab)`
        const args = ['--input-type=module', '-e', script, pc.dir, pc.p.docker, LAB]
        const kovo = startForTest(t, process.execPath, args, {
          cwd: pc.dir,
          env: { ...pc.env, PATH: `${programs}:${pc.env.PATH}` },
        })
        await pc.until(() => kovo.output().includes('waiting for'))
        assert.match(kovo.output(), /waiting for Kovo's Docker to start the container/)
        // Only Kovo itself: the shell that waits for the turn outlives it, and so does ssh.
        const gone = new Promise(resolve => kovo.child.once('exit', resolve))
        kovo.child.kill('SIGKILL')
        await gone
        assert.deepEqual(pc.toStart(), ['b', 'c'])
        pc.clear('slow-b')
        await starting
        await pc.startEnds()
        assert.deepEqual(pc.running(), ['a', 'b', 'c'])
      },
    )

  test(
    'in the VM: a slow launch is waited for, and a guest that is silent meanwhile is named',
    onLinux,
    async t => {
      const time = fastClock()
      const pc = vmEngine(t, time.clock)
      pc.set('slow-b')
      await pc.connect()
      await pc.waits()
      time.at(5, () => (pc.world.answers = false))
      time.at(8, () => (pc.world.answers = true))
      time.at(10, async () => {
        await pc.stopQueues()
        pc.clear('slow-b')
      })
      assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
      const slow = slowLine(`kill -KILL ${pc.world.pid}`)
      const silent = slow.replace(
        'one container at a time',
        'one container at a time, but it does not answer',
      )
      assert.deepEqual(time.said, [LAUNCH, slow, silent, slow, DONE])
      assert.deepEqual([pc.running(), pc.toStart()], [[], []])
    },
  )

  test(
    'in the VM: a connection that is lost is a failure with that reason, and no slow launch',
    onLinux,
    async t => {
      const time = fastClock()
      const pc = vmEngine(t, time.clock)
      pc.set('slow-b')
      await pc.connect()
      await pc.waits()
      pc.world.drops = true
      const { labs } = await pc.down()
      assert.deepEqual(labs[0]?.stop, {
        kind: 'failed',
        reason:
          "Kovo's Docker may start it again: Kovo lost the connection to its VM: client_loop: send disconnect: Broken pipe",
      })
      assert.deepEqual([time.said, pc.toStart()], [[], ['b', 'c']])
      pc.clear('slow-b')
      await pc.startEnds()
    },
  )
})
