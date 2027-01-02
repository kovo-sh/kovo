// @linux-only: the real script that starts the labs runs on Linux only
// After an update of the CLI and a restart, the script that the older Kovo installed starts the labs. `kovo down` says what it waits
// for, since when, and how to end that by force, just as for a start of its own, and the lab does not come back.
// The scripts are those of the history and run for real; the docker program is a fake, and the clock runs fast. Each case has a home
// of its own: they run beside each other.
import assert from 'node:assert/strict'
import * as fsp from 'node:fs/promises'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import { labsScript } from '../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import { writeLabsScript } from '../packages/cli/src/runtime/linux-engine-stop.mjs'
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
import {
  startWithLock,
  startWithoutLock,
  startWithoutNote,
  startWithoutTurn,
} from './helpers/older-lab-scripts.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const OLDER = {
  'has no turn': startWithoutTurn,
  'has the turn and notes nothing': startWithoutNote,
  'notes the container without a lock': startWithoutLock,
  'notes the container with a lock': startWithLock,
}
/**
 * A start without the turn, or without the queue for it, can go on with the lab's next container, c, before Kovo gets on: a line
 * about that may come too.
 */
const aboutB = said => said.filter(line => !line.includes(`${LAB}-c-1`))

describe('a stop while an older Kovo starts the labs again', { concurrency: true }, () => {
  for (const [what, installed] of Object.entries(OLDER)) {
    test(
      `the start of an older Kovo that ${what} works for ten minutes: kovo down says so, and nothing comes back`,
      onLinux,
      async t => {
        const { pc, time, ended, stop } = await launching(t, { installed })
        time.at(10, async () => {
          if (installed !== startWithoutTurn) await pc.stopQueues()
          pc.clear('slow-b')
        })
        assert.deepEqual(await stop(), { kind: 'stopped' })
        assert.ok(time.minutes() >= 10)
        assert.deepEqual(aboutB(time.said), [LAUNCH, slowLine(FORCE), DONE])
        assert.deepEqual([pc.running(), pc.toStart()], [[], []])
        await ended
        assert.deepEqual([pc.running(), pc.toStart()], [[], []])
      },
    )

    test(
      `the start of an older Kovo that ${what} hangs: Kovo waits on, and the command that it names ends the wait`,
      onLinux,
      async t => {
        const { pc, time, start, stop } = await launching(t, { installed })
        let still = null
        time.at(60, () => {
          still = [pc.toStart(), [...time.said]]
          // What the command does to the start script and the docker program under it.
          process.kill(-start.child.pid, 'SIGKILL')
        })
        assert.deepEqual(await stop(), { kind: 'stopped' })
        assert.ok(time.minutes() >= 60)
        assert.deepEqual(still, [
          ['b', 'c'],
          [LAUNCH, slowLine(FORCE)],
        ])
        assert.deepEqual(time.said, [LAUNCH, slowLine(FORCE), DONE])
        assert.deepEqual([pc.running(), pc.toStart()], [[], []])
      },
    )
  }

  test(
    "in the VM: the start that an older Kovo began goes on after the update, and Kovo's words are the same",
    onLinux,
    async t => {
      const time = fastClock()
      const pc = vmEngine(t, time.clock)
      const [script, labsToStart] = ['kovo-labs', 'labs-to-start'].map(name => join(pc.guest, name))
      const older = startWithoutLock({
        docker: 'docker',
        labsToStart,
        stopTimes: join(pc.guest, 'times'),
      })
      writeFileSync(script, older, { mode: 0o755 })
      pc.set('slow-b')
      const start = pc.script('resume')
      await pc.waits()
      time.at(10, async () => {
        await pc.stopQueues()
        pc.clear('slow-b')
      })
      assert.equal((await pc.down()).labs[0]?.stop.kind, 'stopped')
      assert.deepEqual(aboutB(time.said), [LAUNCH, slowLine(`kill -KILL ${pc.world.pid}`), DONE])
      await start
      assert.deepEqual([pc.running(), pc.toStart()], [[], []])
    },
  )

  test(
    'the script of an older Kovo that is replaced while it runs goes on with its own text to its end',
    onLinux,
    async t => {
      const pc = engine(t, { installed: startWithoutNote })
      mkdirSync(pc.p.run, { recursive: true })
      pc.set('slow-b')
      // Bash reads the file on after each command. Another sh can have read it whole by now.
      const args = [pc.p.labsScript, 'start']
      const start = startForTest(t, 'bash', args, { cwd: pc.dir, env: pc.env })
      const ended = new Promise(resolve => start.child.once('close', resolve))
      await pc.waits()
      await writeLabsScript({ fs: fsp, homedir: pc.dir })
      pc.clear('slow-b')
      assert.equal(await ended, 0)
      assert.equal(start.output(), '')
      assert.deepEqual(pc.running(), ['a', 'b', 'c'])
      assert.equal(readFileSync(pc.p.labsScript, 'utf8'), labsScript(pc.p))
    },
  )
})
