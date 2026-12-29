// A process that is just starting a program has not ended. Linux shows an empty command line for it at that moment, and every
// place in the CLI that asks "is this still Kovo's process?" must not take that for an end: Kovo would leave its engine running
// without a pidfile, call a sandbox gone that still runs, or start a second keeper in WSL.
// Real processes and the real /proc, over temp homes: no Docker, VM or WSL. A process that starts itself again and again is in
// that moment at many of the looks.
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { COMMAND_LINE, linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { nodeVmNet, vmPaths, vmStatus } from '../packages/cli/src/runtime/linux-vm.mjs'
import { keeperState } from '../packages/cli/src/runtime/wsl-guest.mjs'
import { sandboxLeft } from '../packages/cli/src/sandbox-left.mjs'
import { stopNativeDaemon } from '../packages/cli/src/setup-runtime.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/cli-one-command-line-reader.mts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const LOOKS = 1500
const onLinux = { skip: process.platform === 'linux' ? false : 'only Linux has /proc' }
const WSL_MOUNTS = '100 90 0:30 /init /init ro,relatime - rootfs rootfs ro\n'

function tempHome(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-starting-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
  chmodSync(file, 0o755)
}

const state = (engine, runtime) => {
  const start = initialSetupState(0)
  const done = { status: 'done', details: { engine } }
  return { ...start, runtime, steps: { ...start.steps, runtime: done } }
}

/** What a place needs: the pidfile of its process. */
const named = (pidfile, pid) => put(pidfile, `${pid}\n`)

/**
 * Each place: `loop` writes a program of Kovo's that starts itself again without end, and says how to run it. `look` tells whether
 * the place takes process `pid` for Kovo's own, still running one.
 */
const PLACES = {
  'setup stops the engine that it leaves': {
    loop(homedir) {
      const { dockerdRootless } = linuxPaths(homedir)
      put(dockerdRootless, '#!/bin/sh\nexec "$0"\n')
      return [dockerdRootless, []]
    },
    async look(homedir, pid) {
      const { pidfile } = linuxPaths(homedir)
      named(pidfile, pid)
      const signals = []
      const runner = async (cmd, args) => {
        signals.push([cmd, ...args].join(' '))
        return { code: 0, stdout: '', stderr: '' }
      }
      // Kovo waits only for a process that it still finds after the signal.
      const waits = new Error('Kovo waits')
      const sleep = async () => Promise.reject(waits)
      const stopped = stopNativeDaemon({ homedir, env: {}, runner, sleep, err: () => {} })
      const waited = await stopped.then(
        () => false,
        error => assert.match(error.message, /Kovo waits/) ?? true,
      )
      assert.equal(existsSync(pidfile), waited)
      assert.deepEqual(signals, waited ? [`kill -TERM ${pid}`] : [])
      return waited
    },
  },
  "setup looks for what is left of Kovo's Docker": {
    loop(homedir) {
      const { dockerdRootless } = linuxPaths(homedir)
      put(dockerdRootless, '#!/bin/sh\nexec "$0"\n')
      return [dockerdRootless, []]
    },
    async look(homedir, pid) {
      named(linuxPaths(homedir).pidfile, pid)
      const saved = state('kovo-rootless-docker', { setting: 'native', engine: 'native' })
      const left = await sandboxLeft({ homedir, platform: 'linux' }, join(homedir, '.kovo'), saved)
      assert.ok(left.kind === 'gone' || /still runs/.test(left.reason), JSON.stringify(left))
      return left.kind === 'kept'
    },
  },
  "setup looks for what is left of Kovo's VM": {
    loop(homedir) {
      const program = join(homedir, 'qemu')
      put(program, '#!/bin/sh\nexec "$0" "$@"\n')
      return [program, ['-drive', `file=${vmPaths(homedir).disk}`]]
    },
    async look(homedir, pid) {
      named(vmPaths(homedir).pidfile, pid)
      const saved = state('kovo-vm', { setting: 'vm', engine: 'vm' })
      const left = await sandboxLeft({ homedir, platform: 'linux' }, join(homedir, '.kovo'), saved)
      assert.ok(left.kind === 'gone' || /still runs/.test(left.reason), JSON.stringify(left))
      return left.kind === 'kept'
    },
  },
  'the VM says how it is': {
    loop(homedir) {
      const program = join(homedir, 'qemu')
      const { disk } = vmPaths(homedir)
      put(disk)
      put(program, '#!/bin/sh\nexec "$0" "$@"\n')
      return [program, ['-drive', `file=${disk}`]]
    },
    async look(homedir, pid) {
      named(vmPaths(homedir).pidfile, pid)
      const { kind } = await vmStatus({ homedir, fs: fsp, net: nodeVmNet(), log: () => {} })
      assert.ok(['stopped', 'degraded'].includes(kind), kind)
      return kind === 'degraded'
    },
  },
  'the keeper of a WSL distro': {
    loop(homedir) {
      const { wslKeeper } = linuxPaths(homedir)
      put(wslKeeper, 'exec sh -f "$0"\n')
      return ['sh', ['-f', wslKeeper]]
    },
    async look(homedir, pid) {
      const fs = {
        ...fsp,
        readFile: async (path, ...rest) =>
          path === '/proc/self/mountinfo' ? WSL_MOUNTS : fsp.readFile(path, ...rest),
        // The real /proc has hundreds of other processes, which play no part.
        readdir: async path => (path === '/proc' ? [String(pid)] : fsp.readdir(path)),
      }
      const found = await keeperState({ homedir, fs, env: {} })
      assert.ok(['runs', 'missing'].includes(found.kind), found.kind)
      return found.kind === 'runs'
    },
  },
}

/** The different answers of a place over many looks. */
async function answers(look, homedir, pid) {
  const said = new Set()
  for (let i = 0; i < LOOKS; i++) said.add(await look(homedir, pid))
  return [...said]
}

const run = (t, cwd, [file, args]) => startForTest(t, file, args, { cwd, env: process.env }).child

for (const [name, { loop, look }] of Object.entries(PLACES))
  describe(name, onLinux, () => {
    test('a process that is just starting a program still runs', async t => {
      const homedir = tempHome(t)
      const child = run(t, homedir, loop(homedir))
      assert.deepEqual(await answers(look, homedir, child.pid), [true])
      assert.equal(child.exitCode, null)
    })

    test('a process that has ended does not run', async t => {
      const homedir = tempHome(t)
      const child = run(t, homedir, loop(homedir))
      const ended = new Promise(done => child.on('close', done))
      child.kill('SIGKILL')
      await ended
      assert.equal(await look(homedir, child.pid), false)
    })

    test("a number that was given to another program is not Kovo's process", async t => {
      const homedir = tempHome(t)
      loop(homedir)
      const other = join(homedir, 'other-program')
      put(other, '#!/bin/sh\nexec "$0"\n')
      const child = run(t, homedir, [other, []])
      assert.deepEqual(await answers(look, homedir, child.pid), [false])
      assert.equal(child.exitCode, null)
    })
  })

/**
 * Kovo's engine as a real background process, and the stop of it. `onSignal` is what a signal does to it, `onWait` what happens
 * while Kovo waits for the nth time. @returns the signals Kovo sent, and how the stop ended
 */
async function stopEngine(t, { onSignal = () => {}, onWait = () => {} }) {
  const homedir = tempHome(t)
  const { dockerdRootless, pidfile } = linuxPaths(homedir)
  put(dockerdRootless, '#!/bin/sh\nwhile :; do sleep 60; done\n')
  const child = run(t, homedir, [dockerdRootless, []])
  // Not `close`: what the engine started can hold its output open longer.
  const ended = new Promise(done => child.on('exit', done))
  const end = () => {
    child.kill('SIGKILL')
    return ended
  }
  t.after(end)
  named(pidfile, child.pid)
  const signals = []
  const runner = async (cmd, [signal, pid]) => {
    assert.deepEqual([cmd, pid], ['kill', String(child.pid)])
    signals.push(signal)
    await onSignal(signal, end)
    return { code: 0, stdout: '', stderr: '' }
  }
  let waits = 0
  const sleep = async () => onWait(++waits, end)
  const said = await stopNativeDaemon({ homedir, env: {}, runner, sleep, err: () => {} }).then(
    () => 'stopped',
    error => error.message,
  )
  return {
    signals,
    waits,
    said,
    runs: child.exitCode === null && child.signalCode === null,
    pidfile,
  }
}

describe('setup stops a background engine and looks whether it has ended', onLinux, () => {
  test('one that needs a moment for its containers gets it, and is not killed', async t => {
    const stop = await stopEngine(t, { onWait: (nth, end) => (nth === 5 ? end() : undefined) })
    assert.deepEqual([stop.said, stop.signals, stop.waits], ['stopped', ['-TERM'], 5])
    assert.equal(stop.runs, false)
    assert.equal(existsSync(stop.pidfile), false)
  })

  test('one that ignores the signal is killed, like everywhere else in Kovo', async t => {
    const onSignal = (signal, end) => (signal === '-KILL' ? end() : undefined)
    const stop = await stopEngine(t, { onSignal })
    assert.deepEqual([stop.said, stop.signals, stop.runs], ['stopped', ['-TERM', '-KILL'], false])
    assert.equal(existsSync(stop.pidfile), false)
  })

  test('one that outlives that too is not called stopped, and Kovo still knows its process', async t => {
    const stop = await stopEngine(t, {})
    assert.match(stop.said, /Kovo could not stop its Docker: .*still running/)
    assert.deepEqual([stop.signals, stop.runs], [['-TERM', '-KILL'], true])
    assert.equal(existsSync(stop.pidfile), true)
  })
})

test(
  'a shell script of Kovo reads the command line of a process that is just starting, and none of one that has ended',
  onLinux,
  async t => {
    const home = tempHome(t)
    const program = join(home, 'again')
    put(program, '#!/bin/sh\nexec "$0" "$@"\n')
    const { child } = startForTest(t, program, ['start', 'a b'], { cwd: home })
    // `true &` has ended, and the shell has not collected it.
    const script = `${COMMAND_LINE}
i=0
while [ $i -lt ${LOOKS} ]; do command_line "$1"; i=$((i + 1)); done | sort -u
true &
while readlink "/proc/$!/exe" >/dev/null; do :; done
command_line $!`
    const { stdout } = await spawnAsync(t, 'sh', ['-c', script, 'sh', String(child.pid)], {
      cwd: home,
      signal: t.signal,
    })
    assert.equal(stdout, `/bin/sh ${program} start a b\n\n`)
  },
)

test('no other place in the CLI reads a command line by itself', () => {
  const report = runInvariants([invariant], createRepoContext(resolve(import.meta.dirname, '..')))
  assert.deepEqual(report.rules[0].violations, [])
})
