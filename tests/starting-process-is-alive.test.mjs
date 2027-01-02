// @linux-only: a starting process has an empty command line in /proc only
// A process that is just starting a program has not ended. Linux shows an empty command line for it at that moment, and every
// place in the CLI that asks "is this still Kovo's process?" must not take that for an end: Kovo would leave its engine running
// without a pidfile, call a sandbox gone that still runs, or start a second keeper in WSL.
// Real processes and the real /proc, over temp homes: no Docker, VM or WSL. A look at a real process is in that moment by luck
// only, so the moment is brought about: every place reads what Linux shows in it (`inMoment`). That Linux does show this is
// checked with a process that starts itself again and again, and each place looks at such a process too.
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { COMMAND_LINE, linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { nodeVmNet, vmPaths, vmStatus } from '../packages/cli/src/runtime/linux-vm.mjs'
import { keeperState } from '../packages/cli/src/runtime/wsl-guest.mjs'
import { sandboxLeft } from '../packages/cli/src/sandbox-left.mjs'
import { stopNativeDaemon } from '../packages/cli/src/setup-runtime.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/cli-one-command-line-reader.mts'
import { spawnAsync, startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

/** Looks at a real process that starts itself again and again. What a place does in the moment is not left to these. */
const REAL_LOOKS = 20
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

/** `env_end`, field 51 of a /proc/<pid>/stat, counted from the last `)` as `comm` may hold spaces: 0 while a program is set up. */
const ENV_END = 48
const afterName = stat => stat.slice(stat.lastIndexOf(')') + 2).split(' ')

/**
 * The moment, as a reader of /proc can meet it: `empty` reads of the command line on end say nothing, and then one says it.
 * `setUp`: the kernel is done with the program by the time the reader looks for that.
 */
const MOMENTS = [
  { name: 'one empty read', empty: 1, setUp: false },
  { name: 'many empty reads, as on a busy computer', empty: 25, setUp: false },
  { name: 'an empty read, and the program is set up right after it', empty: 1, setUp: true },
]

/**
 * What a look sees of /proc, also through the functions of node:fs that the CLI itself imports: each look has a view of its own,
 * so the places run beside each other. `text` makes what a file says out of its real text, `names` what a folder lists.
 */
const views = new AsyncLocalStorage({
  defaultValue: { text: (_path, real) => real, names: (_path, real) => real },
})
const seeing = (view, look) => views.run({ ...views.getStore(), ...view }, look)
{
  const { readFileSync } = fs
  const { readFile, readdir } = fs.promises
  fs.readFileSync = (path, ...rest) => views.getStore().text(path, readFileSync(path, ...rest))
  fs.promises.readFile = async (path, ...rest) =>
    views.getStore().text(path, await readFile(path, ...rest))
  fs.promises.readdir = async (path, ...rest) =>
    views.getStore().names(path, await readdir(path, ...rest))
  syncBuiltinESMExports()
}

/**
 * What `look` says while process `pid` is in this moment at every read of its command line, by any function of node:fs that the
 * CLI could read it with. Everything else of /proc stays real.
 */
async function inMoment(pid, { name, empty, setUp }, look) {
  let [left, met] = [empty, 0]
  const text = (path, real) => {
    if (path === `/proc/${pid}/cmdline`) {
      if (left === 0) {
        left = empty
        return real
      }
      left--
      met++
      return ''
    }
    if (path !== `/proc/${pid}/stat` || setUp || left === empty) return real
    const fields = afterName(real).with(ENV_END, '0')
    return `${real.slice(0, real.lastIndexOf(')') + 2)}${fields.join(' ')}`
  }
  const said = await seeing({ text }, look)
  assert.ok(met >= empty, `the place read the command line in this moment: ${name}`)
  return said
}

/** A look at a /proc that lists only process `pid`: the real one has hundreds of others, which play no part. */
const seeingOnly = (pid, look) =>
  seeing({ names: (path, real) => (path === '/proc' ? [String(pid)] : real) }, look)

/** What a place needs: the pidfile of its process. */
const named = (pidfile, pid) => put(pidfile, `${pid}\n`)

/** The scripts of the processes: one starts itself again and again, by the command `self`; the other one only runs. */
const startsAgain = self => `#!/bin/sh\n${THE_TEST_RUNS} || exit\nexec ${self}\n`
const onlyRuns = () => `#!/bin/sh\nwhile ${THE_TEST_RUNS}; do sleep 1; done\n`

/**
 * Each place: `program` writes a program of Kovo's with this script, and says how to run it. `look` tells whether the place takes
 * process `pid` for Kovo's own, still running one.
 */
const PLACES = {
  'setup stops the engine that it leaves': {
    program(homedir, script) {
      const { dockerdRootless } = linuxPaths(homedir)
      put(dockerdRootless, script('"$0"'))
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
      const stop = () => stopNativeDaemon({ homedir, env: {}, runner, sleep, err: () => {} })
      const waited = await seeingOnly(pid, stop).then(
        () => false,
        error => assert.match(error.message, /Kovo waits/) ?? true,
      )
      assert.equal(existsSync(pidfile), waited)
      assert.deepEqual(signals, waited ? [`kill -TERM ${pid}`] : [])
      return waited
    },
  },
  "setup looks for what is left of Kovo's Docker": {
    program(homedir, script) {
      const { dockerdRootless } = linuxPaths(homedir)
      put(dockerdRootless, script('"$0"'))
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
    program(homedir, script) {
      const program = join(homedir, 'qemu')
      put(program, script('"$0" "$@"'))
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
    program(homedir, script) {
      const program = join(homedir, 'qemu')
      const { disk } = vmPaths(homedir)
      put(disk)
      put(program, script('"$0" "$@"'))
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
    program(homedir, script) {
      const { wslKeeper } = linuxPaths(homedir)
      put(wslKeeper, script('sh -f "$0"'))
      return ['sh', ['-f', wslKeeper]]
    },
    async look(homedir, pid) {
      const fs = {
        ...fsp,
        readFile: async (path, ...rest) =>
          path === '/proc/self/mountinfo' ? WSL_MOUNTS : fsp.readFile(path, ...rest),
      }
      const found = await seeingOnly(pid, () => keeperState({ homedir, fs, env: {} }))
      assert.ok(['runs', 'missing'].includes(found.kind), found.kind)
      return found.kind === 'runs'
    },
  },
}

/** The different answers of a place over some looks at a real process. */
async function answers(look, homedir, pid) {
  const said = new Set()
  for (let i = 0; i < REAL_LOOKS; i++) said.add(await look(homedir, pid))
  return [...said]
}

const run = (t, cwd, [file, args]) => startForTest(t, file, args, { cwd, env: process.env }).child

/** {@link run}, once the kernel is done with the start of the program. */
async function running(t, cwd, command) {
  const child = run(t, cwd, command)
  while ((await fsp.readFile(`/proc/${child.pid}/cmdline`, 'utf8')) === '') await setImmediate()
  return child
}

/** A program that is not Kovo's. */
function otherProgram(homedir, script) {
  const other = join(homedir, 'other-program')
  put(other, script('"$0"'))
  return [other, []]
}

test(
  'Linux shows a live process that is just starting a program as `inMoment` does',
  onLinux,
  async t => {
    const homedir = tempHome(t)
    const { pid } = run(t, homedir, otherProgram(homedir, startsAgain))
    // About every twentieth read is empty. The program can be set up before the next read: then this looks for another one.
    for (let envEnd = ''; envEnd !== '0';) {
      if ((await fsp.readFile(`/proc/${pid}/cmdline`, 'utf8')) !== '') continue
      assert.notEqual(await fsp.readlink(`/proc/${pid}/exe`), '', 'it has a program')
      envEnd = afterName(await fsp.readFile(`/proc/${pid}/stat`, 'utf8'))[ENV_END]
    }
  },
)

describe('the places that ask', { ...onLinux, concurrency: true }, () => {
  for (const [name, { program, look }] of Object.entries(PLACES))
    describe(name, () => {
      test('a process that is just starting a program still runs', async t => {
        const homedir = tempHome(t)
        const child = run(t, homedir, program(homedir, startsAgain))
        assert.deepEqual(await answers(look, homedir, child.pid), [true])
        assert.equal(child.exitCode, null)
      })

      test('a process that has ended does not run', async t => {
        const homedir = tempHome(t)
        const child = run(t, homedir, program(homedir, startsAgain))
        const ended = new Promise(done => child.on('close', done))
        child.kill('SIGKILL')
        await ended
        assert.equal(await look(homedir, child.pid), false)
      })

      test("a number that was given to another program is not Kovo's process", async t => {
        const homedir = tempHome(t)
        program(homedir, startsAgain)
        const child = run(t, homedir, otherProgram(homedir, startsAgain))
        assert.deepEqual(await answers(look, homedir, child.pid), [false])
        assert.equal(child.exitCode, null)
      })

      test('in the moment itself it still runs, however long the moment is', async t => {
        const homedir = tempHome(t)
        const child = await running(t, homedir, program(homedir, onlyRuns))
        for (const moment of MOMENTS)
          assert.equal(await inMoment(child.pid, moment, () => look(homedir, child.pid)), true)
      })

      test('in the moment itself another program is still not taken for it', async t => {
        const homedir = tempHome(t)
        program(homedir, onlyRuns)
        const child = await running(t, homedir, otherProgram(homedir, onlyRuns))
        for (const moment of MOMENTS)
          assert.equal(await inMoment(child.pid, moment, () => look(homedir, child.pid)), false)
      })
    })
})

/**
 * Kovo's engine as a real background process, and the stop of it. `onSignal` is what a signal does to it, `onWait` what happens
 * while Kovo waits for the nth time. @returns the signals Kovo sent, and how the stop ended
 */
async function stopEngine(t, { onSignal = () => {}, onWait = () => {} }) {
  const homedir = tempHome(t)
  const { dockerdRootless, pidfile } = linuxPaths(homedir)
  put(dockerdRootless, onlyRuns())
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

describe(
  'setup stops a background engine and looks whether it has ended',
  { ...onLinux, concurrency: true },
  () => {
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
  },
)

describe('a shell script of Kovo reads a command line', onLinux, () => {
  /** What `script` prints after the definition of the reader. `$1` is the process. */
  const shell = async (t, cwd, pid, script) => {
    const args = ['-c', `${COMMAND_LINE}\n${script}`, 'sh', String(pid)]
    return (await spawnAsync(t, 'sh', args, { cwd, signal: t.signal })).stdout
  }
  /** A program with arguments, one of them with a space. */
  const withArguments = (homedir, script) => {
    const [file] = otherProgram(homedir, () => script('"$0" "$@"'))
    return { command: [file, ['start', 'a b']], line: `/bin/sh ${file} start a b\n` }
  }

  test('of a process that is just starting a program, and none of one that has ended', async t => {
    const homedir = tempHome(t)
    const { command, line } = withArguments(homedir, startsAgain)
    const { pid } = run(t, homedir, command)
    const looks = `for look in $(seq ${REAL_LOOKS}); do command_line "$1"; done | sort -u`
    assert.equal(await shell(t, homedir, pid, looks), line)
    // `true &` has ended, and the shell has not collected it.
    const ended = 'true &\nwhile readlink "/proc/$!/exe" >/dev/null; do :; done\ncommand_line $!'
    assert.equal(await shell(t, homedir, pid, ended), '\n')
  })

  test('in the moment itself, however long the moment is', async t => {
    const homedir = tempHome(t)
    const { command, line } = withArguments(homedir, onlyRuns)
    const { pid } = await running(t, homedir, command)
    const left = join(homedir, 'empty-reads')
    for (const { name, empty, setUp } of MOMENTS) {
      // `inMoment` for the programs with which the script reads /proc. The file has a line for each read that is to say nothing.
      writeFileSync(left, 'x\n'.repeat(empty))
      const moment = `tr() { if [ -s empty-reads ]; then command sed -i 1d empty-reads; else command tr "$@"; fi; }
sed() { command sed "$@" | awk '{ if (!${Number(setUp)}) $${ENV_END + 1} = 0; print }'; }
command_line "$1"`
      assert.equal(await shell(t, homedir, pid, moment), line, name)
      assert.equal(readFileSync(left, 'utf8'), '', `the script read in this moment: ${name}`)
    }
  })
})

test('no other place in the CLI reads a command line by itself', () => {
  const report = runInvariants([invariant], createRepoContext(resolve(import.meta.dirname, '..')))
  assert.deepEqual(report.rules[0].violations, [])
})
