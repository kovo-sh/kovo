// @linux-only: every case starts Kovo's rootless Docker, which is for Linux
// What a review found about the data folders of Kovo's rootless Docker: damaged data that stays in place is explained to the user,
// an uninstall keeps the start lock until nothing is left to start, and a folder that a check is using is never called unused.
// Hermetic: temp homes, and shell scripts as Kovo's Docker programs. The commands that race are real processes.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { keptData, keptDataChecks } from '../packages/cli/src/kept-data.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { cleanup, linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest, tetheredArgs, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const onLinux = { skip: process.platform === 'linux' ? false : 'Kovo starts this engine on Linux' }

function put(file, text = '', mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text, { mode })
}

/**
 * Waits until `look` finds something, for as long as `run`, the process that has to make it happen, is there. The only clock is the
 * test runner's: how long a process takes says how busy the computer is. What a stuck test waits for is in its output.
 */
async function until(look, what, run = null) {
  for (let tries = 1; ; tries++) {
    const ended = run !== null && (run.child.exitCode !== null || run.child.signalCode !== null)
    const found = look()
    if (found) return found
    if (ended) assert.fail(`never happened: ${what}\n${run.output()}`)
    if (tries % 1_000 === 0) console.error(`still waiting: ${what}`)
    await sleep(10)
  }
}

/** The programs the scripts and Kovo need. No systemd, and no Docker of the user's. */
const TOOLS = [
  ...['sh', 'env', 'id', 'uname', 'kill', 'nohup', 'setsid', 'mkdir', 'rm', 'cat', 'sleep'],
]
const toolPath = name =>
  process.env.PATH.split(delimiter)
    .map(dir => join(dir, name))
    .find(existsSync)

/** It ends at once on damaged data, and while `hold` is there it runs without an answer. */
const ENGINE = `#!/bin/sh
while [ "$1" != --data-root ]; do shift; done
echo "$2" >>"$XDG_RUNTIME_DIR/starts"
[ -e "$2/damaged" ] && exit 1
trap 'rm -f "$XDG_RUNTIME_DIR/docker.sock"; exit 0' TERM
while [ -e "$XDG_RUNTIME_DIR/hold" ] && ${THE_TEST_RUNS}; do sleep 0.02; done
printf %s "$2" >"$XDG_RUNTIME_DIR/docker.sock"
while [ -d "$XDG_RUNTIME_DIR" ] && ${THE_TEST_RUNS}; do sleep 0.02; done
`

/** Kovo's docker client: a "socket" is a file with the data folder of the engine that answers there. */
const CLIENT = `#!/bin/sh
case "$*" in
  *version*) echo v1 ;;
  *info*)
    sock=\${DOCKER_HOST#unix://}
    [ -f "$sock" ] || exit 1
    case "$*" in *DockerRootDir*) cat "$sock"; echo ;; *) echo 29.0.0 ;; esac ;;
  *) exit 1 ;;
esac
`

const url = file => JSON.stringify(pathToFileURL(join(SRC, file)).href)
/**
 * Node.js arguments of a `kovo` command that needs the engine; what it waits for goes to stderr. While `hold` is there a check on
 * the empty folder stays at its first wait for the engine: its limit is a number of tries, which a busy computer uses up.
 */
const COMMAND = `
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { runtimeFor } from ${url('runtime/index.mjs')}
import { linuxPaths } from ${url('runtime/linux-host.mjs')}
import { createContext } from ${url('util.mjs')}
globalThis.fetch = async () => { throw new Error('nothing is downloaded in this test') }
const [homedir, verb] = process.argv.slice(1)
const held = [join(process.env.XDG_RUNTIME_DIR, 'hold'), linuxPaths(homedir, {}).trialData]
const pause = async ms => {
  do await sleep(Math.min(ms, 20))
  while (held.every(existsSync))
}
const ctx = createContext({ homedir, env: process.env, platform: 'linux', sleep: pause })
console.log('RESULT ' + JSON.stringify(await runtimeFor(ctx, false)[verb]()))
`

/** Kovo's Docker is installed with data in the home of a setup harness, and nothing runs. */
function stoppedDocker(t) {
  const h = harness(t)
  const homedir = realpathSync(dirname(h.home))
  const p = linuxPaths(homedir, {})
  const xdg = join(homedir, 'xdg')
  const tools = join(homedir, 'tools')
  for (const dir of [xdg, tools]) mkdirSync(dir)
  for (const name of TOOLS) symlinkSync(toolPath(name), join(tools, name))
  put(p.dockerdRootless, ENGINE, 0o755)
  put(p.docker, CLIENT, 0o755)
  put(p.rootlesskit, '#!/bin/sh\nexec "$@"\n', 0o755)
  for (const file of [p.dockerd, p.compose, p.buildx]) put(file, '', 0o755)
  put(p.manifest, '{}\n')
  const database = join(p.dataRoot, 'volumes', 'kovo.sqlite')
  put(database, 'the database')
  const state = { ...initialSetupState(0), runtime: { setting: 'native', engine: 'native' } }
  saveSetupState(h.home, state)
  const env = { PATH: tools, XDG_RUNTIME_DIR: xdg, KOVO_DEBUG: '1' }
  /** Null until Kovo has written all of it, which is after the engine began to run. */
  const enginePid = () => {
    const pid = existsSync(p.pidfile) ? readFileSync(p.pidfile, 'utf8') : ''
    return /^\d+\n$/.test(pid) ? Number(pid) : null
  }
  /** Signals the engine and what it started (`setsid` made it a group). False when none of them is left. */
  const signalEngine = (pid, signal) => {
    try {
      return process.kill(-pid, signal)
    } catch (error) {
      assert.equal(error.code, 'ESRCH')
      return false
    }
  }
  const killEngine = async () => {
    const pid = enginePid()
    if (pid === null) return
    signalEngine(pid, 'SIGKILL')
    await until(() => !signalEngine(pid, 0), 'the engine ended')
  }
  t.after(killEngine)
  const ctx = createContext({
    ...{ homedir, env, platform: 'linux', stderr: () => {} },
    sleep: ms => sleep(Math.min(ms, 20)),
  })
  /** A `kovo` command as a process of its own, which ends with the test. @param {'ensureRunning' | 'install'} verb */
  const command = verb => {
    const args = ['--input-type=module', '-e', COMMAND, homedir, verb]
    const own = { cwd: homedir, env, stdin: 'pipe' }
    const { child, output } = startForTest(t, '/bin/sh', tetheredArgs(process.execPath, args), own)
    const ended = new Promise(done => child.once('close', done))
    const result = async () => {
      await ended
      const said = /^RESULT (.+)$/m.exec(output())
      assert.ok(said, output())
      return JSON.parse(said[1])
    }
    return { child, output, ended, result }
  }
  const starts = () => {
    const file = join(xdg, 'starts')
    return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : []
  }
  return { h, homedir, p, xdg, env, ctx, database, command, starts, enginePid, killEngine }
}

// ---- Damaged data that is left in place ----

test(
  'damaged data that a process uses: setup, its background job and a start name the process, the folder and what to do',
  onLinux,
  async t => {
    const pc = stoppedDocker(t)
    const { h, p } = pc
    const finished = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    assert.equal(finished.data.complete, true, finished.stdout)
    put(join(p.dataRoot, 'damaged'))
    // Its command line does not name the data.
    const open = ['-c', 'exec 3<"$DATABASE"; echo open; exec sleep 60']
    const own = { cwd: pc.homedir, env: { ...pc.env, DATABASE: pc.database } }
    const reading = startForTest(t, toolPath('sh'), open, own)
    const reader = reading.child
    await until(
      () => reading.output().includes('open'),
      'the other process has the data open',
      reading,
    )

    const explains = text => {
      assert.ok(text.includes(`process ${reader.pid} still uses it`), text)
      assert.ok(text.includes(p.dataRoot), text)
      assert.ok(text.includes(`End process ${reader.pid} (`), text)
      assert.match(text, /The next setup then sets the data aside/)
    }
    const told = await pc.command('ensureRunning').result()
    assert.equal(told.kind, 'blocked')
    explains(told.reason)

    // After a restart of the computer setup starts the engine in its background job.
    h.setup.runtime = () => runtimeFor(pc.ctx, false)
    h.setup.checkHealth = async () => ({ ok: false, status: 0 })
    const jobs = []
    const { spawnJob } = h.setup
    h.setup.spawnJob = (ctx, deps) => {
      const spawn = spawnJob(ctx, deps)
      return (home, name, ...rest) => {
        jobs.push(name)
        return spawn(home, name, ...rest)
      }
    }
    const noDocker = { runner: async () => ({ code: 1, stdout: '', stderr: '' }) }
    const setup = await h.cli(['setup', '--json'], noDocker)
    assert.deepEqual(jobs, ['start'], 'the background job ran it')
    assert.equal(setup.data.complete, false, setup.stdout)
    explains(setup.data.message)
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
  },
)

// ---- An uninstall and a start at the same time ----

/** How long the uninstall gives the other command before it deletes the programs. */
const HEAD_START_MS = 1_500

for (const verb of ['ensureRunning', 'install']) {
  test(
    `a command that waits for an uninstall (${verb}) finds Kovo's Docker gone, and starts nothing`,
    onLinux,
    async t => {
      const { homedir, p, env, command, starts } = stoppedDocker(t)
      let waiting = null
      const ctx = {
        ...{ homedir, env, interactive: false, log: () => {}, notice: () => {} },
        sleep: ms => sleep(Math.min(ms, 20)),
        exec: async (cmd, args, options) => {
          if (cmd === p.rootlesskit) {
            // The engine's data goes: from here on another command waits for the uninstall.
            waiting = command(verb)
            const waits = () => waiting.output().includes('waiting for another start')
            await until(waits, 'the other command waits', waiting)
          }
          return defaultRunner(cmd, args, options)
        },
        fs: {
          ...fsp,
          rm: async (path, options) => {
            if (path === p.root) await Promise.race([waiting.ended, sleep(HEAD_START_MS)])
            return fsp.rm(path, options)
          },
        },
      }
      const done = await cleanup(ctx, { purge: false })
      assert.equal(done.kind, 'cleaned', JSON.stringify(done))
      assert.ok(done.removed.includes(p.root))
      const result = await waiting.result()
      assert.deepEqual(starts(), [], `an engine was started: ${JSON.stringify(result)}`)
      assert.ok(['missing', 'blocked'].includes(result.kind), JSON.stringify(result))
      if (verb === 'install') assert.match(result.reason, /no longer installed: another command/)
      assert.ok(!existsSync(p.root), 'nothing came back')
      assert.ok(!existsSync(p.engineLock), 'the lock is released')
    },
  )
}

// ---- The folder of a check that runs ----

test(
  'status and doctor name the folder of a check only when the check and its engine have ended',
  onLinux,
  async t => {
    const pc = stoppedDocker(t)
    const { h, p } = pc
    put(join(p.dataRoot, 'damaged'))
    const aside = join(p.root, 'data.kept-2026-01-02T03-04-05-006Z')
    mkdirSync(aside)
    put(join(pc.xdg, 'hold'))
    /** The folders that `kovo status` names; doctor and uninstall read the same list. */
    const named = async () => {
      const kept = await keptData(pc.ctx)
      const status = await h.cli(['status', '--json'])
      const warnings = status.envelope.warnings.filter(({ code }) => code === 'kept_data')
      assert.deepEqual(
        [warnings.length, keptDataChecks(kept).length],
        [kept.length, kept.length],
        status.stdout,
      )
      for (const [i, { path }] of kept.entries()) assert.ok(warnings[i].message.includes(path))
      return kept.map(({ path }) => path)
    }

    const check = pc.command('ensureRunning')
    const checks = () => pc.starts().includes(p.trialData) && pc.enginePid() !== null
    await until(checks, 'the check runs on the empty folder', check)
    assert.deepEqual(await named(), [aside], 'while the check runs')

    process.kill(-check.child.pid, 'SIGKILL')
    await check.ended
    assert.deepEqual(await named(), [aside], 'while the engine of a killed check serves it')

    await pc.killEngine()
    assert.deepEqual(await named(), [aside, p.trialData], 'when nothing uses it')

    // Between the steps of a check no engine runs: only the lock says that it goes on.
    const holder = { pid: process.ppid, step: null, startedAt: '', identity: null }
    writeFileSync(p.engineLock, `${JSON.stringify(holder)}\n`)
    assert.deepEqual(await named(), [aside], 'while another command holds the start lock')
    rmSync(p.engineLock)
    assert.deepEqual(await named(), [aside, p.trialData])
  },
)
