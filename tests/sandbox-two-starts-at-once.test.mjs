// Two kovo commands start Kovo's stopped rootless Docker at the same time (after a reboot, without a systemd that lingers).
// Only one engine can own the shared runtime dir, and it runs on healthy data: no command may set that data aside.
// Hermetic: the real `ensureRunning` on real files in a temp home, with fake processes on a virtual clock. One command runs at a
// time, until it sleeps, so the interleaving is the same on every run.
import assert from 'node:assert/strict'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { ensureRunning, linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { fail, ok, tempHome } from './helpers/kovo-vm-computer.mjs'

/** What of `fs` tells of this computer, outside the temp home. */
const FAKED = ['readFile', 'access', 'open', 'readdir', 'readlink']
/** How long a dockerd-rootless.sh lives that cannot start: longer than the first look at it, shorter than one poll. */
const FAILED_START_MS = 500

function put(path, text) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

/** Runs one command at a time, the one that wakes up first. */
function virtualClock() {
  const waiting = []
  let now = 0
  const next = () => {
    waiting.sort((a, b) => a.at - b.at)
    const first = waiting.shift()
    if (first === undefined) return
    now = first.at
    first.resume()
  }
  const wait = ms => new Promise(resume => waiting.push({ at: now + ms, resume }))
  return {
    now: () => now,
    pause(ms) {
      const woken = wait(ms)
      next()
      return woken
    },
    /** @param {(() => Promise<unknown>)[]} commands */
    async run(commands) {
      const ends = commands.map(command => wait(0).then(command).finally(next))
      next()
      return Promise.allSettled(ends)
    },
  }
}

/**
 * A computer where Kovo's Docker is installed, has data and is stopped. An engine answers `bootMs` after its start. A second one
 * on the same runtime dir ends, like RootlessKit when another one holds the lock of its state dir. `damaged`: none starts on `data`.
 */
function stoppedDocker(t, { bootMs, damaged = false }) {
  // Kovo goes by real paths, and the temp folder of macOS is behind a link.
  const homedir = realpathSync(tempHome(t))
  const p = linuxPaths(homedir, {})
  const xdg = join(homedir, 'xdg')
  const database = join(p.dataRoot, 'volumes', 'kovo_data', 'kovo.sqlite')
  for (const path of [p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit, p.buildx, p.compose])
    put(path, 'program')
  put(p.manifest, '{}\n')
  put(database, 'the database')

  const clock = virtualClock()
  /** @type {{ pid: number, dataRoot: string, endsAt: number, answersAt: number }[]} */
  const engines = []
  const alive = engine => engine.endsAt > clock.now()
  const owner = () => engines.find(engine => alive(engine) && engine.answersAt < Infinity)
  const spawn = args => {
    const dataRoot = args[args.indexOf('--data-root') + 1]
    const starts = owner() === undefined && !(damaged && dataRoot === p.dataRoot)
    const engine = {
      pid: 101 + engines.length,
      dataRoot,
      endsAt: starts ? Infinity : clock.now() + FAILED_START_MS,
      answersAt: starts ? clock.now() + bootMs : Infinity,
    }
    engines.push(engine)
    if (!starts) appendFileSync(p.dockerdLog, '[rootlesskit:parent] error: failed to start\n')
    return ok(`${engine.pid}\n`)
  }

  const command = () => {
    let spawned = false
    const exec = async (cmd, args, options) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'sh' && args[1].startsWith('nohup ')) {
        // The race: every command has found the engine stopped before any of them starts it.
        if (!spawned) await clock.pause(0)
        spawned = true
        return spawn(args)
      }
      if (cmd === 'sh' && args[1] === 'command -v "$1"') return ok('/usr/bin/x\n')
      if (cmd === 'kill') {
        const engine = engines.find(({ pid }) => String(pid) === args[1])
        if (engine) engine.endsAt = Math.min(engine.endsAt, clock.now())
        return ok()
      }
      if (cmd === p.rootlesskit) {
        rmSync(args.at(-1), { recursive: true, force: true })
        return ok()
      }
      if (args.includes(p.docker) || cmd === p.docker) {
        if (args.includes('--version')) return ok('Docker version 29.0.0\n')
        if (args.includes('buildx') || args.includes('compose')) return ok('v1\n')
        const answers =
          options?.env?.DOCKER_HOST === `unix://${join(xdg, 'docker.sock')}` &&
          (owner()?.answersAt ?? Infinity) <= clock.now()
        if (!answers) return fail('Cannot connect')
        return ok(args.includes('{{.DockerRootDir}}') ? `${owner()?.dataRoot}\n` : '29.0.0\n')
      }
      return fail('')
    }
    /** The rest of the computer: its only processes are the first one, which shows nothing, and the engines. */
    const system = path => {
      if (path === '/proc') return ['1', ...engines.filter(alive).map(({ pid }) => String(pid))]
      const engine = engines.find(({ pid }) => path === `/proc/${pid}/cmdline`)
      if (engine && alive(engine)) return p.dockerdRootless
      throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
    }
    const over =
      name =>
      async (path, ...rest) =>
        path.startsWith(homedir) ? fsp[name](path, ...rest) : system(path)
    return ensureRunning({
      homedir,
      exec,
      fs: { ...fsp, ...Object.fromEntries(FAKED.map(name => [name, over(name)])) },
      env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg },
      fetch: async url => assert.fail(`nothing is downloaded: ${url}`),
      sleep: clock.pause,
      log: () => {},
      interactive: false,
    })
  }
  return {
    p,
    database,
    owner,
    start: commands => clock.run(Array.from({ length: commands }, () => command)),
    kept: () => readdirSync(p.root).filter(name => name.startsWith('data.kept-')),
  }
}

for (const bootMs of [800, 1_500, 2_500, 3_500, 4_500]) {
  test(`two commands start the engine at once and it answers after ${bootMs} ms: its healthy data stays`, async t => {
    const pc = stoppedDocker(t, { bootMs })
    const results = await pc.start(2)
    const said = JSON.stringify(results.map(result => result.value ?? String(result.reason)))
    assert.equal(pc.owner()?.dataRoot, pc.p.dataRoot, 'the first engine still runs on the data')
    assert.deepEqual(pc.kept(), [], `data was set aside under the running engine: ${said}`)
    assert.ok(existsSync(pc.database), 'the database is where the engine has it')
    assert.ok(existsSync(pc.p.manifest), 'the install record is still there')
  })
}

test('one command alone starts the engine on its data', async t => {
  const pc = stoppedDocker(t, { bootMs: 3_500 })
  const [result] = await pc.start(1)
  assert.equal(result.value?.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(pc.kept(), [])
  assert.ok(existsSync(pc.database))
})

test('data that is really damaged is still set aside by one command alone', async t => {
  const pc = stoppedDocker(t, { bootMs: 3_500, damaged: true })
  const [result] = await pc.start(1)
  assert.equal(result.value?.kind, 'blocked', JSON.stringify(result))
  assert.equal(pc.kept().length, 1)
  assert.equal(pc.owner(), undefined)
})
