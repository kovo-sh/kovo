// Kovo's rootless Docker never loses data while it starts or repairs itself: one start at a time, an engine counts only with
// the data folder it serves, and a folder an engine was used on is never deleted. The engines are real processes (a small
// shell script in the place of dockerd-rootless.sh) over temp homes; the docker client is a stub that asks the live one.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { keptData } from '../packages/cli/src/kept-data.mjs'
import { listDir, readOrNull } from '../packages/cli/src/runtime/linux-host.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = '') => ({ code: 1, stdout: '', stderr })

/**
 * Like dockerd, it ends when its data is damaged or another engine has it open, takes a while before it answers (it writes
 * `<pid> <data folder>` in the place of its socket), and makes its own files in the folder.
 */
const ENGINE = `#!/bin/sh
root=$2
echo "$root" >> "$HOME/starts"
[ -e "$root/damaged" ] && exit 1
[ -e "$root/open-by" ] && kill -0 "$(cat "$root/open-by")" 2>/dev/null && exit 1
echo $$ > "$root/open-by"
trap 'rm -f "$root/open-by" "$XDG_RUNTIME_DIR/docker.sock"; exit 0' TERM
sleep 0.4
mkdir -p "$root/volumes" "$root/containers"
: > "$root/volumes/metadata.db"
echo "$$ $root" > "$XDG_RUNTIME_DIR/docker.sock"
while :; do sleep 0.05; done
`

function put(file, text = '', mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text, { mode })
}

const running = pid => spawnSync('kill', ['-0', String(pid)]).status === 0

/** The engine that answers in this runtime dir. */
function answering(xdg) {
  const socket = join(xdg, 'docker.sock')
  const [, pid, folder] = existsSync(socket)
    ? (/^(\d+) (.+)\n$/.exec(readFileSync(socket, 'utf8')) ?? [])
    : []
  return pid !== undefined && running(pid) ? { pid, folder } : null
}

/**
 * An installed Kovo Docker with a user's data. `rootDir`: the client answers `{{.DockerRootDir}}` as dockerd does; without
 * it, it answers everything with a version. `onAnswer` sees each engine that answers.
 */
function computer(homedir, { rootDir = true, onAnswer = () => {} } = {}) {
  const p = linux.linuxPaths(homedir, {})
  const xdg = join(homedir, 'xdg')
  const env = { PATH: '/usr/bin:/bin', HOME: homedir, XDG_RUNTIME_DIR: xdg }
  const exec = async (cmd, args, options) => {
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
    if (cmd === 'sh' || cmd === 'kill') return defaultRunner(cmd, args, options)
    if (cmd === p.rootlesskit) return defaultRunner(args[0], args.slice(1), options)
    if (!args.includes(p.docker)) return fail()
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    // A real client is a process; by the time it has answered, the engine's launch has become the engine.
    await delay(40)
    if (args.includes('buildx') || args.includes('compose')) return ok('v1\n')
    const socket = /^unix:\/\/(.+)\/docker\.sock$/.exec(options.env.DOCKER_HOST ?? '')?.[1]
    // Only this home's engines: the test's computer may have a Docker of its own.
    const engine = socket?.startsWith(homedir) ? answering(socket) : null
    if (engine === null) return fail('Cannot connect to the Docker daemon')
    onAnswer(engine)
    return ok(rootDir && args.includes('{{.DockerRootDir}}') ? `${engine.folder}\n` : '29.0.0\n')
  }
  const ctx = {
    ...{ homedir, env, exec, fs: fsp, platform: 'linux', interactive: false },
    log: () => {},
    notice: () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    // The same number of polls, 25 times as fast.
    sleep: ms => delay(ms / 25),
  }
  return {
    ...{ homedir, p, xdg, ctx, env },
    database: join(p.dataRoot, 'volumes', 'kovo_data', 'kovo.sqlite'),
    ensureRunning: () => linux.ensureRunning(ctx),
    starts: () => readFileSync(join(homedir, 'starts'), 'utf8').trim().split('\n'),
    kept: () => readdirSync(p.root).filter(name => name.startsWith('data.kept-')),
  }
}

/** Every process that names this home on its command line. */
const processesOf = homedir =>
  spawnSync('pgrep', ['-f', homedir], { encoding: 'utf8' }).stdout.split('\n').filter(Boolean)

function installed(t, options) {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-')))
  t.after(async () => {
    while (processesOf(homedir).length > 0) {
      spawnSync('kill', ['-KILL', ...processesOf(homedir)])
      await delay(20)
    }
    rmSync(homedir, { recursive: true, force: true })
  })
  const pc = computer(homedir, options)
  mkdirSync(pc.xdg)
  put(pc.p.manifest, '{}\n')
  for (const name of ['docker', 'compose', 'buildx', 'dockerd', 'rootlesskit']) put(pc.p[name])
  put(pc.p.dockerdRootless, ENGINE, 0o755)
  put(pc.database, 'the database')
  return pc
}

/** Start an engine like Kovo does, outside of Kovo. */
function startEngineOn(t, pc, folder, xdg = pc.xdg) {
  mkdirSync(folder, { recursive: true })
  mkdirSync(xdg, { recursive: true })
  const env = { ...pc.env, XDG_RUNTIME_DIR: xdg }
  startForTest(t, pc.p.dockerdRootless, ['--data-root', folder], { cwd: pc.homedir, env })
  return until(() => answering(xdg), `the engine on ${folder}`)
}

async function until(look, what) {
  for (let i = 0; i < 400; i++) {
    const found = look()
    if (found) return found
    await delay(25)
  }
  return assert.fail(`never happened: ${what}`)
}

const KILLED_START = '--kovo-start-for-test'
if (process.argv[2] === KILLED_START) {
  await computer(process.argv[3]).ensureRunning()
  process.exit(0)
}

/** A `kovo` whose process group is killed while its trial engine answers. @returns {Promise<{ pid: string }>} the orphan */
async function killedDuringTrial(t, pc) {
  put(join(pc.p.dataRoot, 'damaged'))
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const again = [fileURLToPath(import.meta.url), KILLED_START, pc.homedir]
  const { child: kovo } = startForTest(t, process.execPath, again, { cwd: pc.homedir, env })
  const exited = new Promise(resolve => kovo.once('exit', (_code, signal) => resolve(signal)))
  // Stopped at once, so that it cannot end its trial before it is killed.
  const onTrial = () => (answering(pc.xdg)?.folder === pc.p.trialData ? answering(pc.xdg) : null)
  let orphan = null
  for (let i = 0; orphan === null; i++) {
    assert.ok(i < 2_000 && kovo.exitCode === null, 'the trial was never seen')
    process.kill(-kovo.pid, 'SIGSTOP')
    orphan = onTrial()
    if (orphan === null) process.kill(-kovo.pid, 'SIGCONT')
    await delay(10)
  }
  process.kill(-kovo.pid, 'SIGKILL')
  assert.equal(await exited, 'SIGKILL')
  assert.ok(running(orphan.pid), 'the trial engine outlives its kovo')
  // What was wrong with the data has passed.
  rmSync(join(pc.p.dataRoot, 'damaged'))
  return orphan
}

for (const rootDir of [true, false]) {
  const says = rootDir ? 'dockerd names its folder' : 'only the process names its folder'

  test(`two starts at once: one engine, and both get it (${says})`, async t => {
    const pc = installed(t, { rootDir })
    const both = await Promise.all([pc.ensureRunning(), pc.ensureRunning()])
    assert.deepEqual(
      both.map(({ kind }) => kind),
      ['ready', 'ready'],
      JSON.stringify(both),
    )
    assert.deepEqual(pc.starts(), [pc.p.dataRoot])
    assert.deepEqual(pc.kept(), [])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.equal(readFileSync(pc.p.pidfile, 'utf8').trim(), answering(pc.xdg).pid)
    assert.ok(!existsSync(pc.p.engineLock), 'the lock is released')
  })

  for (const pidfile of [true, false]) {
    test(`the engine of a killed trial is stopped, never used (${says}, pidfile: ${pidfile})`, async t => {
      const pc = installed(t, { rootDir })
      const orphan = await killedDuringTrial(t, pc)
      if (!pidfile) rmSync(pc.p.pidfile)
      assert.equal((await linux.detect(pc.ctx)).kind, 'missing', 'it is not a sandbox to use')
      const result = await pc.ensureRunning()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.equal(answering(pc.xdg).folder, pc.p.dataRoot)
      assert.ok(!running(orphan.pid))
      assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
      assert.deepEqual(pc.kept(), [])
      assert.ok(existsSync(pc.p.trialData), 'its folder is not deleted')
    })
  }
}

test('a folder left by an earlier trial is kept under a name the user is told, not deleted', async t => {
  const pc = installed(t)
  // An older Kovo used the engine of a killed trial as the sandbox.
  const work = join('volumes', 'kovo_data', 'kovo.sqlite')
  put(join(pc.p.trialData, work), 'work in the trial folder')
  put(join(pc.p.dataRoot, 'damaged'))
  const told = await pc.ensureRunning()
  assert.equal(told.kind, 'blocked', JSON.stringify(told))

  const trial = pc.kept().find(name => name.endsWith('-trial'))
  const data = pc.kept().find(name => !name.endsWith('-trial'))
  assert.equal(pc.kept().length, 2)
  assert.equal(readFileSync(join(pc.p.root, trial, work), 'utf8'), 'work in the trial folder')
  assert.equal(readFileSync(join(pc.p.root, data, work), 'utf8'), 'the database')
  assert.ok(told.reason.includes(join(pc.p.root, data)), told.reason)
  assert.ok(!existsSync(pc.p.trialData), 'the new trial was clean, so it is gone')
  const named = await keptData(pc.ctx)
  const what = name => named.find(({ path }) => path === join(pc.p.root, name)).what
  assert.match(what(trial), /check that was cut off/)
  assert.match(what(data), /could not start with/)
})

test('a trial folder that something was made in is kept under a name the user is told', async t => {
  const made = join('volumes', 'mine', 'file')
  const pc = installed(t, {
    onAnswer: ({ folder }) => {
      if (folder.endsWith('trial-data')) put(join(folder, made), 'mine')
    },
  })
  put(join(pc.p.dataRoot, 'damaged'))
  assert.equal((await pc.ensureRunning()).kind, 'blocked')
  const trial = pc.kept().find(name => name.endsWith('-trial'))
  assert.equal(readFileSync(join(pc.p.root, trial, made), 'utf8'), 'mine')
  const named = (await keptData(pc.ctx)).map(({ path }) => path)
  assert.ok(named.includes(join(pc.p.root, trial)), named.join())
})

test('data that another engine has open is not damaged', async t => {
  const pc = installed(t)
  // It answers in another runtime dir, and no pidfile names it.
  const other = await startEngineOn(t, pc, pc.p.dataRoot, join(pc.homedir, 'other-xdg'))
  const told = await pc.ensureRunning()
  assert.equal(told.kind, 'blocked', JSON.stringify(told))
  assert.deepEqual(pc.kept(), [])
  assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
  assert.ok(running(other.pid))
})

test("the user's own Docker is used with whatever folder it has", async t => {
  const pc = installed(t)
  const { exec } = pc.ctx
  pc.ctx.exec = async (cmd, args, options) => {
    if (cmd !== 'docker') return exec(cmd, args, options)
    return ok(args.includes('{{.DockerRootDir}}') ? '/var/lib/docker\n' : '29.0.0\n')
  }
  const result = await pc.ensureRunning()
  assert.deepEqual([result.kind, result.engine], ['ready', 'docker'])
  assert.ok(!existsSync(join(pc.homedir, 'starts')))
})

test('a start that finds nothing to start leaves nothing behind, also when several wait', async t => {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-')))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const { ensureRunning } = computer(homedir)
  const all = await Promise.all([ensureRunning(), ensureRunning(), ensureRunning()])
  assert.ok(all.every(({ kind }) => kind !== 'ready'))
  assert.deepEqual(readdirSync(homedir), [])
})

test('the lock of a start that was killed is taken over', async t => {
  const pc = installed(t)
  const { pid } = spawnSync(process.execPath, ['-e', ''])
  put(pc.p.engineLock, `${JSON.stringify({ pid, step: null, startedAt: '', identity: null })}\n`)
  assert.equal((await pc.ensureRunning()).kind, 'ready')
  assert.ok(!existsSync(pc.p.engineLock))
})

for (const rootDir of [true, false]) {
  test(`/proc of other users is closed with EPERM (hidepid=1): the engine starts (rootDir: ${rootDir})`, async t => {
    const pc = installed(t, { rootDir })
    // A trial engine of Kovo's own is still found and stopped among the closed ones.
    const orphan = await startEngineOn(t, pc, pc.p.trialData)
    const foreign = '999999999'
    const refused = []
    const closed = path => {
      if (!String(path).startsWith(`/proc/${foreign}`)) return
      refused.push(path)
      throw Object.assign(new Error(`EPERM: operation not permitted, open '${path}'`), {
        code: 'EPERM',
      })
    }
    pc.ctx.fs = {
      ...fsp,
      readFile: async (path, ...rest) => {
        closed(path)
        return fsp.readFile(path, ...rest)
      },
      readdir: async (path, ...rest) => {
        closed(path)
        const names = await fsp.readdir(path, ...rest)
        return path === '/proc' ? [foreign, ...names] : names
      },
    }
    const result = await pc.ensureRunning()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(answering(pc.xdg).folder, pc.p.dataRoot)
    assert.ok(!running(orphan.pid), "Kovo's own processes are still read")
    assert.ok(refused.includes(`/proc/${foreign}/cmdline`), 'the closed process was looked at')
    assert.equal(await readOrNull(pc.ctx, `/proc/${foreign}/stat`), null)
    assert.deepEqual(await listDir(pc.ctx, `/proc/${foreign}`), [])
  })
}

test('an unrenamed trial folder is named with what it is, beside data that was set aside', async t => {
  const pc = installed(t)
  await killedDuringTrial(t, pc)
  assert.equal((await pc.ensureRunning()).kind, 'ready')
  const damaged = join(pc.p.root, 'data.kept-2026-01-02T03-04-05-006Z')
  mkdirSync(damaged)
  const named = await keptData(pc.ctx)
  assert.deepEqual(
    named.map(({ path, what }) => [path, what]),
    [
      [damaged, "data that Kovo's Docker could not start with"],
      [pc.p.trialData, "a folder of Kovo's Docker from a check that was cut off"],
    ],
  )
  assert.equal(named[1].remove, `${pc.p.rootlesskit} rm -rf ${pc.p.trialData}`)
})

test('status and a plain uninstall name an unrenamed trial folder, and keep it with rootlesskit', async t => {
  const h = harness(t)
  saveSetupState(h.home, {
    ...initialSetupState(0),
    runtime: { setting: 'native', engine: 'native' },
  })
  const p = linux.linuxPaths(dirname(h.home), {})
  const work = join(p.trialData, 'volumes', 'kovo.sqlite')
  put(work, 'work in the trial folder')
  put(p.rootlesskit)
  const deps = { runner: async () => fail(), sleep: async () => {} }

  const status = await h.cli(['status', '--json'], deps)
  const warning = status.envelope.warnings.find(({ code }) => code === 'kept_data')
  assert.ok(warning?.message.includes(`${p.trialData} (a folder of Kovo's Docker from a check`))

  const out = await h.cli(['uninstall', '--json'], deps)
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.ok(out.data.message.includes(p.trialData), out.data.message)
  assert.equal(readFileSync(work, 'utf8'), 'work in the trial folder')
  assert.ok(existsSync(p.rootlesskit), 'the program that can delete it stays')
})

test('a purge deletes an unrenamed trial folder through rootlesskit, like data that was set aside', async t => {
  const pc = installed(t)
  const kept = join(pc.p.root, 'data.kept-2026-01-02T03-04-05-006Z')
  for (const folder of [kept, pc.p.trialData]) put(join(folder, 'from'), basename(folder))
  const { exec } = pc.ctx
  const deleted = []
  pc.ctx.exec = async (cmd, args, options) => {
    if (cmd === pc.p.rootlesskit) {
      assert.deepEqual(args, ['rm', '-rf', pc.p.removedData])
      assert.ok(!existsSync(pc.p.trialData), 'it was moved aside first')
      const froms = readdirSync(pc.p.removedData).map(name => join(pc.p.removedData, name, 'from'))
      deleted.push(...froms.filter(existsSync).map(file => readFileSync(file, 'utf8')))
    }
    return exec(cmd, args, options)
  }
  const result = await linux.cleanup(pc.ctx, { purge: true })
  assert.equal(result.kind, 'cleaned', JSON.stringify(result))
  assert.deepEqual(deleted.sort(), [basename(kept), 'trial-data'])
  assert.ok(!existsSync(pc.p.root))
})
