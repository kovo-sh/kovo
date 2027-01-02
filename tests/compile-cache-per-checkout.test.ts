/**
 * Every command a remote job or merge gate runs on a pool machine has its own Node compile cache folder, in `/dev/shm`. On
 * 2027-01-01 one gate trimmed the folder all jobs shared and seven tests of the gate beside it hit their limit; on
 * 2027-01-02 processes waited up to a minute at their exit for the lock of the one folder on disk they all wrote into.
 *
 * The real generated scripts run under /bin/sh against a real repository; the commands in them run a real Node.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { sweepDeadShmDirs } from '../scripts/lib/dead-shm-dirs.mts'
import { envSetDigest } from '../scripts/lib/gate-unit-cache-tracer-hooks.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { buildRemoteExecScript } from '../scripts/lib/pool-exec-remote.mts'
import { buildRemoteGateScript, buildRemoteJobScript } from '../scripts/lib/pool-remote-script.mts'
import { machineId } from '../scripts/lib/remote-job-result.mts'
import { currentPidNamespace } from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const SHARED = '.cache/kovo/node-compile-cache'
const LINUX = { skip: process.platform !== 'linux' && 'gate slots and /dev/shm are Linux only' }
/** Prints the folder the command was given, then compiles one module of the checkout into it. */
const SHOW = 'echo "dir=${NODE_COMPILE_CACHE-unset}"; node main.mjs'

/** Named after the script's shell, in the shape dead-shm-dirs.mts reads an owner from. */
const IN_MEMORY = /^\/dev\/shm\/kovo-ncc-(\d+)-\d+-[A-Za-z0-9]{6}$/
const COUNT = 'echo "entries=$(find "$NODE_COMPILE_CACHE" -type f | wc -l)"'

const PATHS = ['gate', 'pool-exec-gate', 'pool-exec', 'remote-exec'] as const
type Path = (typeof PATHS)[number]

/** `warm`: the slots are on disk, as on a worker. Otherwise `/tmp`, where a slot never keeps its checkout. */
function rig(t: TestContext, where: 'warm' | 'tmpfs' = 'warm') {
  const base = where === 'warm' ? resolveKovoTmpDir() : '/tmp'
  const root = realpathSync(mkdtempSync(join(base, 'kovo-own-cache-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const at = (...name: string[]) => join(root, ...name)
  for (const d of ['repo', 'home', 'tmp']) mkdirSync(at(d))
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', at('repo'), '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(at('repo', 'lib.mjs'), 'export const ran = () => "ran"\n')
  writeFileSync(at('repo', 'main.mjs'), 'import { ran } from "./lib.mjs"\nconsole.log(ran())\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const sha = git('rev-parse', 'HEAD')
  let runs = 0
  const prepare = (path: Path, cmd: string, extra: NodeJS.ProcessEnv = {}) => {
    const runId = `r${++runs}`
    const remoteTmp = at('tmp', `kovo-remote-${runId}`)
    mkdirSync(remoteTmp)
    const common = { remoteRepoDir: at('repo'), remoteTmp, runId, hasBundle: false }
    const poolEnv = {
      KOVO_POOL_NODE: 'kovo-worker-1',
      KOVO_POOL_JOB_KIND: path === 'pool-exec-gate' ? 'worker-gate' : 'generic',
    }
    const note = {
      pid: process.pid,
      owner: bootIdentity(process.pid),
      machine: machineId(),
      branch: 'agents/x',
      repoDir: at('repo'),
    }
    const script =
      path === 'gate'
        ? buildRemoteGateScript({
            ...common,
            sha,
            gateCmd: cmd,
            nodeName: 'kovo-worker-1',
            exchangesCaches: false,
          })
        : path === 'remote-exec'
          ? buildRemoteJobScript({ ...common, baseSha: sha, cmd, result: note, poolEnv })
          : buildRemoteExecScript({ ...common, sha, commandShell: cmd, poolEnv })
    const env: NodeJS.ProcessEnv = {
      PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
      HOME: at('home'),
      KOVO_TMPDIR: at('tmp'),
      ...extra,
    }
    return { script, env, remoteTmp }
  }
  const run = async (path: Path, cmd: string, extra: NodeJS.ProcessEnv = {}, status = 0) => {
    const { script, env, remoteTmp } = prepare(path, cmd, extra)
    const opts = { cwd: root, env, signal: t.signal }
    const res = await spawnAsync(t, '/bin/sh', ['-c', script], opts)
    assert.equal(res.status, status, `${path}: ${res.stdout}\n${res.stderr}`)
    return { ...res, dir: dirOf(res.stdout), remoteTmp }
  }
  /** Start a command that compiles into its folder and then stays; the script, the command's pid and the folder. */
  const start = async (path: Path) => {
    const pidFile = at(`pid-${runs + 1}`)
    const cmd = `${SHOW}; echo $$ >"${pidFile}.new"; mv "${pidFile}.new" "${pidFile}"; exec sleep 300`
    const { script, env } = prepare(path, cmd)
    const { child, output } = startForTest(t, '/bin/sh', ['-c', script], { cwd: root, env })
    while (!existsSync(pidFile)) {
      assert.equal(child.exitCode ?? child.signalCode, null, output())
      await delay(20)
    }
    const dir = dirOf(output()) ?? ''
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return { child, output, dir, cmdPid: Number(readFileSync(pidFile, 'utf8')) }
  }
  const slot = (n: number) => at('tmp', `kovo-gate-slot-${n}`)
  return { at, run, slot, start }
}

const dirOf = (out: string) => /^dir=(.*)$/m.exec(out)?.[1]

for (const path of PATHS)
  test(
    `${path}: a folder in memory that Node fills, gone when the command ends, however it ends`,
    LINUX,
    async t => {
      const r = rig(t)
      for (const code of [0, 3]) {
        const res = await r.run(path, `${SHOW}; ${COUNT}; exit ${code}`, {}, code)
        assert.match(res.dir ?? '', IN_MEMORY)
        assert.match(
          res.stdout,
          /^entries= *2$/m,
          'both modules of the checkout are compiled into it',
        )
        assert.equal(existsSync(res.dir!), false, `exit ${code}`)
      }
      const cut = await r.start(path)
      assert.equal(IN_MEMORY.exec(cut.dir)?.[1], String(cut.child.pid), 'the script owns it')
      assert.ok(existsSync(cut.dir))
      const exit = once(cut.child, 'exit')
      cut.child.kill('SIGTERM')
      assert.deepEqual(await exit, [143, null], cut.output())
      assert.equal(existsSync(cut.dir), false, 'SIGTERM')
      assert.equal(existsSync(r.at('home', SHARED)), false, 'the shared folder is not touched')
    },
  )

test(
  'the folder of a killed script goes with the next sweep, that of a live one stays',
  {
    skip:
      LINUX.skip ||
      (currentPidNamespace() !== 'pid:[4026531836]' && 'needs the initial PID namespace'),
  },
  async t => {
    const job = await rig(t).start('remote-exec')
    // The command outlives its script, in a session of its own.
    t.after(() => process.kill(job.cmdPid, 'SIGKILL'))
    await sweepDeadShmDirs()
    assert.ok(existsSync(job.dir), 'its owner lives')
    const exit = once(job.child, 'exit')
    job.child.kill('SIGKILL')
    await exit
    assert.ok(existsSync(job.dir), 'nothing removed it at the kill')
    await sweepDeadShmDirs()
    assert.equal(existsSync(job.dir), false)
  },
)

test(
  'each gate in a slot starts with an empty folder, and what earlier gates left on disk goes',
  LINUX,
  async t => {
    const r = rig(t)
    const left = join(r.slot(0), 'node-compile-cache')
    const other = join(r.slot(1), 'node-compile-cache')
    for (const d of [left, other]) mkdirSync(join(d, 'v'), { recursive: true })
    const first = await r.run('gate', `${COUNT}; ${SHOW}`)
    assert.equal(existsSync(left), false)
    assert.ok(existsSync(join(r.slot(0), 'wt')), 'the slot keeps its checkout')
    assert.ok(existsSync(other), 'a slot removes its own only')
    const second = await r.run('gate', `${COUNT}; ${SHOW}`)
    for (const gate of [first, second]) assert.match(gate.stdout, /^entries= *0$/m)
    assert.notEqual(second.dir, first.dir)
    // A test file that reads its whole environment still hits the gate unit cache in the next gate.
    const key = (dir = '') => envSetDigest({ HOME: '/h', NODE_COMPILE_CACHE: dir }, [])
    assert.equal(key(second.dir), key(first.dir))
    assert.notEqual(key('/elsewhere'), key(first.dir))
    const cold = rig(t, 'tmpfs')
    await cold.run('gate', SHOW)
    assert.equal(existsSync(cold.slot(0)), false, 'a slot without a checkout goes whole')
  },
)

test(
  'without a usable /dev/shm the folder beside the checkout is used, and gone after the command',
  LINUX,
  async t => {
    const r = rig(t)
    mkdirSync(r.at('bin'))
    const real = execFileSync('sh', ['-c', 'command -v mktemp'], { encoding: 'utf8' }).trim()
    writeFileSync(
      r.at('bin', 'mktemp'),
      `#!/bin/sh\ncase "$*" in */dev/shm/*) exit 1 ;; esac\nexec ${real} "$@"\n`,
    )
    chmodSync(r.at('bin', 'mktemp'), 0o755)
    const PATH = `${r.at('bin')}:${dirname(process.execPath)}:${process.env.PATH ?? ''}`
    const commit = 'git -c user.name=t -c user.email=t@t commit -q --allow-empty -m work; ' + SHOW
    for (const [path, cmd] of [
      ['gate', SHOW],
      ['pool-exec-gate', SHOW],
      ['pool-exec', SHOW],
      ['remote-exec', SHOW],
      ['remote-exec', commit], // a job with a result: its $REMOTE_TMP stays until the result is collected
    ] as const) {
      const res = await r.run(path, `${cmd}; ${COUNT}`, { PATH })
      const home = path === 'gate' || path === 'pool-exec-gate' ? r.slot(0) : res.remoteTmp
      assert.equal(res.dir, join(home, 'node-compile-cache'), path)
      assert.match(res.stdout, /^entries= *2$/m, path)
      assert.equal(existsSync(res.dir), false, path)
      assert.equal(existsSync(join(res.remoteTmp, 'out.bundle')), cmd === commit)
    }
    // A gate that got no slot: the lock folder cannot be made.
    rmSync(`${r.at('tmp')}.kovo-gate-locks`, { recursive: true })
    writeFileSync(`${r.at('tmp')}.kovo-gate-locks`, '')
    const gate = await r.run('gate', SHOW, { PATH })
    assert.match(gate.stderr, /no slot acquired/)
    assert.equal(gate.dir, join(gate.remoteTmp, 'node-compile-cache'))
    assert.equal(existsSync(gate.remoteTmp), false)
    assert.equal(existsSync(r.at('home', SHARED)), false)
  },
)

test('opt-outs, explicit folders and an unwritable folder', LINUX, async t => {
  const r = rig(t)
  const mine = r.at('mine')
  const probe = `${SHOW}; node -p '"on=" + Boolean(require("node:module").getCompileCacheDir())'`
  writeFileSync(r.at('file'), '')
  const check = async (path: Path) => {
    for (const off of [
      { KOVO_NODE_COMPILE_CACHE: '0', NODE_COMPILE_CACHE: mine },
      { KOVO_FAST_TEST_COMPILE_CACHE: '0' },
      { KOVO_FAST_TEST_COMPILE_CACHE: 'off' },
    ]) {
      const res = await r.run(path, probe, off)
      assert.equal(res.dir, 'unset', `${path} ${JSON.stringify(off)}`)
      assert.match(res.stdout, /^on=false$/m)
    }
    for (const explicit of [
      { NODE_COMPILE_CACHE: mine },
      { KOVO_FAST_TEST_COMPILE_CACHE: mine, NODE_COMPILE_CACHE: r.at('less') },
    ]) {
      const res = await r.run(path, probe, explicit)
      assert.equal(res.dir, mine, `${path} ${JSON.stringify(explicit)}`)
      assert.match(res.stdout, /^on=true$/m)
      assert.ok(existsSync(mine), 'a folder the caller set is not removed')
    }
    const res = await r.run(path, probe, { NODE_COMPILE_CACHE: r.at('file', 'x') })
    assert.equal(res.dir, 'unset', path)
    assert.match(res.stdout, /^ran$/m, 'the command runs all the same')
    assert.match(res.stderr, /node-compile-cache: disabled, .* unwritable/)
  }
  await Promise.all((['gate', 'pool-exec', 'remote-exec'] as const).map(check))
  assert.equal(existsSync(join(r.slot(0), 'node-compile-cache')), false)
  assert.equal(existsSync(r.at('home', SHARED)), false)
})
