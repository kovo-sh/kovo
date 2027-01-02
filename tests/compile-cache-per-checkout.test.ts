/**
 * Every checkout a remote job or merge gate makes on a pool machine has its own Node compile cache folder, beside its
 * `wt`. On 2027-01-01 one gate trimmed the folder all jobs shared and seven tests of the gate beside it hit their limit.
 *
 * The real generated scripts run under /bin/sh against a real repository; the commands in them run a real Node.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { buildRemoteExecScript } from '../scripts/lib/pool-exec-remote.mts'
import { buildRemoteGateScript, buildRemoteJobScript } from '../scripts/lib/pool-remote-script.mts'
import { machineId } from '../scripts/lib/remote-job-result.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SHARED = '.cache/kovo/node-compile-cache'
const LINUX = { skip: process.platform !== 'linux' && 'gate slots and fallocate are Linux only' }
/** Prints the folder the command was given, then compiles one module of the checkout into it. */
const SHOW = 'echo "dir=${NODE_COMPILE_CACHE-unset}"; node main.mjs'

type Path = 'gate' | 'pool-exec-gate' | 'pool-exec' | 'remote-exec'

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
  const run = async (path: Path, cmd: string, extra: NodeJS.ProcessEnv = {}) => {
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
    const opts = { cwd: root, env, signal: t.signal }
    const res = await spawnAsync(t, '/bin/sh', ['-c', script], opts)
    assert.equal(res.status, 0, `${path}: ${res.stdout}\n${res.stderr}`)
    const dir = /^dir=(.*)$/m.exec(res.stdout)?.[1]
    return { ...res, dir, remoteTmp }
  }
  const slot = (n: number) => at('tmp', `kovo-gate-slot-${n}`)
  return { at, git, run, slot }
}

/** The bytecode files below `dir`, by name. */
const entries = (dir: string): string[] =>
  existsSync(dir)
    ? readdirSync(dir, { recursive: true, encoding: 'utf8' })
        .filter(f => /(^|\/)[0-9a-f]{8}$/.test(f))
        .sort()
    : []

test(
  "a gate in a slot uses the slot's folder, and the next gate there finds its entries",
  LINUX,
  async t => {
    const r = rig(t)
    const own = join(r.slot(0), 'node-compile-cache')
    const first = await r.run('gate', SHOW)
    assert.equal(first.dir, own)
    const kept = entries(own)
    assert.equal(kept.length, 2, 'both modules of the checkout are compiled into it')
    const second = await r.run(
      'gate',
      `find "$NODE_COMPILE_CACHE" -type f; export NODE_DEBUG_NATIVE=COMPILE_CACHE; ${SHOW}`,
    )
    assert.equal(second.dir, own)
    for (const f of kept) assert.ok(second.stdout.includes(join(own, f)), `${f} was there at start`)
    assert.match(second.stdout + second.stderr, /lib\.mjs.* was accepted/, 'Node reads the entry')
    assert.deepEqual(entries(own), kept)
    assert.equal(existsSync(r.at('home', SHARED)), false, 'the shared folder is not touched')
  },
)

test('a slot that is disposed takes its folder along', LINUX, async t => {
  const cold = rig(t, 'tmpfs')
  assert.equal((await cold.run('gate', SHOW)).dir, join(cold.slot(0), 'node-compile-cache'))
  assert.equal(existsSync(cold.slot(0)), false)
  const warm = rig(t)
  const gate = await warm.run('pool-exec-gate', SHOW)
  assert.equal(gate.dir, join(warm.slot(0), 'node-compile-cache'))
  assert.equal(existsSync(warm.slot(0)), false)
})

test('a one-time checkout uses its own folder, which is gone after the job', LINUX, async t => {
  const r = rig(t)
  const commit = 'git -c user.name=t -c user.email=t@t commit -q --allow-empty -m work; ' + SHOW
  for (const [path, cmd] of [
    ['pool-exec', SHOW],
    ['remote-exec', SHOW],
    ['remote-exec', commit], // a job with a result: its $REMOTE_TMP stays until the result is collected
  ] as const) {
    const count = 'echo "entries=$(find "$NODE_COMPILE_CACHE" -type f | wc -l)"'
    const res = await r.run(path, `${cmd}; ${count}`)
    assert.equal(res.dir, join(res.remoteTmp, 'node-compile-cache'), path)
    assert.match(res.stdout, /^entries= *2$/m, path)
    assert.equal(existsSync(join(res.remoteTmp, 'node-compile-cache')), false, path)
    assert.equal(existsSync(join(res.remoteTmp, 'out.bundle')), cmd === commit)
  }
  // A gate that got no slot: the lock folder cannot be made.
  writeFileSync(`${r.at('tmp')}.kovo-gate-locks`, '')
  const gate = await r.run('gate', SHOW)
  assert.match(gate.stderr, /no slot acquired/)
  assert.equal(gate.dir, join(gate.remoteTmp, 'node-compile-cache'))
  assert.equal(existsSync(gate.remoteTmp), false)
  assert.equal(existsSync(r.at('home', SHARED)), false)
})

test(
  "a slot's folder is trimmed when the slot is given back, never by a run in it",
  LINUX,
  async t => {
    const r = rig(t)
    const other = join(r.slot(1), 'node-compile-cache')
    mkdirSync(join(r.slot(1), 'wt'), { recursive: true })
    const fill = (dir: string) =>
      `mkdir -p "${dir}/v" && for i in 1 2 3; do fallocate -l 180M "${dir}/v/0000000$i" && ` +
      `touch -d "2026-01-0$i" "${dir}/v/0000000$i"; done`
    execFileSync('sh', ['-c', fill(other)])
    // The gate runs the real fast-test runner at a 1 MB limit: in any other folder it would trim at its start.
    mkdirSync(r.at('suites'))
    writeFileSync(
      r.at('suites', 'one.test.ts'),
      "import { test } from 'node:test'\ntest('ok', () => {})\n",
    )
    const quarantine = r.at('q.json')
    writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const suite = `--suites-only --jobs 1 --tests-dir "${r.at('suites')}" --quarantine "${quarantine}"`
    const res = await r.run(
      'gate',
      `${fill('$NODE_COMPILE_CACHE')} && bash "${ROOT}/scripts/run-fast-tests.sh" ${suite} && ` +
        'echo "during=$(ls "$NODE_COMPILE_CACHE/v" | tr "\\n" " ")"',
      {
        KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB: '1',
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_CACHE_DIR: r.at('cache'),
      },
    )
    assert.match(res.stdout, /^during=00000001 00000002 00000003 $/m)
    assert.match(res.stderr, /node-compile-cache: evicting/)
    const own = join(r.slot(0), 'node-compile-cache')
    assert.deepEqual(readdirSync(join(own, 'v')), ['00000002', '00000003'], 'the oldest went')
    assert.deepEqual(readdirSync(join(other, 'v')), ['00000001', '00000002', '00000003'])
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
