/**
 * A remote job run-batch relaunches on a sibling after an infra exit (REMOTE_NODE_LOST / unreachable, exit 75) keeps
 * a live `worker-registry.json` row on this host (run-batch-failover-registry.mts), finalized when the relaunch ends.
 *
 * Real process, loopback only: `scripts/run-batch.mjs --pool remote` over a 2-node pool behind a PATH `ssh` shim.
 * node-a answers the load probe but drops the remote-exec preflight (ssh 255 -> remote-exec exit 75); node-b holds its
 * preflight open (`b-started`) until the test releases it, then drops too (the one retry's infra exit is final).
 *  - while node-b's remote-exec runs, the row says running on node-b (pid = that live local process, failoverFrom
 *    node-a, relaunchCount 1); once it exits the row is finalized (failed, exit 75), never left `running`;
 *  - a SIGTERM to run-batch while the relaunch runs finalizes the row too (no orphan `running` row);
 *  - unit: settle never clobbers a row another pid now owns, and a relaunch that already ended writes nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createFailoverRegistry,
  failoverRegistryKey,
} from '../scripts/lib/run-batch-failover-registry.mts'
import { upsertWorkerRegistry } from '../scripts/lib/worker-registry.mjs'
import { spawnDisposable } from './helpers/disposable.ts'
import { THE_TEST_RUNS } from './helpers/spawn-async.ts'

// kovo-dispatch-dag-lease ships no typings.
const { activeRegistryHolds } = (await import(
  '../scripts/lib/kovo-dispatch-dag-lease.mjs' as string
)) as {
  activeRegistryHolds(o: {
    repoRoot: string
    env: object
    self: { stream: string }
    targetRef: string
  }): unknown
}

// registerWorkerStart is outside worker-registry.d.mts's typed surface.
const { registerWorkerStart } = (await import('../scripts/lib/worker-registry.mjs' as string)) as {
  registerWorkerStart(info: object, deps: object): unknown
}

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const PROBE = `0 0 16 ${64 * GB_KB} ${48 * GB_KB} 1 1 0 0 ${500 * GB_KB} 0 0 0`
const STREAM = 'fo-stream'

type Row = Record<string, unknown>
const readRows = (dir: string): Record<string, Row> => {
  const path = join(dir, 'worker-registry.json')
  return existsSync(path)
    ? (JSON.parse(readFileSync(path, 'utf8')) as { workers: Record<string, Row> }).workers
    : {}
}
const pidAlive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

function fixture(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failover-row-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    assert.equal(
      spawnSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args]).status,
      0,
    )
  git('init', '-q')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'case "$*" in',
      '  *__KOVO_PREFLIGHT__=*)',
      '    case "$*" in *node-a*) exit 255 ;; esac',
      `    : > "${dir}/b-started"`,
      `    while [ ! -f "${dir}/release" ] && ${THE_TEST_RUNS}; do sleep 0.05; done`,
      '    exit 255 ;;',
      '  *__KOVO_REMOTE_RESULT_END__*) echo __KOVO_REMOTE_RESULT_END__; exit 0 ;;', // no finished results on the node
      'esac',
      `echo "${PROBE}"`,
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    HOME: dir, // the shared ssh mux dir stays inside the fixture
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_WORKER_REGISTRY: '1',
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'node-a', host: 'node-a' },
      { name: 'node-b', host: 'node-b' },
    ]),
    KOVO_POOL_OFF: '',
  })
  const jobs = join(dir, 'jobs.json')
  // node-a first: a lone eligible node, then node-b is the only sibling the retry may take.
  const job = {
    name: STREAM,
    kind: 'bench-scan',
    cmd: 'true',
    repoDir: repo,
    remoteBranch: `agents/${STREAM}`,
  }
  writeFileSync(jobs, JSON.stringify([{ ...job, nodes: ['node-a', 'node-b'] }]))
  const args = [
    RUN_BATCH,
    '--pool',
    'remote',
    '--pool-poll-sec',
    '1',
    '--jobs-file',
    jobs,
    '--log-dir',
    join(dir, 'logs'),
  ]
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: dir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout?.on('data', (c: Buffer) => (out += c))
  child.stderr?.on('data', (c: Buffer) => (out += c))
  const killer = setTimeout(() => child.kill('SIGKILL'), 40_000)
  const closed = new Promise<number | null>(r =>
    child.on('close', code => {
      clearTimeout(killer)
      r(code)
    }),
  )
  const until = async (what: string, ok: () => boolean) => {
    for (let i = 0; i < 600 && !ok(); i++) await new Promise(r => setTimeout(r, 50))
    assert.ok(ok(), `${what}:\n${out}`)
  }
  return { dir, child, closed, until, out: () => out }
}

/** The relaunched job's live row: node-b, a live local pid, failoverFrom node-a, relaunchCount 1. */
async function liveRelaunchRow(f: ReturnType<typeof fixture>): Promise<Row> {
  await f.until('node-b relaunch started', () => existsSync(join(f.dir, 'b-started')))
  assert.match(f.out(), new RegExp(`REMOTE_RETRY_SIBLING job=${STREAM} from=node-a to=node-b`))
  const row = readRows(f.dir)[STREAM]
  assert.ok(row, `failover row missing:\n${JSON.stringify(readRows(f.dir))}`)
  assert.equal(row.status, 'running')
  assert.equal(row.node, 'node-b')
  assert.equal(row.nodeHost, 'node-b')
  assert.equal(row.failoverFrom, 'node-a')
  assert.equal(row.relaunchCount, 1)
  assert.equal(row.branch, `agents/${STREAM}`)
  assert.equal(row.finishedAt, null)
  assert.ok(Number.isInteger(row.pid) && row.pid !== f.child.pid && pidAlive(row.pid as number))
  return row
}

test('failover relaunch: a live row on node-b while it runs, finalized when it exits', async t => {
  const f = fixture(t)
  const live = await liveRelaunchRow(f)
  writeFileSync(join(f.dir, 'release'), '')
  assert.equal(await f.closed, 75, f.out())
  const row = readRows(f.dir)[STREAM]
  assert.equal(row?.status, 'failed', JSON.stringify(row))
  assert.equal(row?.exitCode, 75)
  assert.equal(row?.pid, live.pid)
  assert.equal(typeof row?.finishedAt, 'string')
})

test('failover relaunch: SIGTERM to run-batch never leaves a running row', async t => {
  const f = fixture(t)
  await liveRelaunchRow(f)
  f.child.kill('SIGTERM')
  writeFileSync(join(f.dir, 'release'), '')
  assert.equal(await f.closed, 143, f.out())
  const row = readRows(f.dir)[STREAM]
  assert.equal(row?.status, 'failed', JSON.stringify(row))
  assert.equal(row?.exitCode, 143)
})

test('failover registry: replaces a reused key, never clobbers another pid, skips an ended relaunch', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failover-unit-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { KOVO_STATE_DIR: dir }
  const path = join(dir, 'worker-registry.json')
  const lines: string[] = []
  const reg = createFailoverRegistry({ env, stderr: { write: (s: string) => lines.push(s) } })
  assert.equal(failoverRegistryKey({ name: 'job-x' }), 'job-x')
  // An earlier local run's row under the same key: the relaunch row never inherits its worktree / title.
  upsertWorkerRegistry(path, 'job-x', {
    status: 'done',
    worktree: '/old',
    title: 'old',
    pid: process.pid,
  })
  const job = { name: 'job-x', state: 'running', child: { pid: process.pid } }
  reg.relaunched(job, { name: 'node-a' }, { name: 'node-b', host: 'b.example' })
  const row = readRows(dir)['job-x']
  assert.equal(row?.worktree, undefined)
  assert.equal(row?.title, undefined)
  assert.equal(row?.nodeHost, 'b.example')
  // Another live pid took the key over: settle leaves its row untouched and says so.
  upsertWorkerRegistry(path, 'job-x', { status: 'running', pid: process.ppid })
  reg.settle(job, 0)
  assert.equal(readRows(dir)['job-x']?.status, 'running')
  assert.match(lines.join(''), /owned by another pid/)
  reg.close(143) // already settled: nothing left to finalize
  // A relaunch whose spawn failed already ended: no row is written.
  reg.relaunched(
    { name: 'job-y', state: 'done', child: { pid: process.pid } },
    { name: 'a' },
    { name: 'b' },
  )
  assert.equal(readRows(dir)['job-y'], undefined)
})

test('activeRegistryHolds: a failover row running on a pool node holds no local worktree (never fails closed)', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failover-holds-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(spawnSync('git', ['init', '-q', dir]).status, 0)
  const path = join(dir, 'worker-registry.json')
  upsertWorkerRegistry(path, STREAM, {
    status: 'running',
    node: 'node-b',
    pid: process.pid,
    branch: `agents/${STREAM}`,
  })
  const holds = activeRegistryHolds({
    repoRoot: dir,
    env: { KOVO_STATE_DIR: dir },
    self: { stream: 'other' },
    targetRef: 'HEAD',
  })
  assert.deepEqual(holds, new Map())
})

test('activeRegistryHolds: a local restart of a stream with a finished failover row still holds its files', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failover-local-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (cwd: string, ...args: string[]) =>
    assert.equal(
      spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).status,
      0,
      args.join(' '),
    )
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(
    repo,
    '-c',
    'user.email=t@t',
    '-c',
    'user.name=t',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'base',
  )
  const wt = join(dir, STREAM) // local worktree basename == stream == failoverRegistryKey
  git(repo, 'worktree', 'add', '-q', '-b', `agents/${STREAM}`, wt)
  writeFileSync(join(wt, 'held.ts'), 'x\n')
  const env = { KOVO_STATE_DIR: dir, NODE_TEST_CONTEXT: 'child' }
  const path = join(dir, 'worker-registry.json')
  // A failover relaunch of the same stream that already finished (kept for the prune window).
  upsertWorkerRegistry(
    path,
    STREAM,
    {
      stream: STREAM,
      node: 'node-b',
      nodeHost: 'node-b',
      failoverFrom: 'node-a',
      relaunchCount: 1,
      status: 'failed',
    },
    { replace: true },
  )
  const handle = registerWorkerStart(
    { worktree: wt, opts: { mode: 'implement', tier: 'x' }, model: 'm' },
    { env, stderr: { write: () => true } },
  )
  assert.ok(handle)
  const row = readRows(dir)[STREAM]
  assert.equal(row?.status, 'running')
  assert.equal(row?.node, undefined, 'a local start never inherits the failover row node')
  assert.equal(row?.failoverFrom, undefined)
  const holds = activeRegistryHolds({
    repoRoot: repo,
    env,
    self: { stream: 'other' },
    targetRef: 'main',
  })
  assert.deepEqual(holds, new Map([['held.ts', [STREAM]]]))
})

test('activeRegistryHolds: a running row naming both a node and a local worktree is read, never skipped', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-failover-mixed-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(spawnSync('git', ['init', '-q', dir]).status, 0)
  upsertWorkerRegistry(join(dir, 'worker-registry.json'), STREAM, {
    status: 'running',
    node: 'node-b',
    pid: process.pid,
    worktree: join(dir, 'gone'),
  })
  const holds = activeRegistryHolds({
    repoRoot: dir,
    env: { KOVO_STATE_DIR: dir },
    self: { stream: 'other' },
    targetRef: 'HEAD',
  })
  assert.equal(holds, null, 'an unreadable local worktree fails closed')
})
