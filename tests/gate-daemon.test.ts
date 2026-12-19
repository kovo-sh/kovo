/**
 * Resident gate daemon (scripts/lib/gate-daemon-server.mts + gate-daemon-client.mts): warm blob-AST hits match the
 * cold path byte-for-byte, checker skew re-forks fail-closed, concurrent trees never bleed, a wedged daemon falls
 * back cold within the liveness window, and the real client CLI auto-spawns / retires a real daemon process.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  defaultGateDaemonClientOptions,
  runViaGateDaemon,
  shutdownGateDaemon,
  type GateDaemonClientOptions,
} from '../scripts/lib/gate-daemon-client.mts'
import {
  computeGateCheckerIdentity,
  createGateDaemonContext,
  defaultGateCheckerFiles,
  handleGateRequest,
  type GateCheckOutput,
  type GateCheckRequest,
} from '../scripts/lib/gate-daemon-server.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLIENT_CLI = join(REPO, 'scripts', 'lib', 'gate-daemon-client.mts')
const PATHS = ['src/a.ts', 'src/b.mts']

interface Fixture {
  repo: string
  treeA: string
  treeB: string
  opts: GateDaemonClientOptions
}

function git(repo: string, args: readonly string[]): string {
  return execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).trim()
}

function writeTree(repo: string, files: Record<string, string>): string {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git(repo, ['add', '-A'])
  return git(repo, ['write-tree'])
}

function daemonAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw error
  }
}

async function waitGone(pid: number): Promise<boolean> {
  const deadline = Date.now() + 3_000
  while (daemonAlive(pid)) {
    if (Date.now() > deadline) return false
    await new Promise(r => setTimeout(r, 20))
  }
  return true
}

function setup(t: TestContext, extraChecker: readonly string[] = []): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'kovo-gd-'))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, ['init', '-q'])
  const treeA = writeTree(repo, {
    'src/a.ts': "import { b } from './b.mts'\nexport const a: number = b + 1\n",
    'src/b.mts': "export const b = 1\nexport * from './c.ts'\n",
    'README.md': 'not a script\n',
  })
  const treeB = writeTree(repo, {
    'src/a.ts': "import fs from 'node:fs'\nexport const a = (\n",
    'src/b.mts': "export const b = await import('./d.ts')\nlet = ;\n",
  })
  const base = defaultGateDaemonClientOptions({})
  const sockDir = join(root, 'sock')
  mkdirSync(sockDir, { mode: 0o700 })
  const socketPath = join(sockDir, 'gd.sock')
  const opts: GateDaemonClientOptions = {
    ...base,
    socketPath,
    livenessTimeoutMs: 2_000,
    spawn: {
      kind: 'auto',
      serverEntry: join(REPO, 'scripts', 'lib', 'gate-daemon-server.mts'),
      logPath: join(sockDir, 'gd.log'),
    },
    checkerFiles: [...defaultGateCheckerFiles(), ...extraChecker],
  }
  t.after(async () => {
    const pid = await shutdownGateDaemon(socketPath, 1_000)
    if (pid !== null) assert.ok(await waitGone(pid), `daemon ${pid} did not retire`)
    rmSync(root, { recursive: true, force: true })
  })
  return { repo, treeA, treeB, opts }
}

async function coldOutput(f: Fixture, treeSha: string): Promise<GateCheckOutput> {
  const identity = computeGateCheckerIdentity(f.opts.checkerFiles)
  const request: GateCheckRequest = { repoRoot: f.repo, treeSha, paths: PATHS }
  const res = await handleGateRequest(createGateDaemonContext(identity, 1 << 20), {
    op: 'check',
    identity,
    heartbeatMs: 0,
    request,
  })
  assert.equal(res.kind, 'ok', JSON.stringify(res))
  return res.kind === 'ok' ? res.output : assert.fail('unreachable')
}

test('warm blob-AST hit returns output identical to cold execution', async t => {
  const f = setup(t)
  const request = { repoRoot: f.repo, treeSha: f.treeA, paths: PATHS }
  const first = await runViaGateDaemon(request, f.opts)
  assert.equal(first.path, 'daemon', JSON.stringify(first))
  assert.equal(first.counters['gate_daemon.blob_ast_hits'], 0)
  const warm = await runViaGateDaemon(request, f.opts)
  assert.equal(warm.path, 'daemon')
  assert.equal(warm.counters['gate_daemon.blob_ast_hits'], PATHS.length)
  assert.equal(warm.counters['gate_daemon.tree_context_hits'], 1)
  const cold = await coldOutput(f, f.treeA)
  assert.deepEqual(warm.output, cold)
  assert.deepEqual(first.output, cold)
  assert.deepEqual(
    cold.files.map(r => r.importSpecifiers),
    [['./b.mts'], ['./c.ts']],
  )
  assert.deepEqual(
    cold.files.map(r => r.diagnostics.length),
    [0, 0],
  )
})

test('checker skew rejects fail-closed and re-forks a fresh daemon', async t => {
  const checkerDir = mkdtempSync(join(tmpdir(), 'kovo-gd-checker-'))
  t.after(() => rmSync(checkerDir, { recursive: true, force: true }))
  const checker = join(checkerDir, 'checker.mts')
  writeFileSync(checker, 'export const rule = 1\n')
  const f = setup(t, [checker])
  const request = { repoRoot: f.repo, treeSha: f.treeA, paths: PATHS }
  const first = await runViaGateDaemon(request, f.opts)
  assert.equal(first.path, 'daemon')
  const stalePid = first.path === 'daemon' ? first.daemonPid : -1

  // A daemon booted under another identity never serves the request, even with a warm cache.
  const before = computeGateCheckerIdentity(f.opts.checkerFiles)
  writeFileSync(checker, 'export const rule = 2\n')
  const after = computeGateCheckerIdentity(f.opts.checkerFiles)
  assert.notEqual(after.checkerTreeOid, before.checkerTreeOid)
  const staleCtx = createGateDaemonContext(before, 1 << 20)
  const direct = await handleGateRequest(staleCtx, {
    op: 'check',
    identity: after,
    heartbeatMs: 0,
    request,
  })
  assert.equal(direct.kind, 'reject')

  const second = await runViaGateDaemon(request, f.opts)
  assert.equal(second.path, 'daemon', JSON.stringify(second))
  assert.ok(second.path === 'daemon' && second.reforked && second.daemonPid !== stalePid)
  assert.equal(second.counters['gate_daemon.daemon_staleness_reforks'], 1)
  assert.equal(
    second.counters['gate_daemon.blob_ast_hits'],
    0,
    'the re-forked daemon starts with an empty cache',
  )
  assert.ok(await waitGone(stalePid), 'the skewed daemon retired')
  assert.deepEqual(second.output, await coldOutput(f, f.treeA))
})

test('concurrent requests against two trees have zero cross-tree bleed', async t => {
  const f = setup(t)
  await runViaGateDaemon({ repoRoot: f.repo, treeSha: f.treeA, paths: PATHS }, f.opts)
  const trees = [f.treeA, f.treeB, f.treeA, f.treeB, f.treeB, f.treeA, f.treeB, f.treeA]
  const runs = await Promise.all(
    trees.map(treeSha => runViaGateDaemon({ repoRoot: f.repo, treeSha, paths: PATHS }, f.opts)),
  )
  const coldA = await coldOutput(f, f.treeA)
  const coldB = await coldOutput(f, f.treeB)
  assert.notDeepEqual(coldA, coldB)
  assert.ok(coldB.files.every(r => r.diagnostics.length > 0))
  runs.forEach((run, i) => {
    assert.equal(run.path, 'daemon', JSON.stringify(run))
    assert.deepEqual(run.output, trees[i] === f.treeA ? coldA : coldB)
    assert.equal(run.counters['gate_daemon.cross_tree_bleed'], 0)
  })
  const tail = await runViaGateDaemon({ repoRoot: f.repo, treeSha: f.treeB, paths: PATHS }, f.opts)
  assert.equal(tail.counters['gate_daemon.cross_tree_bleed'], 0)
  assert.ok(tail.counters['gate_daemon.blob_ast_hits'] > 0)
})

test('a path outside the tree or without a script extension fails closed', async t => {
  const f = setup(t)
  const identity = computeGateCheckerIdentity(f.opts.checkerFiles)
  const ctx = createGateDaemonContext(identity, 1 << 20)
  const check = (paths: string[]) =>
    handleGateRequest(ctx, {
      op: 'check',
      identity,
      heartbeatMs: 0,
      request: { repoRoot: f.repo, treeSha: f.treeB, paths },
    })
  assert.deepEqual(await check(['missing.ts']), {
    kind: 'error',
    pid: process.pid,
    code: 'path_not_in_tree',
    message: `missing.ts is not a blob in tree ${f.treeB}`,
  })
  const notScript = await check(['README.md'])
  assert.equal(notScript.kind === 'error' && notScript.code, 'unsupported_script_kind')
  const notTree = await handleGateRequest(ctx, {
    op: 'check',
    identity,
    heartbeatMs: 0,
    request: {
      repoRoot: f.repo,
      treeSha: git(f.repo, ['hash-object', '-w', join(f.repo, 'README.md')]),
      paths: PATHS,
    },
  })
  assert.equal(notTree.kind === 'error' && notTree.code, 'bad_request')
  await assert.rejects(
    runViaGateDaemon({ repoRoot: f.repo, treeSha: f.treeA, paths: ['missing.ts'] }, f.opts),
    /path_not_in_tree/,
  )
})

test('a byte-bounded cache evicts with telemetry and still matches cold output', async t => {
  const f = setup(t)
  const identity = computeGateCheckerIdentity(f.opts.checkerFiles)
  const ctx = createGateDaemonContext(identity, 700)
  for (const treeSha of [f.treeA, f.treeB, f.treeA]) {
    const res = await handleGateRequest(ctx, {
      op: 'check',
      identity,
      heartbeatMs: 0,
      request: { repoRoot: f.repo, treeSha, paths: PATHS },
    })
    assert.equal(res.kind, 'ok')
    if (res.kind === 'ok') assert.deepEqual(res.output, await coldOutput(f, treeSha))
  }
  const stats = await handleGateRequest(ctx, { op: 'stats' })
  assert.ok(
    stats.kind === 'stats' &&
      stats.counters['gate_daemon.lru_evictions'] > 0 &&
      stats.cachedBytes <= 700,
  )
})

const WEDGED_DAEMON = `
const { createServer } = require('node:net')
const server = createServer(() => {})
server.listen(process.argv[1], () => process.stdout.write('ready\\n'))
`

test('a wedged daemon trips the liveness timeout and falls back cold', async t => {
  const f = setup(t)
  const { child } = spawnDisposable(t, process.execPath, ['-e', WEDGED_DAEMON, f.opts.socketPath], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  await new Promise<void>(done => child.stdout?.once('data', () => done()))
  const started = Date.now()
  const run = await runViaGateDaemon(
    { repoRoot: f.repo, treeSha: f.treeB, paths: PATHS },
    { ...f.opts, livenessTimeoutMs: 300 },
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'liveness-timeout',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
  assert.equal(run.path, 'cold')
  assert.equal(run.path === 'cold' && run.reason, 'liveness_timeout')
  assert.deepEqual(run.output, await coldOutput(f, f.treeB))
  assert.equal(
    existsSync(f.opts.socketPath),
    false,
    'the wedged socket path is released for a re-fork',
  )
})

test('a signaled git blob reader yields no check result even after writing complete output', t => {
  const f = setup(t)
  const bin = join(dirname(f.repo), 'bin')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'git'),
    `#!/bin/sh
export PATH="$GATE_DAEMON_TEST_GIT_PATH"
if [ "$3" = cat-file ] && [ "$4" = --batch ]; then
  git "$@" || exit "$?"
  kill -TERM "$$"
fi
exec git "$@"
`,
    { mode: 0o700 },
  )
  const check = spawnSync(
    process.execPath,
    [
      CLIENT_CLI,
      '--socket',
      f.opts.socketPath,
      '--no-spawn',
      '--repo',
      f.repo,
      '--tree',
      f.treeB,
      ...PATHS.flatMap(p => ['--path', p]),
    ],
    {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
        GATE_DAEMON_TEST_GIT_PATH: process.env.PATH,
      },
    },
  )
  assert.ifError(check.error)
  assert.equal(check.status, 1, check.stderr)
  assert.equal(check.stdout, '')
  assert.match(check.stderr, /git cat-file: killed by SIGTERM/)
})

test('client CLI auto-spawns a real daemon, then --shutdown retires it', async t => {
  const f = setup(t)
  const cli = async (
    args: readonly string[],
  ): Promise<{ code: number; stdout: string; stderr: string }> => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [CLIENT_CLI, '--socket', f.opts.socketPath, ...args],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
    const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
    return { code: code ?? -1, stdout, stderr }
  }
  const check = await cli([
    '--repo',
    f.repo,
    '--tree',
    f.treeB,
    ...PATHS.flatMap(p => ['--path', p]),
  ])
  assert.equal(check.code, 0, check.stderr)
  const run = JSON.parse(check.stdout) as {
    path: string
    daemonPid: number
    output: GateCheckOutput
  }
  assert.equal(run.path, 'daemon')
  assert.deepEqual(run.output, await coldOutput(f, f.treeB))
  assert.match(check.stderr, /"event":"gate_daemon.counters"/)
  const down = await cli(['--shutdown'])
  assert.equal(down.code, 0, down.stderr)
  assert.deepEqual(JSON.parse(down.stdout), { shutdown: true, pid: run.daemonPid })
  assert.ok(await waitGone(run.daemonPid))
  assert.equal(existsSync(f.opts.socketPath), false)
})
