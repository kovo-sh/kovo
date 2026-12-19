/**
 * QA bug hunt f25ef5ceb (merge-ops P2s):
 *   1. A red-revert attempt the daemon's stop signal killed (a probe / the gate child SIGTERMed) has no verdict: it is
 *      ledgered INTERRUPTED (the shared classifier's transient no_verdict) and the next wake re-attempts the same lock,
 *      instead of a terminal FAIL_CLOSED that leaves the train idling on red main forever. Clean twin: the same failure
 *      without a stop stays terminal.
 *   2. The gate-daemon client's wedged-socket release is a compare-and-swap on the socket file it observed: a daemon
 *      that rebinds the path between that observation and the release keeps its fresh socket.
 * Real git fixture + real merge-batch.mjs child for the retried landing; a real wedged daemon process on a unix socket.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultGateDaemonClientOptions,
  runViaGateDaemon,
} from '../scripts/lib/gate-daemon-client.mts'
import { attemptRedRevert, defaultRedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { acquireQueueLock } = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href
)) as { acquireQueueLock: (path: string, wait: number) => { release(): void } | null }
const A = 'tests/a.test.ts'
const RUNNER = [
  '#!/usr/bin/env bash',
  'rc=0',
  'for f in ${2//,/ }; do',
  '  if [ -f "broken/$(basename "$f")" ]; then echo "TEST_FAIL $f: 1 of 1 test(s) failed: boom"; rc=1',
  '  else echo "PASS $f:"; fi',
  'done',
  'exit $rc',
  '',
].join('\n')

type Deps = Awaited<ReturnType<typeof defaultRedRevertDeps>>

/** One red main (agents/bad merged), a ci_check lock on it, and attemptRedRevert with production deps. */
function redMain(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-qa-f25ef5ceb-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(state, 'tmp'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_BATCH_GATE_CMD: `bash scripts/run-fast-tests.sh --files ${A}`,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_LOCK_WAIT_SEC: '0',
    KOVO_MERGE_AUTO_PUSH: '0',
  }
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  write('.gitignore', '/build/\n/.kovo/\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const green = git('rev-parse', 'main')
  git('checkout', '-q', '-b', 'agents/bad', 'main')
  write('broken/a.test.ts', 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'agents/bad #1')
  const head = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/bad (merge batch)', 'agents/bad')
  const red = git('rev-parse', 'main')
  const queueFile = join(state, 'merge-train-queue.json')
  const lockFile = join(state, 'main-red.lock')
  const ticket = {
    branch: 'agents/bad',
    sha: head,
    state: 'landed',
    status: 'MERGED',
    landedSha: red,
  }
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [ticket] }),
  )
  writeFileSync(
    lockFile,
    `locked_at=2026-12-15T00:00:00Z\nbase=main\nsha=${red}\n` +
      `reason=CI verify.yml run #9 concluded failure on main\nsource=ci_check\nfailed_tests=${A}\n`,
  )
  const heal = {
    version: 1,
    consecutive: 1,
    runs: {},
    lastGreen: { runId: '1', sha: green, at: '' },
  }
  writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(heal))
  const lines: string[] = []
  /** One wake: `patch` may swap production deps for ones that fire `stop` (the daemon's abort) mid-attempt. */
  const attempt = async (patch: (deps: Deps, stop: () => void) => Partial<Deps> = () => ({})) => {
    const prev = { ...process.env }
    Object.assign(process.env, env)
    try {
      const ac = new AbortController()
      const deps = await defaultRedRevertDeps(
        { repo, base: 'main', remoteGate: 'local', push: false },
        {
          lockFile,
          stateDir: state,
          queueFile,
          env,
          acquireLock: () => acquireQueueLock(join(state, 'merge-queue.lock'), 0),
          log: line => lines.push(line),
          abortSignal: ac.signal,
        },
      )
      return await attemptRedRevert({ ...deps, ...patch(deps, () => ac.abort()) })
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in prev)) delete process.env[k]
      Object.assign(process.env, prev)
    }
  }
  const ticketState = () =>
    (JSON.parse(readFileSync(queueFile, 'utf8')).entries as { state: string }[])[0]?.state
  return { git, red, attempt, ticketState, lockFile, lines }
}

/** The gate child SIGTERMed by the stop before it pushed: no verdict row, the base never moved. */
const killedGate = (_deps: Deps, stop: () => void): Partial<Deps> => ({
  runMergeBatch: async () => {
    stop()
    return { verdict: 'unreported', status: 'INVALID_SUMMARY rc=143 no summary', sha: '', note: '' }
  },
})

test('a stop-killed red-revert gate is ledgered INTERRUPTED and retried on the next pass', async t => {
  const f = redMain(t)
  const first = await f.attempt(killedGate)
  assert.ok(
    first && first.outcome === 'INTERRUPTED',
    `${JSON.stringify(first)}\n${f.lines.join('\n')}`,
  )
  assert.equal(first.reason, 'land_failed')
  assert.equal(f.git('rev-parse', 'main'), f.red, 'main still red')
  assert.equal(f.ticketState(), 'landed')
  const second = await f.attempt()
  assert.ok(
    second !== null,
    'the interrupted attempt was treated as final: the lock is never retried',
  )
  assert.equal(second.outcome, 'REVERTED', `${JSON.stringify(second)}\n${f.lines.join('\n')}`)
  assert.ok(!existsSync(f.lockFile), 'the retried landing cleared the validated lock')
  assert.equal(f.ticketState(), 'failed', 'culprit ticket re-opened')
})

test('a stop-killed bisect probe is ledgered INTERRUPTED and retried on the next pass', async t => {
  const f = redMain(t)
  const first = await f.attempt((_deps, stop) => ({
    rerunOnBase: async () => {
      stop()
      return { kind: 'inconclusive', fault: 'crash', detail: 'killed by SIGTERM' }
    },
  }))
  assert.ok(
    first && first.outcome === 'INTERRUPTED',
    `${JSON.stringify(first)}\n${f.lines.join('\n')}`,
  )
  assert.equal(first.reason, 'inconclusive')
  const second = await f.attempt()
  assert.ok(
    second && second.outcome === 'REVERTED',
    `${JSON.stringify(second)}\n${f.lines.join('\n')}`,
  )
})

test('clean twin: the same no-row gate failure without a stop stays terminal (never re-bisected)', async t => {
  const f = redMain(t)
  const first = await f.attempt(deps => killedGate(deps, () => {}))
  assert.ok(
    first && first.outcome === 'FAIL_CLOSED',
    `${JSON.stringify(first)}\n${f.lines.join('\n')}`,
  )
  assert.equal(first.reason, 'land_failed')
  assert.equal(await f.attempt(), null, 'a terminal record is attempted once')
})

/** A wedged daemon that, on its first connection, hands the path to a (silent) successor socket bound in its place. */
const REBINDING_WEDGED_DAEMON = `
const { createServer } = require('node:net')
const { unlinkSync } = require('node:fs')
const path = process.argv[1]
const first = createServer(() => {
  unlinkSync(path)
  createServer(() => {}).listen(path, () => process.stdout.write('rebound\\n'))
})
first.listen(path, () => process.stdout.write('ready\\n'))
`

test('a socket rebound between the wedge check and the release survives', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-qa-f25ef5ceb-gd-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'src'), { recursive: true })
  execFileSync('git', ['-C', repo, 'init', '-q'])
  writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
  execFileSync('git', ['-C', repo, 'add', '-A'])
  const treeSha = execFileSync('git', ['-C', repo, 'write-tree'], { encoding: 'utf8' }).trim()
  const sockDir = join(root, 'sock')
  mkdirSync(sockDir, { mode: 0o700 })
  const socketPath = join(sockDir, 'gd.sock')
  const { child } = spawnDisposable(
    t,
    process.execPath,
    ['-e', REBINDING_WEDGED_DAEMON, socketPath],
    {
      stdio: ['ignore', 'pipe', 'inherit'],
    },
  )
  const out: string[] = []
  child.stdout?.on('data', (b: Buffer) => out.push(b.toString()))
  const waitFor = async (word: string) => {
    while (!out.join('').includes(word)) await new Promise(r => setTimeout(r, 10))
  }
  await waitFor('ready')
  const wedgedIno = lstatSync(socketPath).ino
  const run = await runViaGateDaemon(
    { repoRoot: repo, treeSha, paths: ['src/a.ts'] },
    {
      ...defaultGateDaemonClientOptions({}),
      socketPath,
      livenessTimeoutMs: 300,
      spawn: { kind: 'never' },
    },
  )
  await waitFor('rebound')
  assert.equal(run.path === 'cold' && run.reason, 'liveness_timeout', JSON.stringify(run))
  assert.match(run.path === 'cold' ? run.detail : '', /socket successor_kept/)
  assert.ok(
    existsSync(socketPath),
    'the successor socket path was unlinked by the wedged-socket release',
  )
  assert.notEqual(
    lstatSync(socketPath).ino,
    wedgedIno,
    'the path names the successor, not the wedged socket',
  )
  await new Promise<void>((done, fail) => {
    const s = createConnection(socketPath)
    s.once('connect', () => (s.destroy(), done()))
    s.once('error', fail)
  })
})
