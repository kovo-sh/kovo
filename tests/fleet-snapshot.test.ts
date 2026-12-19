import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'fleet-snapshot.mts')

interface SnapshotSection {
  present?: boolean
  reason?: string | null
}
interface FleetSnapshotModule {
  FLEET_SNAPSHOT_SCHEMA: string
  collectFleetSnapshot(opts: {
    stateDir: string
    repoDir: string
    readFile: (p: string) => string
    exec: (cmd: string, args: string[]) => { status: number; stdout: string; stderr: string }
    env: Record<string, string | undefined>
  }): {
    errors: { section: string; message: string }[]
    git: { repoDir: string; originMain: string | null; main: string | null } | null
    redLock: SnapshotSection | null
    waves: SnapshotSection | null
  }
}
const { collectFleetSnapshot, FLEET_SNAPSHOT_SCHEMA } = (await import(
  pathToFileURL(SCRIPT).href
)) as FleetSnapshotModule
// readQueue rejects any other schema, so a drift here fails the populated-state tests loudly.
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const SHA_C = 'c'.repeat(40)

/**
 * Hermetic child env: no inherited KOVO_* (pool registry / state overrides) or GIT_* (GIT_DIR etc.) leaks into the
 * fixture run, and GIT_CEILING_DIRECTORIES stops repo discovery at the tmp root so a stray ancestor `.git` (e.g. in
 * $HOME when TMPDIR lives under it) can never answer `git rev-parse` for a non-repo fixture dir.
 */
function childEnv(): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (!k.startsWith('KOVO_') && !k.startsWith('GIT_') && v !== undefined) env[k] = v
  env.GIT_CEILING_DIRECTORIES = realpathSync(tmpdir())
  return env
}

function runCli(args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env: childEnv() })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

function withFixture(fn: (dir: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-snapshot-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const writeJson = (file: string, data: unknown) => {
  mkdirSync(join(file, '..'), { recursive: true })
  writeFileSync(file, JSON.stringify(data))
}

/** A PID that certainly exited (a reaped child), so its DAG run reads as stale. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''])
  assert.ok(r.pid && r.pid > 0)
  return r.pid
}

function populate(state: string, repo: string) {
  const now = Date.now()
  writeJson(join(state, 'pool-leases.json'), {
    version: 2,
    lastPlacedAt: {},
    gateDemand: null,
    leases: [
      {
        id: 'pl-live-1',
        pid: process.pid,
        pidStart: null,
        pgid: null,
        caller: 'test',
        node: 'kovo-worker-2',
        jobKind: 'coding-worker',
        cores: 4,
        ramGb: 5,
        containers: 0,
        startedAt: now,
        renewedAt: now,
        ttlMs: 600_000,
        expiresAt: now + 600_000,
      },
    ],
  })
  writeJson(join(state, 'dag-runs', 'run-live', 'meta.json'), {
    version: 1,
    runId: 'run-live',
    pid: process.pid,
    startTs: now,
    repo,
    ownerRoom: null,
    baseRef: 'main',
    waveTitle: 'wave-7',
    appendDeadlineTs: null,
    closed: false,
    closedTs: null,
    nodes: [
      { id: 'n1', stream: 's1', status: 'ok', lease: null, dependsOn: [] },
      { id: 'n2', stream: 's2', status: 'active', lease: null, dependsOn: ['n1'] },
      { id: 'n3', stream: 's3', status: 'pending', lease: null, dependsOn: ['n2'] },
    ],
  })
  writeJson(join(state, 'dag-runs', 'run-dead', 'meta.json'), {
    version: 1,
    runId: 'run-dead',
    pid: deadPid(),
    closed: false,
    nodes: [{ id: 'x', stream: 'x', status: 'active', lease: null, dependsOn: [] }],
  })
  writeFileSync(
    join(state, 'main-red.lock'),
    'locked_at=2026-12-12T08:00:00Z\nbase=main\nsha=deadbeef\nreason=CI verify.yml run #42 concluded failure on main\n' +
      'source=ci_check\nfailed_jobs=gate\nfailed_tests=tests/a.test.ts\n',
  )
  const entry = (branch: string, sha: string, state: string) => ({
    branch,
    sha,
    state,
    priority: 'normal',
    attempts: 0,
  })
  writeJson(join(state, 'merge-train-queue.json'), {
    schema: QUEUE_SCHEMA,
    updatedAt: null,
    entries: [
      entry('agents/q1', SHA_A, 'queued'),
      entry('agents/q2', SHA_B, 'in_flight'),
      entry('agents/done', SHA_C, 'landed'),
    ],
  })
  writeJson(join(state, 'wave-ledger.json'), {
    waves: [
      { id: 'w1', status: 'ready' },
      { id: 'w2', status: 'running' },
    ],
  })
}

function gitRepoWithOrigin(dir: string): string {
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8', env: childEnv() })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  mkdirSync(dir, { recursive: true })
  git('init', '-q', '-b', 'main')
  git(
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'init',
  )
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  return git('rev-parse', '--short', 'HEAD')
}

test('fleet-snapshot: empty state prints a clean all-quiet readout and exits 0', () => {
  withFixture(dir => {
    const state = join(dir, 'state')
    mkdirSync(state)
    const r = runCli(['--state-dir', state, '--repo', dir])
    assert.equal(r.code, 0, r.stderr)
    const lines = r.stdout.trimEnd().split('\n')
    assert.ok(lines.length <= 15, `readout is ${lines.length} lines`)
    assert.match(r.stdout, /^main {6}origin\/main=none · main=none$/m)
    assert.match(r.stdout, /^red-lock {2}CLEAR$/m)
    assert.match(r.stdout, /^pool {6}0 leases · 0 cores/m)
    assert.match(r.stdout, /^ {2}nodes {3}local idle · kovo-worker-1 idle/m)
    assert.match(r.stdout, /^dag {7}0 live · 0 stale · 0 closed/m)
    assert.match(r.stdout, /^train {5}depth 0 · none$/m)
    assert.match(r.stdout, /^waves {5}no wave-ledger\.json$/m)
    assert.match(r.stdout, /^backlog {3}empty$/m)
    assert.doesNotMatch(r.stdout, /^errors/m)
  })
})

test('fleet-snapshot: reports live DAG, red lock, queued train, pool lease, ready waves and origin/main', () => {
  withFixture(dir => {
    const state = join(dir, 'state')
    const repo = join(dir, 'repo')
    const head = gitRepoWithOrigin(repo)
    populate(state, repo)
    const r = runCli(['--state-dir', state, '--repo', repo])
    assert.equal(r.code, 0, r.stderr)
    assert.ok(r.stdout.trimEnd().split('\n').length <= 15)
    assert.match(r.stdout, new RegExp(`^main {6}origin/main=${head} · main=${head}$`, 'm'))
    assert.match(
      r.stdout,
      /^red-lock {2}RED since 2026-12-12T08:00:00Z sha=deadbeef source=ci_check · CI verify\.yml run #42 .*failed_jobs=gate; failed_tests=tests\/a\.test\.ts$/m,
    )
    assert.match(r.stdout, /^pool {6}1 leases · 4 cores · 5 GB/m)
    assert.match(r.stdout, /kovo-worker-2 1j\/4c \(coding-worker\)/)
    assert.match(
      r.stdout,
      /^dag {7}1 live · 1 stale · 0 closed · live nodes: ok 1 · active 1 · pending 1$/m,
    )
    assert.match(r.stdout, new RegExp(`^ {2}live {4}run-live "wave-7" pid=${process.pid} `, 'm'))
    assert.match(r.stdout, /^train {5}depth 2 · queued 1 · in_flight 1 · landed 1$/m)
    assert.match(r.stdout, /^ {2}pending agents\/q1@aaaaaaaaa, agents\/q2@bbbbbbbbb\*$/m)
    assert.match(r.stdout, /^waves {5}1 ready of 2 · ready 1 · running 1$/m)
    assert.match(r.stdout, /^ {2}ready {3}w1$/m)
  })
})

test('fleet-snapshot --json emits the full v1 document', () => {
  withFixture(dir => {
    const state = join(dir, 'state')
    populate(state, dir)
    const r = runCli(['--json', '--state-dir', state, '--repo', dir])
    assert.equal(r.code, 0, r.stderr)
    const s = JSON.parse(r.stdout)
    assert.equal(s.schema, FLEET_SNAPSHOT_SCHEMA)
    assert.ok(!Number.isNaN(Date.parse(s.generatedAt)))
    assert.deepEqual(Object.keys(s).sort(), [
      'backlog',
      'dag',
      'errors',
      'generatedAt',
      'git',
      'pool',
      'radar',
      'redLock',
      'schema',
      'stateDir',
      'train',
      'waves',
    ])
    assert.deepEqual(s.errors, [])
    assert.deepEqual(s.radar?.alerts, [])
    assert.deepEqual(s.git, { repoDir: dir, originMain: null, main: null })
    assert.equal(s.redLock.present, true)
    assert.deepEqual(s.redLock.failedJobs, ['gate'])
    assert.deepEqual(
      s.pool.nodes.map((n: { name: string }) => n.name),
      ['local', 'kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'],
    )
    assert.deepEqual(s.pool.totals, { leases: 1, cores: 4, ramGb: 5, containers: 0 })
    assert.equal(s.dag.live, 1)
    assert.equal(s.dag.stale, 1)
    assert.deepEqual(
      s.dag.runs.map((x: { runId: string; state: string }) => [x.runId, x.state]),
      [
        ['run-dead', 'stale'],
        ['run-live', 'live'],
      ],
    )
    assert.equal(s.train.depth, 2)
    assert.equal(s.train.entries.length, 3)
    assert.deepEqual(s.waves.ready, ['w1'])
  })
})

test('fleet-snapshot: a corrupt merge-train queue is surfaced in errors and exits 1, other sections still report', () => {
  withFixture(dir => {
    const state = join(dir, 'state')
    mkdirSync(state)
    writeFileSync(
      join(state, 'merge-train-queue.json'),
      JSON.stringify({ schema: 'other', entries: [] }),
    )
    const r = runCli(['--json', '--state-dir', state, '--repo', dir])
    assert.equal(r.code, 1)
    const s = JSON.parse(r.stdout)
    assert.equal(s.train, null)
    assert.equal(s.errors.length, 1)
    assert.equal(s.errors[0].section, 'train')
    assert.match(s.errors[0].message, /unexpected schema/)
    assert.equal(s.redLock.present, false)
    const human = runCli(['--state-dir', state, '--repo', dir])
    assert.equal(human.code, 1)
    assert.match(human.stdout, /^train {5}unavailable \(merge-train queue .*unexpected schema/m)
    assert.match(human.stdout, /^errors {4}train: /m)
  })
})

test('fleet-snapshot: unknown argument is a usage error (exit 2)', () => {
  const r = runCli(['--bogus'])
  assert.equal(r.code, 2)
  assert.match(r.stderr, /unknown argument "--bogus"/)
})

test('collectFleetSnapshot uses the injected readFile/exec seams', () => {
  withFixture(dir => {
    const calls: string[][] = []
    const exec = (cmd: string, args: string[]) => {
      calls.push([cmd, ...args])
      return {
        status: 0,
        stdout: args.some(a => a.startsWith('origin/main')) ? 'abc1234\n' : 'def5678\n',
        stderr: '',
      }
    }
    const lock = join(dir, 'main-red.lock')
    const readFile = (p: string) => {
      if (p === lock) return 'reason=manual hold\n'
      throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' })
    }
    const s = collectFleetSnapshot({ stateDir: dir, repoDir: '/repo', readFile, exec, env: {} })
    assert.deepEqual(s.errors, [])
    assert.deepEqual(s.git, { repoDir: '/repo', originMain: 'abc1234', main: 'def5678' })
    assert.ok(calls.every(c => c[0] === 'git' && c[2] === '/repo'))
    assert.equal(s.redLock?.present, true)
    assert.equal(s.redLock?.reason, 'manual hold')
    assert.equal(s.waves?.present, false)
  })
})

test('fleet-snapshot: an object-map or empty-object wave-ledger.json reports waves and exits 0', () => {
  withFixture(dir => {
    const state = join(dir, 'state')
    writeJson(join(state, 'wave-ledger.json'), {
      schema: 'wave-ledger/v1',
      updatedAt: '2026-12-15T00:00:00Z',
      'wave-a': { status: 'ready' },
      'wave-b': { status: 'running' },
      'wave-c': { state: 'ready', id: 'c-explicit' },
    })
    const r = runCli(['--state-dir', state, '--repo', dir])
    assert.equal(r.code, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /^waves {5}2 ready of 3 · ready 2 · running 1$/m)
    assert.match(r.stdout, /^ {2}ready {3}wave-a, c-explicit$/m)

    writeJson(join(state, 'wave-ledger.json'), {})
    const empty = runCli(['--state-dir', state, '--repo', dir])
    assert.equal(empty.code, 0, empty.stdout + empty.stderr)
    assert.match(empty.stdout, /^waves {5}0 ready of 0 · none$/m)

    writeJson(join(state, 'wave-ledger.json'), 'not-a-ledger')
    const bad = runCli(['--state-dir', state, '--repo', dir])
    assert.equal(bad.code, 1)
    assert.match(bad.stdout, /^waves {5}unavailable \(.*expected an array/m)
  })
})
