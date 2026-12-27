/**
 * Third QA cycle of the same class (3c8bd24846, be12e5de59): a consumer-flock holder ignored a waiting operator
 * `--fast-lane` (`<gate>/fast-lane-wait.json`). Every consumer acquire now goes through
 * scripts/lib/merge-train-consumer-flock.mts. Real process: a `merge-queue-daemon.mjs --once` drain with a
 * live fast-lane marker yields (YIELD_FAST_LANE, exit 0) without ever taking the flock; its clean twin (no marker)
 * drains the empty queue. The fast lane's own acquire never yields to its own marker. `--once --branches` (the removed
 * direct pass) is a usage error that lands nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  acquireConsumerFlock,
  acquireConsumerFlockAsFastLane,
  consumerFlockPath,
} from '../scripts/lib/merge-train-consumer-flock.mts'
import {
  clearFastLaneWait,
  fastLaneWaitPath,
  writeFastLaneWait,
} from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { acquireQueueLock } from '../scripts/lib/merge-train-queue-store.mts'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'mq-consumer-flock-yield-'))
  const state = join(dir, 'state')
  const repo = join(dir, 'repo')
  mkdirSync(state)
  mkdirSync(repo)
  t.after(() => {
    clearFastLaneWait(state)
    rmSync(dir, { recursive: true, force: true })
  })
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    // No real worker: without a registry of its own the drain probes the default pool over ssh.
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_MERGE_NO_PUSH: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  assert.equal(spawnSync('git', ['init', '-q', '-b', 'main', repo], { env }).status, 0)
  const commit = spawnSync('git', ['-C', repo, 'commit', '-q', '--allow-empty', '-m', 'root'], {
    env,
  })
  assert.equal(commit.status, 0, String(commit.stderr))
  return { state, repo, env, lockPath: consumerFlockPath(state) }
}

function daemonOnce(f: ReturnType<typeof fixture>, ...extra: string[]) {
  return spawnSync(
    process.execPath,
    [DAEMON, '--once', ...extra, '--json', '--no-push', '--repo', f.repo],
    { cwd: f.repo, env: f.env, encoding: 'utf8' },
  )
}

function onceDrain(f: ReturnType<typeof fixture>) {
  const r = daemonOnce(f)
  const ctx = `exit=${r.status}\nstdout=${r.stdout}\nstderr=${r.stderr}`
  const line = r.stdout.split('\n').find(l => l.startsWith('{"status"'))
  assert.ok(line, ctx)
  return { status: r.status, stderr: r.stderr, summary: JSON.parse(line), ctx }
}

test('a live fast-lane marker makes a --once drain yield without taking the flock', t => {
  const f = fixture(t)
  writeFastLaneWait(f.state, { since: 'now', branches: ['agents/fast'], holderPid: null })
  const r = onceDrain(f)
  assert.equal(r.summary.status, 'YIELD_FAST_LANE', r.ctx)
  assert.equal(r.summary.fastLane.pid, process.pid, r.ctx)
  assert.equal(r.status, 0, r.ctx)
  assert.match(r.stderr, /YIELD_FAST_LANE pid=\d+ branches=agents\/fast/, r.ctx)
  assert.equal(
    existsSync(`${f.lockPath}.owner`),
    false,
    `the drain never took the flock:\n${r.ctx}`,
  )
  const free = acquireQueueLock(f.lockPath, 0)
  assert.ok(free, 'the consumer flock is free for the fast lane')
  free.release()
})

test('clean twin: with no fast lane waiting the --once drain runs under the flock', t => {
  const f = fixture(t)
  const r = onceDrain(f)
  assert.equal(r.summary.status, 'IDLE', r.ctx)
  assert.equal(r.status, 0, r.ctx)
})

test('--once --branches x is a usage error that lands nothing', t => {
  const f = fixture(t)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', f.repo, ...args], { env: f.env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('checkout', '-q', '-b', 'x')
  git('commit', '-q', '--allow-empty', '-m', 'work')
  git('checkout', '-q', 'main')
  const before = git('for-each-ref')
  const r = daemonOnce(f, '--branches', 'x')
  assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /unknown argument: --branches\nusage:/)
  assert.equal(r.stdout, '')
  assert.equal(git('for-each-ref'), before, 'no ref moved')
  assert.deepEqual(readdirSync(f.state), [], 'no lock, queue or state file was written')
})

test('the helper: dead-pid marker ignored, busy flock reported, the fast lane never yields to itself', t => {
  const f = fixture(t)
  const redLock = join(f.state, 'main-red.lock')
  // A marker whose pid is gone never parks a consumer.
  writeFileSync(
    fastLaneWaitPath(f.state),
    `${JSON.stringify({ schema: 'kovo.merge-train.fast-lane-wait/v1', pid: 2 ** 22 + 7, since: 'x', branches: ['b'], holderPid: null })}\n`,
  )
  const first = acquireConsumerFlock(f.lockPath, redLock)
  assert.equal(first.kind, 'acquired')
  assert.equal(acquireConsumerFlock(f.lockPath, redLock).kind, 'busy')
  if (first.kind === 'acquired') first.lock.release()
  // This process's own wait: consumers yield to it, the fast lane's acquire does not.
  writeFastLaneWait(f.state, { since: 'now', branches: ['agents/fast'], holderPid: null })
  const consumer = acquireConsumerFlock(f.lockPath, redLock)
  assert.equal(consumer.kind, 'yield_fast_lane')
  const own = acquireConsumerFlockAsFastLane(f.lockPath)
  assert.ok(own, 'the fast lane takes the flock despite its own marker')
  own.release()
})
