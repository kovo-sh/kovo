/**
 * Real process (pmr-6dfec29c7168 + pmr-70a17902870f): `merge-queue-daemon.mjs --drain` holds the real consumer flock
 * (`<gate>/merge-queue.lock`) through its coalesce wait. An operator `--fast-lane` that starts waiting mid-window
 * (`<gate>/fast-lane-wait.json`, live pid) ends the wait (`reason=fast_lane_wait`), and the consumer must release the
 * flock WITHOUT claiming or gating the queued normal head batch (merge-train-coalesce.mts `coalesceTurn`): the drain
 * reports YIELD_FAST_LANE with zero cycles, the ticket stays queued and unclaimed, and the flock is free.
 * Without the yield, the drain spawns a consume cycle that claims the head ahead of the fast lane.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnExitSettled } from '../scripts/lib/exit-settled-spawn.mts'
import { clearFastLaneWait, writeFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import {
  acquireQueueLock,
  enqueueBranch,
  readQueue,
} from '../scripts/lib/merge-train-queue-store.mts'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const BRANCH = 'agents/normal-head'
const SHA = 'a'.repeat(40)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'mq-fast-lane-yield-'))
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
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_MERGE_NO_PUSH: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  assert.equal(spawnSync('git', ['init', '-q', '-b', 'main', repo], { env }).status, 0)
  // A live sibling pre-enqueue-check (this test's pid): a short-of-target claim waits the coalesce window for it.
  const now = Date.now()
  const lease = {
    id: 'sibling-pre-enqueue',
    node: 'local',
    jobKind: 'pre-enqueue-check',
    caller: 'test',
    pid: process.pid,
    startedAt: now,
    expiresAt: now + 600_000,
  }
  writeFileSync(env.KOVO_POOL_LEASES_PATH!, `${JSON.stringify({ version: 2, leases: [lease] })}\n`)
  const queueFile = join(state, 'merge-train-queue.json')
  enqueueBranch({ branch: BRANCH, sha: SHA }, { file: queueFile, env })
  return { state, repo, env, queueFile }
}

test('a fast lane that starts waiting mid-coalesce gets the real flock before any head claim', async t => {
  const f = fixture(t)
  const lockPath = join(f.state, 'merge-queue.lock')
  const { settled } = spawnExitSettled(
    process.execPath,
    [DAEMON, '--drain', '--json', '--no-push', '--repo', f.repo, '--coalesce-ms', '60000'],
    { cwd: f.repo, env: f.env, detached: false, stderr: 'capture' },
  )
  // The `.owner` record appears once the drain holds the flock, i.e. past its cycle-boundary fast-lane check: a
  // marker written now is only ever seen by the coalesce wait (its first poll comes 2s later).
  let exited = false
  void settled.then(() => (exited = true))
  while (!existsSync(`${lockPath}.owner`) && !exited) await delay(20)
  writeFastLaneWait(f.state, { since: 'now', branches: ['agents/fast'], holderPid: null })
  const r = await settled
  const ctx = `exit=${JSON.stringify(r.exit)}\n${r.output}`
  assert.match(
    r.output,
    /coalesce: .*waiting up to 60000ms/,
    `the drain entered its coalesce wait:\n${ctx}`,
  )
  assert.match(r.output, /COALESCE_DECISION .*reason=fast_lane_wait/, ctx)
  const line = r.output.split('\n').find(l => l.startsWith('{"status"'))
  assert.ok(line, ctx)
  const summary = JSON.parse(line)
  assert.equal(summary.status, 'YIELD_FAST_LANE', ctx)
  assert.deepEqual(summary.cycles, [], 'no normal head batch was gated ahead of the fast lane')
  const e = readQueue(f.queueFile).entries.find((x: { branch: string }) => x.branch === BRANCH)
  assert.ok(e, ctx)
  assert.equal(e.state, 'queued', `the head was never claimed:\n${ctx}`)
  assert.equal(e.attempts ?? 0, 0, `the head spent no attempt:\n${ctx}`)
  const lock = acquireQueueLock(lockPath, 0)
  assert.ok(lock, 'the consumer flock is free for the fast lane')
  lock.release()
  assert.equal(
    JSON.parse(readFileSync(join(f.state, 'fast-lane-wait.json'), 'utf8')).pid,
    process.pid,
  )
})
