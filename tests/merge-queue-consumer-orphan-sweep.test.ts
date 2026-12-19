import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { sweepQueueOrphans } from '../scripts/lib/merge-queue-consumer.mts'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const daemon = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const { acquireQueueLock, enqueueBranch, markFailed, withQueue } = await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-consumer-sweep-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Sweep fixture',
    GIT_AUTHOR_EMAIL: 'sweep@example.test',
    GIT_COMMITTER_NAME: 'Sweep fixture',
    GIT_COMMITTER_EMAIL: 'sweep@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_NO_OPUS_REVIEW: '1',
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, encoding: 'utf8', env }).trim()
  /** An aged leased GATE_FAILED ticket whose gate log names one failing test file (a bounded-repair round). */
  const failOldTicket = (branch: string, { recordedLease = true } = {}) => {
    const sha = 'a'.repeat(40)
    enqueueBranch({ branch, sha, lease: ['docs/**'] }, { file })
    markFailed(branch, sha, { file, status: 'GATE_FAILED', reason: 'fixture failure' })
    const logPath = join(dir, `gate-${branch.replace(/\//g, '-')}.log`)
    writeFileSync(logPath, 'FAIL tests/sweep-fixture.test.ts\n')
    withQueue(file, ({ entries }: { entries: QueueEntry[] }) => {
      const ticket = entries.find(e => e.branch === branch)
      assert.ok(ticket)
      ticket.updatedAt = new Date(0).toISOString()
      ticket.logPath = logPath
      if (!recordedLease) delete ticket.lease
    })
  }
  const start = (interval: number, extraEnv: NodeJS.ProcessEnv = {}) => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [
        daemon,
        '--daemon',
        '--interval',
        String(interval),
        '--json',
        '--no-push',
        '--remote-gate',
        'local',
      ],
      { cwd: dir, env: { ...env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let out = ''
    let err = ''
    child.stdout!.setEncoding('utf8').on('data', chunk => (out += chunk))
    child.stderr!.setEncoding('utf8').on('data', chunk => (err += chunk))
    const closed = once(child, 'close')
    const deadline = performance.now() + 3800
    const waitFor = async (condition: () => boolean, message: string) => {
      while (!condition()) {
        assert.ok(performance.now() < deadline, `${message}\n${out}\n${err}`)
        await delay(10)
      }
    }
    const stop = async () => {
      child.kill('SIGTERM')
      assert.deepEqual(await closed, [0, null], err)
    }
    return { waitFor, stop, stdout: () => out, stderr: () => err }
  }
  return { dir, state, file, git, failOldTicket, start }
}

test('a sweep failure is logged and the caller continues', async t => {
  const { dir, file } = fixture(t)
  const logs: string[] = []
  const log = (m: string) => logs.push(m)
  await sweepQueueOrphans(file, dir, 30_000, log)
  assert.deepEqual(logs, [])
  await sweepQueueOrphans(file, dir, Number.NaN, log)
  assert.equal(logs.length, 1)
  assert.match(
    logs[0]!,
    /^ORPHAN_SWEEP_FAILED sweepOrphanRepairs: intervalMs must be a non-negative number/,
  )
})

test(
  'a queue watch wake cannot run a second orphan sweep within the interval',
  { timeout: 4500 },
  async t => {
    const f = fixture(t)
    f.git('init', '-q', '-b', 'main')
    f.failOldTicket('agents/legacy', { recordedLease: false })
    const lock = acquireQueueLock(join(f.state, 'merge-queue.lock'), 0)
    assert.ok(lock)
    t.after(() => lock.release())
    const d = f.start(60)
    const deferred = 'ORPHAN_REPAIR_DEFERRED branch=agents/legacy '
    await d.waitFor(() => d.stderr().includes(deferred), 'startup sweep saw the legacy failure')
    const enqueue = (name: string) =>
      enqueueBranch({ branch: `agents/${name}`, sha: 'b'.repeat(40) }, { file: f.file })
    enqueue('ready')
    await d.waitFor(
      () => d.stdout().includes('LOCK_BUSY'),
      'the daemon attempted the claimable train',
    )
    enqueue('next')
    await d.waitFor(
      () => d.stdout().split('LOCK_BUSY').length === 3,
      'the next queue watch woke the daemon again',
    )
    await d.stop()
    assert.equal(d.stderr().split(deferred).length - 1, 1)
  },
)
