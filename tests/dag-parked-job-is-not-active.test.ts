/**
 * A `--dag` job that only waits for another branch is not `active`. It used to be: a job of another run with an exclusive
 * hold on the same file waited for it, while it waited for that job's branch, until the time budget of one of them ended.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { readDagRuns } from '../scripts/lib/dag-run-dir-reap.mts'
import { afterBranchWaiters } from '../scripts/lib/dag-runner.mts'
import { findConflictingActiveLeases } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'
import { seedBaseRepo } from './helpers/no-commits-fixture.ts'

const DISPATCHER = join(import.meta.dirname, 'helpers/parked-job-dispatcher.ts')
/** Hang guard, never a speed budget: the jobs keep the real two-hour wait, so a mutual wait hangs into it. */
const timeout = 60_000
const LEASE = ['src/shared.ts']

function host(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-parked-job-'))
  const ends: (() => Promise<unknown>)[] = []
  t.after(async () => {
    await Promise.all(ends.map(end => end())) // a live child still writes here
    rmSync(dir, { recursive: true, force: true })
  })
  seedBaseRepo(join(dir, 'repo'))
  const env: Record<string, string | undefined> = suiteStateEnv(dir)
  const runs = join(env.KOVO_STATE_DIR!, 'dag-runs')
  mkdirSync(runs, { recursive: true })
  const start = (
    run: string,
    jobs: object[],
    o: { stop: number; lands: string | null; fills: boolean },
  ) => {
    writeFileSync(join(dir, `${run}.json`), JSON.stringify({ jobs, ...o }))
    writeFileSync(join(dir, `${run}.log`), '')
    const { child } = spawnDisposable(t, process.execPath, [DISPATCHER, dir, run, String(o.stop)], {
      env: { ...process.env, ...env, ...compileCacheEnv() },
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let errors = ''
    child.stderr?.setEncoding('utf8').on('data', (s: string) => (errors += s))
    const closed = once(child, 'close')
    ends.push(() => (child.kill('SIGKILL'), closed))
    const log = () => readFileSync(join(dir, `${run}.log`), 'utf8')
    return {
      log,
      closed,
      until: async (mark: string) => {
        while (!log().includes(mark)) {
          const ended = child.exitCode !== null || child.signalCode !== null
          assert.ok(!t.signal.aborted && !ended, `${run}: no ${mark}\n${log()}${errors}`)
          await sleep(10)
        }
      },
    }
  }
  return {
    env,
    runs,
    start,
    finish: (stream: string) => writeFileSync(join(dir, `finish-${stream}`), ''),
    /** What every other process reads of a job, dead owners included. */
    published: (id: string) =>
      readDagRuns(runs, ownerAlive).flatMap(e =>
        e.kind === 'readable' ? e.meta.nodes.filter(n => n.id === id).map(n => n.status) : [],
      )[0],
  }
}

describe('a job that waits for the branch of another run', { concurrency: 4 }, () => {
  test('does not hold up the exclusive job that makes the branch', { timeout }, async t => {
    const h = host(t)
    const producer = h.start(
      'producer',
      [{ id: 'up' }, { id: 'y', dependsOn: ['up'], lease: LEASE, exclusive: true }],
      { stop: 0, lands: null, fills: false },
    )
    await producer.until('BODY_START up')
    const waiter = h.start('waiter', [{ id: 'a', lease: LEASE, afterBranches: ['agents/y'] }], {
      stop: 0,
      lands: null,
      fills: false,
    })
    await waiter.until('QUEUE_WAIT id=a')
    for (const id of ['up', 'y', 'a']) h.finish(id)
    await Promise.all([producer.until('RESULT 0'), waiter.until('RESULT 0')])
  })

  test(
    'is a waiter for the rescue of a failed producer, and no lease conflict',
    { timeout },
    async t => {
      const h = host(t)
      const waiter = h.start('waiter', [{ id: 'a', lease: LEASE, afterBranches: ['agents/y'] }], {
        stop: 0,
        lands: null,
        fills: false,
      })
      await waiter.until('QUEUE_WAIT id=a')
      const waiting = await afterBranchWaiters('agents/y', { env: h.env, say: () => {} })
      const req = { files: LEASE, exclusive: true, selfPid: process.pid }
      const conflicts = await findConflictingActiveLeases(req, h.runs)
      assert.deepEqual([waiting.map(w => w.id), conflicts], [['a'], []])
    },
  )

  test('does not start when other runs cannot be told that it works', { timeout }, async t => {
    const h = host(t)
    const job = { id: 'a', lease: LEASE, afterBranches: ['agents/y'] }
    const waiter = h.start('waiter', [job], { stop: 0, lands: 'y', fills: true })
    await waiter.until('RESULT 1')
    assert.match(waiter.log(), /a \| job \| failed \| 1 \| 0 \| active-not-published/)
    assert.doesNotMatch(waiter.log(), /BODY_START/)
  })

  test(
    'killed after any change on disk, it was never published ahead of its work',
    { timeout },
    async t => {
      const job = { id: 'a', lease: LEASE, exclusive: true, afterBranches: ['agents/y'] }
      const killedAt = async (stop: number) => {
        const h = host(t)
        h.finish('a')
        const d = h.start('waiter', [job], { stop, lands: 'y', fills: false })
        await d.closed
        const log = d.log()
        const word = h.published('a')
        const at = `change ${stop}: ${word}\n${log}`
        if (word === 'active') assert.match(log, /QUEUE_READY id=a/, at)
        if (log.includes('BODY_START') && word !== 'ok') assert.equal(word, 'active', at)
        if (word === 'ok') assert.match(log, /BODY_END/, at)
        const req = { files: LEASE, exclusive: false, selfPid: process.pid }
        assert.deepEqual(await findConflictingActiveLeases(req, h.runs), [], at)
        return { word, done: log.includes('RESULT 0') }
      }
      const seen: (string | undefined)[] = []
      for (let next = 1, done = false; !done; next += 4) {
        const ends = await Promise.all([0, 1, 2, 3].map(i => killedAt(next + i)))
        seen.push(...ends.map(e => e.word))
        done = ends.some(e => e.done)
      }
      assert.deepEqual([...new Set(seen)], [undefined, 'pending', 'active', 'ok'])
    },
  )
})
