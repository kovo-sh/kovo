/**
 * An exclusive job of a `--dag` run has one claim on its files: from before its first write until nothing of it can change
 * `main` any more. Every run here is a real process with the real runner, claims and merge queue in a folder of its own.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import {
  queuePath,
  readQueue,
  setHold,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'
import { seedBaseRepo } from './helpers/no-commits-fixture.ts'

const DISPATCHER = join(import.meta.dirname, 'helpers/parked-job-dispatcher.ts')
/** Hang guard, never a speed budget: the jobs keep the real two-hour wait. */
const timeout = 60_000
const LEASE = ['src/shared.ts']
const exclusive = (id: string) => ({ id, lease: LEASE, exclusive: true })

interface Run {
  readonly stop?: number
  readonly pause?: 'before' | 'after'
  readonly ends?: Record<string, 'retried' | 'queued'>
}

function host(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-claim-life-'))
  const ends: (() => Promise<unknown>)[] = []
  t.after(async () => {
    await Promise.all(ends.map(end => end())) // a live child still writes here
    rmSync(dir, { recursive: true, force: true })
  })
  seedBaseRepo(join(dir, 'repo'))
  const env: Record<string, string | undefined> = suiteStateEnv(dir)
  mkdirSync(env.KOVO_STATE_DIR!, { recursive: true })
  const queue = queuePath(env)
  const touch = (name: string) => writeFileSync(join(dir, name), '')
  const start = (run: string, jobs: object[], { stop = 0, ...how }: Run = {}) => {
    writeFileSync(
      join(dir, `${run}.json`),
      JSON.stringify({ jobs, lands: null, fills: false, ...how }),
    )
    writeFileSync(join(dir, `${run}.log`), '')
    const { child } = spawnDisposable(t, process.execPath, [DISPATCHER, dir, run, String(stop)], {
      env: { ...process.env, ...env, ...compileCacheEnv() },
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let errors = ''
    child.stderr?.setEncoding('utf8').on('data', (s: string) => (errors += s))
    const closed = once(child, 'close')
    ends.push(() => (child.kill('SIGKILL'), closed))
    const log = () => readFileSync(join(dir, `${run}.log`), 'utf8')
    /** The first of `marks` that the run says. */
    const until = async (...marks: string[]): Promise<string> => {
      for (;;) {
        const seen = marks.find(mark => log().includes(mark))
        if (seen !== undefined) return seen
        const ended = child.exitCode !== null || child.signalCode !== null
        assert.ok(
          !t.signal.aborted && !ended,
          `${run}: no ${marks.join(' or ')}\n${log()}${errors}`,
        )
        await sleep(10)
      }
    }
    return { log, closed, until }
  }
  return {
    start,
    queue,
    touch,
    finish: (stream: string) => touch(`finish-${stream}`),
    /** What the train does with the ticket of `stream` in the end. */
    settle: (stream: string) =>
      withQueue(queue, q => {
        for (const e of q.entries) if (e.branch === `agents/${stream}`) e.state = 'landed'
      }),
    /** The work of all runs in the order it happened. */
    work: () => readFileSync(join(dir, 'work.log'), 'utf8').trim().split('\n'),
  }
}

const inTurn = (...streams: string[]) => streams.flatMap(s => [`BODY_START ${s}`, `BODY_END ${s}`])
const WAITS = 'QUEUE_WAIT id=b'
const WORKS = 'BODY_START b'

describe('the claim of an exclusive job', { concurrency: 4 }, () => {
  test('covers the retry of its landing', { timeout }, async t => {
    const h = host(t)
    const a = h.start('run-a', [exclusive('a')], { ends: { a: 'retried' } })
    await a.until('BODY_START a')
    h.finish('a')
    await a.until('RETRY_START a')
    const b = h.start('run-b', [exclusive('b')])
    h.finish('b')
    assert.equal(await b.until(WAITS, WORKS), WAITS, b.log())
    h.touch('land-a')
    await Promise.all([a.until('RESULT 0'), b.until('RESULT 0')])
    assert.deepEqual(h.work(), inTurn('a', 'b'))
  })

  test('gives way to a job that started just before it was published', { timeout }, async t => {
    const h = host(t)
    const b = h.start('run-b', [exclusive('b')], { pause: 'before' })
    await b.until('CLAIM_PAUSED')
    const a = h.start('run-a', [{ id: 'a', lease: LEASE }])
    await a.until('BODY_START a')
    h.touch('claim-go')
    assert.equal(await b.until(WAITS, WORKS), WAITS, b.log())
    h.finish('a')
    h.finish('b')
    await Promise.all([a.until('RESULT 0'), b.until('RESULT 0')])
    assert.deepEqual(h.work(), inTurn('a', 'b'))
  })

  test('and a job that saw it at once do not wait for each other', { timeout }, async t => {
    const h = host(t)
    const b = h.start('run-b', [exclusive('b')], { pause: 'after' })
    await b.until('CLAIM_PAUSED')
    const a = h.start('run-a', [{ id: 'a', lease: LEASE }])
    await a.until('QUEUE_WAIT id=a')
    h.finish('a')
    h.finish('b')
    h.touch('claim-go')
    await Promise.all([a.until('RESULT 0'), b.until('RESULT 0')])
    const first = h.work()[0] === 'BODY_START a' ? ['a', 'b'] : ['b', 'a']
    assert.deepEqual(h.work(), inTurn(...first))
  })

  test('stays while its merge ticket can land, though its run goes on', { timeout }, async t => {
    const h = host(t)
    const a = h.start('run-a', [exclusive('a'), { id: 'other' }], { ends: { a: 'queued' } })
    h.finish('a')
    await a.until('DAG_DONE id=a')
    const b = h.start('run-b', [exclusive('b')])
    h.finish('b')
    assert.equal(await b.until(WAITS, WORKS), WAITS, b.log())
    h.settle('a')
    await b.until('RESULT 0')
    assert.doesNotMatch(a.log(), /RESULT/)
  })

  test('stays while the merge queue cannot be read', { timeout }, async t => {
    const h = host(t)
    const a = h.start('run-a', [exclusive('a')], { ends: { a: 'queued' } })
    h.finish('a')
    await a.closed
    const whole = readFileSync(h.queue, 'utf8')
    writeFileSync(h.queue, '{')
    const b = h.start('run-b', [exclusive('b')])
    h.finish('b')
    assert.equal(await b.until(WAITS, WORKS), WAITS, b.log())
    writeFileSync(h.queue, whole)
    h.settle('a')
    await b.until('RESULT 0')
  })

  test('does not stop the job its own ticket is held for', { timeout }, async t => {
    const h = host(t)
    const a = h.start('run-a', [exclusive('a')], { ends: { a: 'queued' } })
    h.finish('a')
    await a.closed
    setHold('agents/a', 'agents/b', 'b goes first', h.queue)
    const b = h.start('run-b', [exclusive('b')])
    h.finish('b')
    await b.until('RESULT 0')
    const c = h.start('run-c', [exclusive('c')])
    assert.equal(await c.until('QUEUE_WAIT id=c', 'BODY_START c'), 'QUEUE_WAIT id=c', c.log())
  })

  test(
    'killed after any change on disk, it stays exactly while its ticket can land',
    { timeout },
    async t => {
      const killedAt = async (stop: number) => {
        const h = host(t)
        h.finish('a')
        const a = h.start('run-a', [exclusive('a')], { stop, ends: { a: 'queued' } })
        await a.closed
        const canLand = readQueue(h.queue).entries.some(e => e.state === 'queued')
        const b = h.start('run-b', [exclusive('b')])
        const seen = await b.until(WAITS, WORKS)
        assert.equal(seen, canLand ? WAITS : WORKS, `change ${stop}\n${a.log()}--- b\n${b.log()}`)
        return { canLand, done: a.log().includes('RESULT') }
      }
      const seen = new Set<boolean>()
      for (let next = 1, done = false; !done; next += 4) {
        const ends = await Promise.all([0, 1, 2, 3].map(i => killedAt(next + i)))
        for (const e of ends) seen.add(e.canLand)
        done = ends.some(e => e.done)
      }
      assert.deepEqual([...seen], [false, true])
    },
  )
})
