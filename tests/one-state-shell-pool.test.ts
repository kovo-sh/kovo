/**
 * The worker shell pool when `close()` meets something still under way: a slow start, an open, an eviction, a hand-off
 * or another `close()`. Real pool over a backend whose opens and closes the test ends by hand. Hermetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  createWorkerShellPool,
  type WorkerShellMounts,
  type WorkerShellSession,
} from '../src/server/engine/worker-shell-pool.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const plane = { kind: 'shared_plane', sharedDir: '/host/shared' } as const
const sticky = { kind: 'sticky', scratchDir: '/host/scratch', sharedDir: '/host/shared' } as const
const LEASES: readonly (WorkerShellMounts | undefined)[] = [undefined, plane, sticky]
const flush = () => new Promise(resolve => setImmediate(resolve))
const never = () => new AbortController().signal

interface Open {
  readonly signal: AbortSignal
  readonly slow: () => void
  /** The container is up. */
  readonly finish: () => void
  /** The container is gone; until then `close()` of the session waits. */
  readonly gone: () => void
  closes: number
}

/** A pool whose backend ignores an abort, as an engine that finishes its create anyway. */
function lab() {
  const opens: Open[] = []
  const seen = { slowStarts: 0 }
  const pool = createWorkerShellPool({
    backend: {
      openSession(_id, signal, options) {
        const up = Promise.withResolvers<WorkerShellSession>()
        const removed = Promise.withResolvers<void>()
        const session: WorkerShellSession = {
          shellExec: () => assert.fail('no command runs here'),
          close: () => {
            open.closes += 1
            return removed.promise
          },
        }
        const open: Open = {
          signal,
          slow: () => options.onSlowStart?.(),
          finish: () => up.resolve(session),
          gone: () => removed.resolve(),
          closes: 0,
        }
        opens.push(open)
        return up.promise
      },
    },
    assignmentId: 'asg',
    runId: 'run',
    reposDir: SOURCE_REPO_DIR,
    capacity: 1,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => void (seen.slowStarts += 1),
  })
  /** A lease whose container came up at once. */
  const lease = async (mounts?: WorkerShellMounts) => {
    const leased = pool.acquire(never(), mounts)
    opens.at(-1)!.finish()
    return await leased
  }
  return { pool, opens, seen, lease }
}

test('a slow start first reported after close() is still said, and only once', async () => {
  const { pool, opens, seen } = lab()
  const shared = assert.rejects(pool.acquire(never()), /open aborted/)
  const own = assert.rejects(pool.acquire(never(), sticky), /open aborted/)
  await pool.close()
  opens[0]!.slow()
  opens[1]!.slow()
  assert.equal(seen.slowStarts, 1)
  for (const open of opens) {
    open.finish()
    open.gone()
  }
  await Promise.all([shared, own])
})

test('a slow start said before close() is not said again after it', async () => {
  const { pool, opens, seen } = lab()
  const shared = assert.rejects(pool.acquire(never()), /open aborted/)
  const own = assert.rejects(pool.acquire(never(), sticky), /open aborted/)
  opens[0]!.slow()
  await pool.close()
  opens[1]!.slow()
  assert.equal(seen.slowStarts, 1)
  for (const open of opens) {
    open.finish()
    open.gone()
  }
  await Promise.all([shared, own])
})

test('a session that comes up after close() is removed, not leased', async () => {
  for (const mounts of LEASES) {
    const { pool, opens } = lab()
    const refused = assert.rejects(pool.acquire(never(), mounts), /open aborted/)
    await pool.close()
    assert.equal(opens[0]!.signal.aborted, true)
    opens[0]!.finish()
    opens[0]!.gone()
    await refused
    assert.equal(opens[0]!.closes, 1)
    assert.deepEqual(pool.stats(), { live: 0, idle: 0, waiting: 0, created: 1, dedicated: 0 })
  }
})

test('close() at any step between a dedicated session coming up and its lease removes the session once', async () => {
  const outcomes = new Set<string>()
  for (let steps = 0; steps < 12; steps += 1) {
    const { pool, opens } = lab()
    const outcome = pool.acquire(never(), sticky).then(
      () => 'leased',
      (error: Error) => error.message,
    )
    opens[0]!.gone()
    opens[0]!.finish()
    for (let i = 0; i < steps; i += 1) await Promise.resolve()
    await pool.close()
    outcomes.add(await outcome)
    assert.equal(opens[0]!.closes, 1, `after ${steps} steps`)
    assert.equal(pool.stats().dedicated, 0)
  }
  assert.deepEqual(
    [...outcomes],
    ['Worker shell open aborted.', 'Worker shell pool is closed.', 'leased'],
  )
})

test('close() while an idle session is replaced refuses the lane and frees the slot', async () => {
  const { pool, opens, lease } = lab()
  await (await lease()).release()
  const refused = assert.rejects(pool.acquire(never(), plane), /open aborted/)
  assert.equal(opens[0]!.closes, 1, 'the idle session has no plane')
  await pool.close()
  opens[0]!.gone()
  await flush()
  // The pool still asks the backend, under a signal that has already ended.
  assert.equal(opens[1]!.signal.aborted, true)
  opens[1]!.finish()
  opens[1]!.gone()
  await refused
  assert.deepEqual([opens[0]!.closes, opens[1]!.closes], [1, 1])
  assert.equal(pool.stats().live, 0)
})

test('a session handed over just before close() stays with its new holder until release', async () => {
  const { pool, opens, lease } = lab()
  const first = await lease()
  const waiting = pool.acquire(never())
  await first.release()
  await pool.close()
  const second = await waiting
  assert.equal(second.session, first.session)
  assert.equal(opens[0]!.closes, 0)
  opens[0]!.gone()
  await second.release()
  assert.equal(opens[0]!.closes, 1)
  assert.equal(pool.stats().live, 0)
})

test('a parked lane that stops: before close() it is aborted, after close() it is refused as closed', async () => {
  for (const [order, message] of [
    ['stop, close', /acquire aborted/],
    ['close, stop', /pool is closed/],
  ] as const) {
    const { pool, opens, lease } = lab()
    const held = await lease()
    const lane = new AbortController()
    const refused = assert.rejects(pool.acquire(lane.signal), message, order)
    if (order === 'stop, close') lane.abort()
    const closed = pool.close()
    lane.abort()
    await Promise.all([refused, closed])
    assert.equal(pool.stats().waiting, 0)
    opens[0]!.gone()
    await held.release()
  }
})

test('a broken session removed across close() wakes its waiter once, as closed', async () => {
  const { pool, opens, lease } = lab()
  const held = await lease()
  const refused = assert.rejects(pool.acquire(never()), /pool is closed/)
  const released = held.release(true)
  await pool.close()
  await refused
  opens[0]!.gone()
  await released
  assert.equal(opens[0]!.closes, 1)
  assert.deepEqual(pool.stats(), { live: 0, idle: 0, waiting: 0, created: 1, dedicated: 0 })
})

test('a second close() waits for the same removal and removes nothing twice', async () => {
  const { pool, opens, lease } = lab()
  await (await lease()).release()
  await lease(sticky)
  const ended: string[] = []
  const first = pool.close().then(() => ended.push('first'))
  const second = pool.close().then(() => ended.push('second'))
  opens[0]!.gone()
  await flush()
  assert.deepEqual(ended, [])
  assert.deepEqual(pool.stats(), { live: 0, idle: 0, waiting: 0, created: 2, dedicated: 1 })
  opens[1]!.gone()
  await Promise.all([first, second])
  assert.deepEqual([opens[0]!.closes, opens[1]!.closes], [1, 1])
  assert.equal(pool.stats().dedicated, 0)
})
