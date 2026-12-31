/**
 * The orders in which a run's saves, `drain`, `close`, a breach and the death of its thread can meet
 * (`kis-save-thread.ts`): each breach is thrown where it always was, and only the thread the run holds now can be lost.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { test } from 'node:test'
import type { Worker } from 'node:worker_threads'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import {
  createKisSaveThread,
  type KisSaveThread,
} from '../src/server/verify/replay/kis-save-thread.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { proofCapsuleOf } from './helpers/kis-prior-history.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const started: Worker[] = []
process.on('worker', w => void started.push(w))

/** One run: its thread, the rows its store took, and saves that land or breach. */
function openRun() {
  const saves: KisSaveThread = createKisSaveThread(liveHostRuntime)
  const rows: KernelInputSnapshotInsert[] = []
  const store = withKisReadBack({
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      rows.push(insert)
      return { ...insert, id: `kis-${rows.length}`, attemptIndex: rows.length, createdAt: '' }
    },
  })
  const live = proofCapsuleOf(0, 12, 24)
  const request = { oracle: live.oracle, operation: 'probe', capture: () => live } as const
  const land = () => saves.save({ ...request, sink: () => liveKisSink(store, 'run') })
  /** A save that rejects with `err`: whatever a save rejects with is the run's breach. */
  const breach = (err: Error) => {
    const sink = () => {
      throw err
    }
    return assert.rejects(saves.save({ ...request, sink }), err)
  }
  return { saves, rows, land, breach }
}

test('close asked for before drain: both throw the breach, and a second close does not', async () => {
  const { saves, land, breach } = openRun()
  const err = new Error('breach')
  assert.ok((await land())?.saved)
  const breached = breach(err)
  const closing = assert.rejects(saves.close(), err)
  const drained = assert.rejects(saves.drain(), err)
  await Promise.all([breached, closing, drained])
  await saves.close()
  await assert.rejects(saves.drain(), err)
})

test('drain asked for before close: only drain throws the breach', async () => {
  const { saves, land, breach } = openRun()
  const err = new Error('breach')
  assert.ok((await land())?.saved)
  const breached = breach(err)
  const drained = assert.rejects(saves.drain(), err)
  await Promise.all([breached, drained, saves.close()])
})

test('a save asked for before close lands, one asked for while close waits does not', async () => {
  const { saves, rows, land } = openRun()
  const before = land()
  const closing = saves.close()
  const after = await land()
  assert.ok((await before)?.saved)
  assert.ok(after !== null && !after.saved)
  assert.deepEqual([after.reason, after.errorName], ['persist_failed', 'KisSaveThreadClosed'])
  await closing
  assert.equal(rows.length, 1)
})

test('a breach after close is thrown by the next close, once, and by every drain', async () => {
  for (const drainFirst of [false, true]) {
    const { saves, breach } = openRun()
    await saves.close()
    const err = new Error('late')
    await breach(err)
    if (drainFirst) await assert.rejects(saves.drain(), err)
    else await assert.rejects(saves.close(), err)
    await saves.close()
    await assert.rejects(saves.drain(), err)
  }
})

test('after a thrown breach saves still land, and a second breach never replaces the first', async () => {
  const { saves, rows, land, breach } = openRun()
  const first = new Error('first')
  assert.ok((await land())?.saved)
  await breach(first)
  await assert.rejects(saves.drain(), first)
  assert.ok((await land())?.saved)
  assert.deepEqual(rows[1]!.exchanges, [], 'on the same thread, which holds the bodies')
  await breach(new Error('second'))
  await assert.rejects(saves.drain(), first)
  await saves.close()
})

test('a breach outlives the thread: close throws it after the thread died, and after a new one', async () => {
  for (const landAgain of [false, true]) {
    const { saves, rows, land, breach } = openRun()
    const err = new Error('breach')
    assert.ok((await land())?.saved)
    await breach(err)
    await Promise.all(started.map(w => w.terminate()))
    if (landAgain) {
      assert.ok((await land())?.saved)
      assert.deepEqual(rows[1], rows[0], 'the new thread was sent, and sent back, all of it')
    }
    await assert.rejects(saves.close(), err)
    await saves.close()
  }
})

test('the exit of a thread already lost to an error leaves its successor in place', async () => {
  const { saves, rows, land } = openRun()
  assert.ok((await land())?.saved)
  const lost = started.at(-1)!
  const threads = started.length
  // Node reports a crash twice, `error` then `exit`; here a whole save fits between the two.
  lost.emit('error', new Error('crashed'))
  assert.ok((await land())?.saved)
  const exited = once(lost, 'exit')
  await lost.terminate()
  await exited
  assert.ok((await land())?.saved)
  assert.equal(started.length, threads + 1, 'one successor')
  assert.ok(rows[1]!.exchanges.length > 0)
  assert.deepEqual(rows[2]!.exchanges, [], 'which still holds what it was sent')
  await saves.close()
})
