/**
 * The order-dependent states of `createV9DurableTranscriptWriter`: whether a batch waits, whether the writer is closed, and
 * whether something already failed. Each case drives the public writer over a real SQLite file and a virtual timer.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setImmediate as nextTurn } from 'node:timers/promises'
import {
  createV9DurableTranscriptWriter,
  TRANSCRIPT_BATCH_FLUSH_MS,
  TRANSCRIPT_BATCH_MAX_ROWS,
  type Option7TurnRecord,
  type V9DurableTranscriptWriter,
} from '../src/server/engine/live-transcript-writer.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const turn = (n: number): Option7TurnRecord => ({
  assetId: 'a',
  branchId: 'b',
  turn: n,
  turnsExecuted: n,
  text: `t${n}`,
  entries: [],
})
/** A turn whose arguments cannot be read, so encoding it throws. */
const unreadableTurn = (n: number): Option7TurnRecord => {
  const args = Object.defineProperty({}, 'x', {
    enumerable: true,
    get: () => {
      throw new Error('unreadable argument')
    },
  })
  return { ...turn(n), entries: [{ callId: 'c', tool: 'bash', arguments: args, result: 'r' }] }
}

function setup(t: TestContext, sessionId = 'one-state') {
  const directory = mkdtempSync(join(tmpdir(), 'kovo-one-state-transcript-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const runtime = virtualHostRuntime()
  const errors: string[] = []
  const hooks = { onError: (): void => {} }
  const onError = (message: string): void => {
    errors.push(message)
    hooks.onError()
  }
  const writer = createV9DurableTranscriptWriter({ directory, sessionId, runtime, onError })
  return { writer, runtime, errors, hooks }
}
const refuseInserts = (writer: V9DurableTranscriptWriter): void => {
  using db = new DatabaseSync(writer.sessionPath)
  db.exec(`CREATE TRIGGER refuse_transcript_write BEFORE INSERT ON entries
    BEGIN SELECT RAISE(ABORT, 'test transcript write refused'); END`)
}
/** Until `n` turns are written or the writer fails: real file work can outlast any number of steps of the virtual clock. */
const written = async (writer: V9DurableTranscriptWriter, n: number): Promise<number> => {
  while (writer.turnsWritten() < n && writer.durability().error === null) await nextTurn()
  return writer.turnsWritten()
}
const storedTurns = (writer: V9DurableTranscriptWriter): number[] => {
  using db = new DatabaseSync(writer.sessionPath, { readOnly: true })
  const rows = db.prepare('SELECT record FROM entries ORDER BY commit_seq').all()
  return rows.map(r => JSON.parse(String(r['record'])).data.turnsExecuted as number)
}

test('waiting, then a failed open: the batch keeps its timer and is dropped when the timer fires', async t => {
  const { writer, runtime, errors } = setup(t, '../unsafe')
  writer.recordTurn(turn(1))
  await runtime.advance(0)
  const error = errors[0] ?? null
  assert.match(error ?? '', /could not open durable transcript/)
  assert.deepEqual(writer.durability(), { recorded: 1, committed: 0, dropped: 0, error })
  assert.equal(runtime.pendingTimers(), 1)

  writer.recordTurn(turn(2))
  assert.deepEqual(writer.durability(), { recorded: 2, committed: 0, dropped: 1, error })
  await runtime.advance(TRANSCRIPT_BATCH_FLUSH_MS)
  assert.deepEqual(writer.durability(), { recorded: 2, committed: 0, dropped: 2, error })
  assert.equal(runtime.pendingTimers(), 0)
  assert.equal(errors.length, 1)
})

test('waiting, then an unreadable turn: the earlier turn is dropped with it and nothing is written', async t => {
  const { writer, runtime, errors } = setup(t)
  await writer.flush()
  writer.recordTurn(turn(1))
  writer.recordTurn(unreadableTurn(2))
  const error = errors[0] ?? null
  assert.match(error ?? '', /could not encode turn 2: unreadable argument/)
  assert.deepEqual(writer.durability(), { recorded: 2, committed: 0, dropped: 1, error })
  assert.equal(runtime.pendingTimers(), 1)
  assert.deepEqual(await writer.flush(), { recorded: 2, committed: 0, dropped: 2, error })
  assert.equal(runtime.pendingTimers(), 0)
  await writer.close()
  assert.deepEqual(storedTurns(writer), [])
})

test('closed while the file still opens: the waiting turn commits, a later one is dropped without an error', async t => {
  const { writer, runtime, errors } = setup(t)
  writer.recordTurn(turn(1))
  const closing = writer.close()
  assert.equal(runtime.pendingTimers(), 0, 'closing takes the batch from its timer')
  writer.recordTurn(turn(2))
  assert.deepEqual(writer.durability(), { recorded: 2, committed: 0, dropped: 1, error: null })
  assert.equal(writer.close(), closing, 'every close waits for the same end')
  await closing
  assert.deepEqual(await writer.flush(), { recorded: 2, committed: 1, dropped: 1, error: null })
  assert.deepEqual(storedTurns(writer), [1])
  assert.deepEqual(errors, [])
})

test('closed, then the last batch is refused: the failure is still reported once', async t => {
  const { writer, errors } = setup(t)
  await writer.flush()
  refuseInserts(writer)
  writer.recordTurn(turn(1))
  const closing = writer.close()
  assert.deepEqual(errors, [])
  await closing
  const error = errors[0] ?? null
  assert.match(error ?? '', /could not persist turns 1\.\.1/)
  writer.recordTurn(turn(2))
  assert.equal(writer.close(), closing)
  await closing
  assert.deepEqual(writer.durability(), { recorded: 2, committed: 0, dropped: 2, error })
  assert.equal(errors.length, 1)
})

test('closed from inside the error callback: the waiting batch is taken once and the close ends', async t => {
  const { writer, runtime, hooks } = setup(t)
  await writer.flush()
  let closing: Promise<void> | undefined
  hooks.onError = () => {
    closing = writer.close()
  }
  writer.recordTurn(turn(1))
  writer.recordTurn(unreadableTurn(2))
  assert.ok(closing)
  assert.equal(writer.close(), closing)
  assert.equal(runtime.pendingTimers(), 0)
  await closing
  const { recorded, committed, dropped } = writer.durability()
  assert.deepEqual({ recorded, committed, dropped }, { recorded: 2, committed: 0, dropped: 2 })
})

test('a full batch leaves no timer, and the next turn waits for a full window of its own', async t => {
  const { writer, runtime } = setup(t)
  for (let n = 1; n < TRANSCRIPT_BATCH_MAX_ROWS; n++) writer.recordTurn(turn(n))
  assert.equal(runtime.pendingTimers(), 1)
  await runtime.advance(TRANSCRIPT_BATCH_FLUSH_MS - 1)
  assert.equal(writer.turnsWritten(), 0)
  writer.recordTurn(turn(TRANSCRIPT_BATCH_MAX_ROWS))
  assert.equal(runtime.pendingTimers(), 0)
  writer.recordTurn(turn(TRANSCRIPT_BATCH_MAX_ROWS + 1))
  await runtime.advance(TRANSCRIPT_BATCH_FLUSH_MS - 1)
  assert.equal(await written(writer, TRANSCRIPT_BATCH_MAX_ROWS), TRANSCRIPT_BATCH_MAX_ROWS)
  assert.equal(runtime.pendingTimers(), 1, 'the next turn still waits')
  await runtime.advance(1)
  assert.equal(runtime.pendingTimers(), 0)
  assert.equal(await written(writer, TRANSCRIPT_BATCH_MAX_ROWS + 1), TRANSCRIPT_BATCH_MAX_ROWS + 1)
  await writer.close()
  const all = Array.from({ length: TRANSCRIPT_BATCH_MAX_ROWS + 1 }, (_, i) => i + 1)
  assert.deepEqual(storedTurns(writer), all)
})
