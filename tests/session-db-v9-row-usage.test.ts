/**
 * pmr-5b854c1047ef: the v9 coding-swarm transcript writer persists a served turn's usage, model and latency on the
 * durable row (`record.data.usage`), never on the pi-ai assistant message. `readSessionDb` must surface it on
 * `SessionTurn.usage` / `model` / `durationMs` (round-tripped through the REAL writer, not a planted fixture).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { readSessionDb } from '../src/server/session-query/session-db.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-session-db-usage-'))
after(() => rmSync(dir, { recursive: true, force: true }))

test('readSessionDb lifts v9 row-level data.usage onto the assistant turn', async () => {
  const sessionId = parseSessionId('s-usage-1')
  assert.ok(sessionId)
  const writer = createV9DurableTranscriptWriter({ directory: dir, sessionId })
  const base = { assetId: 'a', branchId: 'b', entries: [] }
  writer.recordTurn({
    ...base,
    turn: 1,
    turnsExecuted: 1,
    text: 'with usage',
    usage: {
      model: 'flash-test',
      durationMs: 1500,
      inputTokens: 1200,
      cachedInputTokens: 800,
      outputTokens: 64,
      costUsd: 0.0042,
    },
  })
  writer.recordTurn({ ...base, turn: 2, turnsExecuted: 2, text: 'no usage' })
  await writer.close()

  const session = readSessionDb(dir, sessionId)
  assert.ok(session.ok)
  const read = session.value
  assert.equal(read.kind, 'read')
  if (read.kind !== 'read') return
  assert.equal(read.turns.length, 2)
  const [withUsage, without] = read.turns
  assert.equal(withUsage!.model, 'flash-test')
  assert.equal(withUsage!.durationMs, 1500)
  assert.deepEqual(withUsage!.usage, {
    inputTokens: 400,
    outputTokens: 64,
    cacheReadTokens: 800,
    cacheWriteTokens: 0,
    reasoningTokens: null,
    totalTokens: 1264,
    costUsd: 0.0042,
  })
  assert.equal(without!.usage, null)
  assert.equal(without!.model, null)
  assert.equal(without!.durationMs, null)
})
