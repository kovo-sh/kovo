import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { Store } from '../src/server/store.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { execFileAsync, makeTempDir, repoRoot, setupApprovedRun } from './v4-tier-helpers.ts'

test('real transcript writes round-trip through the worker reader and the recall collector with corrupt rows', async t => {
  const root = makeTempDir(t, 'kovo-transcript-roundtrip-')
  const engine = 'coding-swarm-minimal'
  const target = 'loopback'
  const directory = join(root, 'slot-0', `${engine}_${target}`)
  const storage = new Store(directory)
  try {
    const { runId } = await setupApprovedRun(storage)
    const run = storage.run(runId)
    const assignment = storage.makeWorker(
      run,
      'investigation',
      run.candidates[0],
      'Transcript test',
      'Read back durable turns',
    )
    const writer = createV9DurableTranscriptWriter({ directory, sessionId: assignment.sessionId })
    writer.recordTurn({
      assetId: 'a',
      branchId: 'b',
      turn: 1,
      turnsExecuted: 1,
      text: 'Beginning the check.',
      entries: [],
    })
    writer.recordTurn({
      assetId: 'a',
      branchId: 'b',
      turn: 2,
      turnsExecuted: 2,
      text: 'Checking the recorded result.',
      entries: [
        {
          callId: 'proof-call',
          tool: 'bash',
          arguments: { command: 'kovo-run --prove transcript_canary' },
          result: 'exit=0\n{"confirmed":true}',
        },
      ],
    })
    await writer.close()
    assert.equal(writer.turnsWritten(), 2)
    assert.deepEqual(writer.durability(), { recorded: 2, committed: 2, dropped: 0, error: null })

    const checkReaders = async (expectedUnreadableRows: number) => {
      // The real CLI's collect command calls collectTranscriptTelemetry and serializes its result.
      const { stdout } = await execFileAsync(
        process.execPath,
        [
          'scripts/recall-canary.mjs',
          'collect',
          '--transcripts',
          root,
          '--engines',
          engine,
          '--targets',
          target,
        ],
        { cwd: repoRoot },
      )
      const telemetry = JSON.parse(stdout).telemetry[engine]
      assert.equal(telemetry.proveCalls, 1)
      assert.equal(telemetry.unreadableRows, expectedUnreadableRows)
      assert.equal(telemetry.unreadableSessions, expectedUnreadableRows)

      const session = readWorkerSession(storage, runId, assignment.id)
      assert.deepEqual(
        session.turns.map(turn => turn.text),
        ['Beginning the check.', 'Checking the recorded result.'],
      )
      const proveCalls = session.turns
        .flatMap(turn => turn.tools)
        .filter(tool => tool.status === 'finding')
      assert.equal(proveCalls.length, 1)
      assert.equal(proveCalls[0]?.id, 'proof-call')
      assert.equal(session.unreadableRows, expectedUnreadableRows)
    }
    await checkReaders(0)

    {
      using db = new DatabaseSync(writer.sessionPath)
      db.exec('PRAGMA ignore_check_constraints = ON')
      db.prepare(`INSERT INTO entries (conversation_id, commit_seq, record)
        SELECT conversation_id, 0, ? FROM entries LIMIT 1`).run('{invalid')
    }
    await checkReaders(1)
  } finally {
    storage.close()
  }
})
