/**
 * Rung-1 (<5s) proof: a clean twin cut off by an operator abort (`stopReason: 'aborted'`, 0 persisted findings) never
 * ran its control, so it must not count as the TN that graduates the exercise in the graduate-on-green ledger. Drives
 * the real `runMicroSweep` -> `microDoneRecord` -> `createDoneSink` -> `graduationRecorder` path. The completed
 * clean-twin control (same inputs, the twin ran to completion) must keep graduating.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  createDoneSink,
  microDoneRecord,
  runMicroSweep,
  type MicroTwinResult,
  type MicroTwinRunner,
} from '../scripts/run-micro-exercises.ts'
import * as grad from '../scripts/lib/micro-exercise-graduation.ts'
import { buildScorecard, renderScorecard } from '../scripts/lib/micro-exercise-scorecard.ts'
import { REMOTE_JOB_STARTED_MARKER } from '../scripts/lib/remote-job-launch.mts'
import type { ExerciseMode } from './fixtures/micro-exercises/types.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const ledgerPath = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'micro-grad-abort-'))
  dirs.push(d)
  return join(d, 'ledger.json')
}

function twin(
  mode: ExerciseMode,
  confirmed: number,
  stopReason: MicroTwinResult['stopReason'],
): MicroTwinResult {
  return {
    mode,
    runId: `run-${randomUUID()}`,
    stopReason,
    error: null,
    persisted: { kind: 'measured', count: confirmed },
    engineReportedConfirmed: confirmed,
    confirmedByOracle: confirmed > 0 ? { file_boundary: confirmed } : {},
    terminalMetrics: { kind: 'unavailable', reason: 'stub twin' },
    spendUsd: 0.01,
    durationMs: 1,
    dbPath: `/cells/${mode}/kovo.sqlite`,
    providerUsage: { kind: 'unreported', reason: 'stub twin' },
  }
}

/** Settle the positive cell before the clean control reports its outcome. */
async function sweepWithCleanTwin(cleanOutcome: MicroTwinResult['stopReason'] | 'unmeasured') {
  const path = ledgerPath()
  const [ex] = grad.EXERCISE_REGISTRY
  const operator = new AbortController()
  let vulnSettled!: () => void
  const vulnDone = new Promise<void>(r => (vulnSettled = r))
  const runTwin: MicroTwinRunner = async (_ex, mode, ctl) => {
    if (mode === 'vuln') {
      vulnSettled()
      return twin('vuln', 1, 'completed')
    }
    if (cleanOutcome === 'aborted') {
      // Ctrl-C mid-sweep: the clean twin is cut off before it proved anything.
      await new Promise<void>(r => ctl.signal.addEventListener('abort', () => r(), { once: true }))
      return twin('clean', 0, 'aborted')
    }
    await vulnDone
    if (cleanOutcome === 'unmeasured') {
      return {
        ...twin('clean', 0, 'completed'),
        persisted: { kind: 'unknown', reason: 'no persisted count' },
      }
    }
    return twin('clean', 0, cleanOutcome)
  }
  const sink = createDoneSink(
    null,
    () => {},
    grad.graduationRecorder(path, () => 'cafe'),
  )
  const run = runMicroSweep({
    exercises: [ex!],
    concurrency: 2,
    stopOnFirstConfirm: true,
    signal: operator.signal,
    runTwin,
    onExerciseDone: s => sink(microDoneRecord(s)),
    writeLive: () => {},
    engineId: 'coding-swarm-coordinator',
    now: Date.now,
  })
  await vulnDone
  if (cleanOutcome === 'aborted') operator.abort()
  const scores = await run
  return { id: ex!.id, entries: grad.readLedger(path).entries, scores }
}

describe('graduate-on-green ledger vs an aborted clean twin', () => {
  it('control: a clean twin that ran to completion with 0 findings graduates the exercise', async () => {
    const { id, entries, scores } = await sweepWithCleanTwin('completed')
    assert.equal(microDoneRecord(scores[0]!).cleanVerdict, 'TN')
    assert.deepEqual(Object.keys(entries), [id])
  })

  it('an aborted clean twin (control never ran) does not graduate the exercise', async () => {
    const { id, entries, scores } = await sweepWithCleanTwin('aborted')
    const card = buildScorecard(
      { noLlm: true, budgetUsd: 0.25, timeoutSec: 1, concurrency: 2 },
      scores,
      0,
    )
    // The scorecard itself already says the clean control proved nothing ...
    assert.equal(card.cleanTwins.completed, 0, 'scorecard: aborted clean twin is not completed')
    assert.match(renderScorecard(card), /incomplete 0 \[aborted\]/)
    assert.equal(microDoneRecord(scores[0]!).cleanVerdict, 'incomplete')
    // ... so the ledger must not record the exercise as graduated (else --frontier-only skips it forever).
    assert.equal(
      id in entries,
      false,
      `aborted clean twin graduated ${id}: ledger=${JSON.stringify(entries)}`,
    )
  })

  for (const outcome of ['timed_out', 'budget_exhausted', 'unmeasured'] as const) {
    it(`a clean control with outcome ${outcome} is incomplete`, async () => {
      const { entries, scores } = await sweepWithCleanTwin(outcome)
      assert.equal(microDoneRecord(scores[0]!).cleanVerdict, 'incomplete')
      assert.deepEqual(entries, {})
    })
  }

  it('the CLI fails when a shard reports an aborted control, even with a legacy TN verdict', async () => {
    const { scores } = await sweepWithCleanTwin('aborted')
    const ledger = ledgerPath()
    const ssh = `${ledger}.ssh`
    const shardRecord = `${ledger}.shard.jsonl`
    const cliRecords = `${ledger}.cli.jsonl`
    writeFileSync(
      shardRecord,
      JSON.stringify({ ...microDoneRecord(scores[0]!), cleanVerdict: 'TN' }) + '\n',
    )
    writeFileSync(
      ssh,
      `#!/bin/sh
case "$*" in
  *__KOVO_PREFLIGHT__=*) echo "__KOVO_PREFLIGHT__=OK 1 1 - /tmp/kovo-micro-shard" ;;
  *) cat >/dev/null; echo "${REMOTE_JOB_STARTED_MARKER}1" >&2; cat "$MICRO_TEST_SHARD_RECORD" ;;
esac
`,
      { mode: 0o700 },
    )
    const run = spawnSync(
      process.execPath,
      [
        'scripts/run-micro-exercises.ts',
        '--remote',
        'kovo-worker-1',
        '--only',
        'ex1',
        '--no-llm',
        '--graduation-ledger',
        ledger,
        '--stream-jsonl',
        cliRecords,
      ],
      {
        encoding: 'utf8',
        timeout: 10_000,
        env: {
          ...process.env,
          KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
          KOVO_SSH_BIN: ssh,
          KOVO_SCP_BIN: ssh,
          MICRO_TEST_SHARD_RECORD: shardRecord,
        },
      },
    )
    const result = {
      code: run.status ?? run.signal ?? run.error?.message,
      out: run.stdout,
      err: run.stderr,
    }
    assert.equal(result.code, 1, result.out + result.err)
    assert.match(result.out, /clean=incomplete/)
    assert.match(result.out, /0\/1 completed/)
    assert.equal(JSON.parse(readFileSync(cliRecords, 'utf8')).cleanVerdict, 'incomplete')
    assert.deepEqual(grad.readLedger(ledger).entries, {})
  })
})
