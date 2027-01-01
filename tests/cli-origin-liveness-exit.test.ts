/**
 * `kovo scan` exit code + `summary.json` for an engine that stopped abnormally (batch-5apps P1-2: a target origin died
 * mid-scan, the swarm stopped `origin_liveness_lost`, its partial progress settled the run `complete`, and the CLI
 * exited GREEN `0` with no trace of the stop in `summary.json`).
 *
 * In-process over a real `Store`: the engine's terminal event is recorded on a real run row from the real
 * `SwarmRunFailedError` / `OriginLivenessLostError` / `swarmRunFailureSettlement` producers, and `cliScanVerdict` (the
 * exact decision `scripts/cli.ts` writes to `summary.json`, stderr and the process exit) reads it back.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { cliScanVerdict } from '../scripts/lib/cli-scan-termination.ts'
import {
  ORIGIN_LIVENESS_LOST_STOP_REASON,
  OriginLivenessLostError,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import {
  SwarmRunFailedError,
  swarmRunFailureSettlement,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { placeRun } from './helpers/place-run.ts'

/** A real store with one scan run; `end` records the terminal event the live seam emits for that ending. */
function settledScan(
  t: TestContext,
  end: 'lost' | 'clean' | 'unreported',
): { storage: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-origin-liveness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: `CLI Scan (${end})`,
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'origin liveness exit',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 10,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  if (end === 'lost') {
    const loss = {
      origin: 'https://app-a.example',
      consecutiveOpens: 2,
      status: null,
      reason: 'connect ECONNREFUSED',
    }
    const err = new SwarmRunFailedError(
      [new OriginLivenessLostError(loss)],
      { kind: 'engine_failure' },
      'coordinator',
    )
    storage.event(runId, 'v9.option7.failed', err.message, {
      settlement: swarmRunFailureSettlement(err),
      stopReason: ORIGIN_LIVENESS_LOST_STOP_REASON,
    })
  } else if (end === 'clean') {
    storage.event(runId, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  }
  // A failed engine with partial progress still settles the run row complete (live-adapters finalizeRun).
  placeRun(storage, runId, { phase: 'complete', status: 'complete' })
  return { storage, runId }
}

test('scan CLI: origin_liveness_lost on a run settled complete exits 1 and summary.json names the stop', t => {
  const lost = settledScan(t, 'lost')
  assert.equal(
    lost.storage.run(lost.runId).status,
    'complete',
    'partial progress settled the run row complete',
  )
  const lostVerdict = cliScanVerdict(lost.storage, lost.runId, 0, 'complete')
  assert.deepEqual(lostVerdict, {
    exitCode: 1,
    outcome: 'failed',
    stopReason: 'origin_liveness_lost',
    settlement: { kind: 'engine_failure' },
    abnormalNotice:
      'Scan stopped abnormally: outcome=failed stopReason=origin_liveness_lost settlement=engine_failure.',
  })
  // Reportable findings keep exit 2 either way.
  assert.equal(cliScanVerdict(lost.storage, lost.runId, 2, 'complete').exitCode, 2)

  // A clean completed scan keeps the --fail-on exit-0 contract; the fields are present, never omitted.
  const clean = settledScan(t, 'clean')
  assert.deepEqual(cliScanVerdict(clean.storage, clean.runId, 0, 'complete'), {
    exitCode: 0,
    outcome: 'completed',
    stopReason: 'finished',
    settlement: null,
    abnormalNotice: null,
  })

  // No terminal event: surfaced explicitly in summary.json; the exit code is judged on the run row alone.
  const unreported = settledScan(t, 'unreported')
  assert.deepEqual(cliScanVerdict(unreported.storage, unreported.runId, 0, 'complete'), {
    exitCode: 0,
    outcome: 'unreported',
    stopReason: null,
    settlement: null,
    abnormalNotice: null,
  })
})

test('scan CLI: an unrecognized stop reason fails closed; the latest terminal event wins', t => {
  const { storage, runId } = settledScan(t, 'clean')
  storage.event(runId, 'v9.option7.completed', 'completed', { stopReason: 'not_a_swarm_reason' })
  const verdict = cliScanVerdict(storage, runId, 0, 'complete')
  assert.equal(verdict.exitCode, 1)
  assert.equal(verdict.stopReason, 'not_a_swarm_reason')
  // A stopped run row keeps exit 1 but prints no "settled complete" notice.
  assert.equal(cliScanVerdict(storage, runId, 0, 'stopped').abnormalNotice, null)
})
