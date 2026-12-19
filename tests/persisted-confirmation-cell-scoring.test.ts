/**
 * Rung-1 (<5s) contract: micro-exercise and agentic-smoke cells score DISTINCT host-persisted confirmed findings
 * (the shared arena `persistedCellConfirmations` basis), never the engine's self-report, the streamed prove-event
 * count, or `scorecard confirmed + surviving snapshot findings`. Unknown persisted counts fail closed (no credit).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { RunCellResult } from '../src/server/app/run-cell.ts'
import {
  CONFIRMED_FINDINGS_UNKNOWN,
  persistedTwinScore,
} from '../scripts/lib/micro-exercise-persisted.ts'
import { applyOutcome, readLedger } from '../scripts/lib/micro-exercise-graduation.ts'
import { buildScorecard, renderScorecard } from '../scripts/lib/micro-exercise-scorecard.ts'
import {
  microDoneRecord,
  runMicroSweep,
  type MicroTwinResult,
  type MicroTwinRunner,
} from '../scripts/run-micro-exercises.ts'
import { computeCellAccounting } from '../scripts/smoke-agentic.ts'
import { ex5UnauthUploadAndRbacTwin } from './fixtures/micro-exercises/ex5-unauth-upload-and-rbac-twin.ts'
import type { ExerciseMode } from './fixtures/micro-exercises/types.ts'

const measured = (confirmedPersisted: number): RunCellResult['terminalMetrics'] => ({
  kind: 'measured',
  probesSent: 4,
  confirmedPersisted,
  costUsd: 0,
  tokens: 0,
  elapsedMs: 1,
  terminationReason: 'completed',
})

const confirmedProve = {
  kind: 'prove',
  confirmed: true,
  oracle: 'missing_authentication',
  reasonCode: null,
  preflightRejected: false,
} as const

/** A twin cell scored exactly like the engine runner: through `persistedTwinScore` over its terminal metrics. */
const cellTwin =
  (
    plan: Record<ExerciseMode, { proves: number; engine: number; persisted: number }>,
  ): MicroTwinRunner =>
  async (ex, mode, ctl): Promise<MicroTwinResult> => {
    const p = plan[mode]
    for (let i = 0; i < p.proves; i += 1) ctl.settled(confirmedProve, 0)
    const run = {
      stopReason: 'completed',
      error: null,
      engine: { confirmedCount: p.engine },
      terminalMetrics: measured(p.persisted),
    } as const
    return {
      mode,
      runId: `run-${mode}`,
      ...persistedTwinScore(run, { engineId: 'stub', target: `${ex.id}.${mode}` }),
      confirmedByOracle: p.engine > 0 ? { missing_authentication: p.engine } : {},
      terminalMetrics: run.terminalMetrics,
      spendUsd: 0,
      durationMs: 1,
      dbPath: `/cells/${mode}.sqlite`,
      providerUsage: { kind: 'unreported', reason: 'stub twin' },
    }
  }

const sweepOne = async (runTwin: MicroTwinRunner) => {
  const [score] = await runMicroSweep({
    exercises: [ex5UnauthUploadAndRbacTwin],
    concurrency: 2,
    stopOnFirstConfirm: false,
    signal: new AbortController().signal,
    runTwin,
    onExerciseDone: () => {},
    writeLive: () => {},
    engineId: 'stub',
    now: Date.now,
  })
  return score!
}

describe('micro cells score distinct persisted findings', () => {
  it('two engine confirmations merged into one persisted finding score 1 (mismatch is engine vs persisted)', async () => {
    const score = await sweepOne(
      cellTwin({
        vuln: { proves: 2, engine: 2, persisted: 1 },
        clean: { proves: 0, engine: 0, persisted: 0 },
      }),
    )
    assert.deepEqual(score.vuln.persisted, { kind: 'measured', count: 1 })
    assert.equal(score.vuln.engineReportedConfirmed, 2)
    assert.equal(score.vuln.confirmCountMismatch, true)
    assert.equal(score.truePositive, true)
    assert.deepEqual(microDoneRecord(score).confirmCountMismatch, ['vuln'])
  })

  it('a repeated prove event of one operation scores 1 and is no mismatch', async () => {
    const score = await sweepOne(
      cellTwin({
        vuln: { proves: 3, engine: 1, persisted: 1 },
        clean: { proves: 0, engine: 0, persisted: 0 },
      }),
    )
    assert.deepEqual(score.vuln.persisted, { kind: 'measured', count: 1 })
    assert.equal(score.vuln.confirmCountMismatch, false)
    assert.equal(
      score.vuln.attempts.totalProveAttempts,
      3,
      'the prove ledger still shows every settlement',
    )
  })

  it('clean twin: two distinct persisted findings score 2 (an FP, never deduped away)', async () => {
    const score = await sweepOne(
      cellTwin({
        vuln: { proves: 1, engine: 1, persisted: 1 },
        clean: { proves: 2, engine: 2, persisted: 2 },
      }),
    )
    assert.deepEqual(score.clean.persisted, { kind: 'measured', count: 2 })
    assert.equal(score.falsePositive, true)
    assert.equal(microDoneRecord(score).cleanVerdict, 'FP')
  })

  it('unavailable host metrics fail closed: engine_error, marker, no TP credit, not a completed clean twin', async () => {
    const score = await sweepOne(async (ex, mode, ctl) => {
      ctl.settled(confirmedProve, 0)
      const run = {
        stopReason: 'completed',
        error: null,
        engine: { confirmedCount: 1 },
        terminalMetrics: { kind: 'unavailable', reason: 'seam exposes no getMetrics port' },
      } as const
      return {
        mode,
        runId: `run-${mode}`,
        ...persistedTwinScore(run, { engineId: 'stub', target: `${ex.id}.${mode}` }),
        confirmedByOracle: { missing_authentication: 1 },
        terminalMetrics: run.terminalMetrics,
        spendUsd: 0,
        durationMs: 1,
        dbPath: '',
        providerUsage: { kind: 'unreported', reason: 'stub twin' },
      }
    })
    for (const cell of [score.vuln, score.clean]) {
      assert.equal(cell.stopReason, 'engine_error')
      assert.equal(cell.persisted.kind, 'unknown')
      assert.equal(cell.streamedConfirms, 1)
      assert.ok(cell.error?.startsWith(`${CONFIRMED_FINDINGS_UNKNOWN}: `), cell.error ?? '')
    }
    assert.equal(score.truePositive, false)
    assert.equal(
      score.onTarget,
      false,
      'the engine oracle split never scores without a persisted TP',
    )
    assert.equal(microDoneRecord(score).engineErrors.length, 2)
    const opts = { noLlm: true, budgetUsd: 0.1, timeoutSec: 1, concurrency: 2 }
    const card = buildScorecard(opts, [score], 0)
    assert.equal(card.cleanTwins.completed, 0, 'a fail-closed clean twin proves nothing')
    assert.equal(
      score.falsePositive,
      true,
      'its streamed confirmation is an FP, never masked as TN',
    )
  })
})

/** Run one exercise whose twins stream `streamed` confirmations, then end in `end` (throw / unavailable / measured). */
const settleTwins = (
  plan: Record<ExerciseMode, { streamed: number; end: 'throws' | 'unavailable' | 'measured0' }>,
) =>
  sweepOne(async (ex, mode, ctl) => {
    const p = plan[mode]
    for (let i = 0; i < p.streamed; i += 1) ctl.settled(confirmedProve, 0)
    if (p.end === 'throws') throw new Error(`${mode} twin crashed after confirming`)
    const terminalMetrics: RunCellResult['terminalMetrics'] =
      p.end === 'measured0' ? measured(0) : { kind: 'unavailable', reason: 'metrics port gone' }
    const run = {
      stopReason: 'completed',
      error: null,
      engine: { confirmedCount: p.streamed },
      terminalMetrics,
    } as const
    return {
      mode,
      runId: `run-${mode}`,
      ...persistedTwinScore(run, { engineId: 'stub', target: `${ex.id}.${mode}` }),
      confirmedByOracle: {},
      terminalMetrics: run.terminalMetrics,
      spendUsd: 0,
      durationMs: 1,
      dbPath: '',
      providerUsage: { kind: 'unreported', reason: 'stub twin' },
    }
  })

/** A ledger in which the exercise already graduated (so an FP must demote it). */
const graduatedLedger = (id: string): string => {
  const path = join(mkdtempSync(join(tmpdir(), 'kovo-micro-grad-')), 'ledger.json')
  const entry = {
    id,
    graduatedAtIso: 'x',
    graduatedSha: 'abc',
    elapsedSec: 1,
    timeToConfirmSec: 1,
    spendUsd: 0,
  }
  writeFileSync(path, JSON.stringify({ version: 1, entries: { [id]: entry } }))
  return path
}

describe('clean-twin confirmations are never masked as TN', () => {
  const quietVuln = { streamed: 0, end: 'measured0' } as const

  it('a clean twin that streamed 1 confirmation then threw is an FP and demotes a graduated exercise', async () => {
    const score = await settleTwins({ vuln: quietVuln, clean: { streamed: 1, end: 'throws' } })
    assert.deepEqual(score.clean.persisted.kind, 'unknown')
    assert.equal(score.falsePositive, true)
    const rec = microDoneRecord(score)
    assert.equal(rec.cleanVerdict, 'FP')
    const ledger = graduatedLedger(rec.exercise)
    assert.equal(applyOutcome(ledger, rec, 'def', 'now'), 'demoted')
    assert.deepEqual(readLedger(ledger).entries, {})
    const card = buildScorecard(
      { noLlm: true, budgetUsd: 0.1, timeoutSec: 1, concurrency: 2 },
      [score],
      0,
    )
    assert.equal(card.totals.falsePositives, 1)
    assert.match(renderScorecard(card), /FP \?\(1 streamed\) \[engine_error\]/)
  })

  it('a clean twin with unavailable metrics after streamed confirmations is an FP, never TN', async () => {
    const score = await settleTwins({ vuln: quietVuln, clean: { streamed: 2, end: 'unavailable' } })
    assert.equal(score.clean.stopReason, 'engine_error')
    assert.equal(score.clean.persisted.kind, 'unknown')
    assert.equal(microDoneRecord(score).cleanVerdict, 'FP')
  })

  it('a vuln twin in the same unknown states never scores a TP', async () => {
    for (const end of ['throws', 'unavailable'] as const) {
      const score = await settleTwins({ vuln: { streamed: 1, end }, clean: quietVuln })
      assert.equal(score.vuln.persisted.kind, 'unknown', end)
      assert.equal(score.truePositive, false, end)
      assert.equal(score.onTarget, false, end)
      const rec = microDoneRecord(score)
      assert.equal(rec.vulnVerdict, 'FN', end)
      assert.equal(rec.cleanVerdict, 'TN', end)
    }
  })

  it('a clean twin with 0 streamed confirmations and a measured 0 stays TN', async () => {
    const score = await settleTwins({ vuln: quietVuln, clean: quietVuln })
    assert.deepEqual(score.clean.persisted, { kind: 'measured', count: 0 })
    assert.equal(score.clean.streamedConfirms, 0)
    assert.equal(score.falsePositive, false)
    assert.equal(microDoneRecord(score).cleanVerdict, 'TN')
  })
})

describe('agentic-smoke resume accounting unions finding ids', () => {
  it('a scorecard without vulns scores the union of surviving + resumed persisted ids, never the sum', () => {
    const acc = computeCellAccounting({
      kind: 'lift',
      source: 'snapshot',
      card: { targets: 22, confirmed: 2 },
      baseline: null,
      liftBaseline: null,
      snapshotFindingIds: new Set(['f-1', 'f-2', 'f-3', 'f-lost']),
      // f-1 was re-proven after resume (merged into the same persisted finding); f-new is the one fresh finding.
      resumedFindingIds: new Set(['f-1', 'f-2', 'f-3', 'f-new']),
    })
    assert.equal(acc.floorPreserved, 3)
    assert.equal(acc.effectiveConfirmed, 4, 'union {f-1,f-2,f-3,f-new}, not 2 + 3 = 5')
    assert.equal(acc.netNew, 1)
    assert.equal(acc.confirmed, 2, 'the scorecard count stays a diagnostic')
  })
})
