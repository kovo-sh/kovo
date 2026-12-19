/**
 * Producer -> digest contract (SYSTEMATIC-PERF-CADENCE a): every perf-telemetry reducer is fed lines built by the REAL
 * producer functions (with the dispatcher's `[kovo-dispatch] ` prefix where the dispatcher adds one) and must count
 * them. A producer format change must break this test, never silently zero the digest.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { ENQUEUE_AUTOFIX_SUBJECT } from '../scripts/lib/enqueue-autofix.mts'
import { PRE_ENQUEUE_SHARD_THRESHOLD } from '../scripts/lib/gate-batch-dispatch.mts'
import {
  formatGateCacheHitLine,
  formatGateStartLine,
} from '../scripts/lib/merge-batch-gate-log-lines.mts'
import { createLandingTiming } from '../scripts/lib/merge-batch-landing-timing.mts'
import { formatSoloFanoutLine } from '../scripts/lib/merge-batch-solo-fanout.mts'
import { infraFaultLine } from '../scripts/lib/merge-infra-verdict.mts'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import { recordBatchOutcome } from '../scripts/lib/merge-train-batch-size.mts'
import {
  formatGeneratedResetFailedLine,
  GENERATED_RESET_SUBJECT,
} from '../scripts/lib/merge-train-generated-reset.mts'
import {
  DISPATCH_LOG_PREFIX,
  formatPreEnqueueFailure,
  formatPreEnqueueLine,
  type PreEnqueueResult,
} from '../scripts/lib/pre-enqueue-check.mts'
import { GATE_TREE_CACHE_DELTA_TAG } from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import {
  reduceMergeTrain,
  reducePreEnqueue,
  reduceWorkerLogs,
} from '../scripts/lib/perf-telemetry-layers.mts'

type FormatDispatchSummary = (o: Record<string, unknown>) => string
const { formatDispatchSummary } = (await import('../scripts/dispatch-worker.mjs' as string)) as {
  formatDispatchSummary: FormatDispatchSummary
}
const { flakeLedgerEntries, isTimeoutFlakeRow } = (await import(
  '../scripts/run-fast-tests.mjs' as string
)) as {
  flakeLedgerEntries(
    flaky: { file: string; reason: string; first: { host: object } }[],
    o: { sha: string },
  ): object[]
  isTimeoutFlakeRow(row: unknown): boolean
}

// Eligible to shard: one file above the producer's threshold.
const stats = {
  selected: PRE_ENQUEUE_SHARD_THRESHOLD + 1,
  deferredBuild: 0,
  selection: 'graph',
  matchedGuards: 2,
}
const passed: PreEnqueueResult = { ok: true, tsc: 'ok', elapsedMs: 1000, sharded: 0, ...stats }
const failed: Extract<PreEnqueueResult, { ok: false }> = {
  ok: false,
  reason: 'fast-test',
  detail: 'd',
  failedFiles: ['tests/a.test.ts'],
  firstError: 'boom',
  elapsedMs: 3000,
  sharded: 2,
  ...stats,
}

test('worker layer counts the real dispatch-worker DONE summary, bare and dispatcher-prefixed', () => {
  const summary = (exitCode: number) =>
    formatDispatchSummary({
      res: { action: 'claude', exitCode },
      mode: 'implement',
      models: ['m'],
      branch: 'b',
      head: 'h',
      durationMs: 125_000,
      logPath: '/x.log',
      resultText: '',
    })
  const r = reduceWorkerLogs([summary(0), `${DISPATCH_LOG_PREFIX}${summary(1)}`])
  assert.equal(r.runs, 2)
  assert.equal(r.implementRuns, 2)
  assert.equal(r.implementRun1PassPct, 50)
  assert.equal(r.medianDurationSec, 125)
})

test('pre-enqueue layer counts the real summary lines the dispatcher writes', () => {
  const log = [
    `${DISPATCH_LOG_PREFIX}${formatPreEnqueueLine('job=s1', passed)}`,
    formatPreEnqueueFailure('s2', failed), // `[kovo-dispatch] PRE_ENQUEUE_FAIL job=s2 ...` + its failure body
    formatPreEnqueueLine('a1b2c3', passed), // enqueue CLI: unprefixed
    `${DISPATCH_LOG_PREFIX}${formatPreEnqueueLine('job=s3', { ...passed, skipped: 'no-branch' })}`,
    // At the threshold: one node by design, never a fallback.
    formatPreEnqueueLine('s4', { ...passed, selected: PRE_ENQUEUE_SHARD_THRESHOLD }),
  ].join('\n')
  const r = reducePreEnqueue([log], null, [])
  assert.equal(r.checks, 5)
  assert.equal(r.failures, 1)
  assert.equal(r.p90ElapsedMs, 3000)
  assert.equal(r.shardEligibleChecks, 4)
  assert.equal(r.preEnqueueSingleNodeFallbackPct, 75)
  assert.equal(r.avgMatchedGuards, 2)
})

test('merge-train layer counts every real merge-log producer line and regen commit subject', t => {
  const dir = mkdtempSync(join(tmpdir(), 'perf-contract-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const landed = createLandingTiming({
    now: () => 10_000,
    startedAt: 0,
    claimedAt: {},
    claimWindow: { kind: 'head' },
    logDir: dir,
    say: () => {},
  }).landed({ group: 1, sha: 'abcdef0123456789', branches: ['a'], phases: {}, logPath: '' })
  const adapt = recordBatchOutcome(
    {},
    [{ branch: 'a' }],
    [{ branch: 'a', status: MERGE_STATUS.GATE_FAILED, sha: 's' }],
  )
  assert.ok(adapt)
  const log = [
    `[merge-batch] ${landed}`,
    landed, // the standing log echoes the landing its gate log already holds: one landing, counted once
    `[merge-batch] ${adapt}`,
    formatSoloFanoutLine({ batch: 1, nodes: 2, passed: 2, failed: 0, wallMs: 10 }),
    formatGateCacheHitLine('abc', 'def', 'gate'),
    formatGateStartLine('x', '', undefined),
    // resolveAttestedGate's delta line as merge-batch's default gate writes it (the delta gate's GATE_START is above).
    `[merge-batch] ${GATE_TREE_CACHE_DELTA_TAG} files=1 selected=2 tree=t attested_tree=a lane=fast`,
    formatGeneratedResetFailedLine('p', 'r\nmore'),
    infraFaultLine({ site: 'gate', branches: ['a'], fault: 'spawn', detail: 'd' }),
  ].join('\n')
  const r = reduceMergeTrain({
    mergeLogTexts: [log],
    unclockedLogTexts: [],
    landings: [{ sha: 'abcdef0123456789', batchId: 'b1' }],
    timeoutFlakeShas: new Set(),
    queueWaitMs: [],
    commitSubjects: [
      'feat: a',
      GENERATED_RESET_SUBJECT,
      `${ENQUEUE_AUTOFIX_SUBJECT}: oxfmt 1 file(s) before enqueue`,
      'Merge agents/x (merge batch)',
    ],
  })
  assert.deepEqual(
    {
      landings: r.landings,
      batchAdaptOutcomes: r.batchAdaptOutcomes,
      batchAdaptSplitPct: r.batchAdaptSplitPct,
      soloFanouts: r.soloFanouts,
      gateTreeCacheHitPct: r.gateTreeCacheHitPct,
      gateDeltaReusePct: r.gateDeltaReusePct,
      generatedResetFailures: r.generatedResetFailures,
      mergeInfraFaults: r.mergeInfraFaults,
      regenCommits: r.regenCommits,
    },
    {
      landings: 1,
      batchAdaptOutcomes: 1,
      batchAdaptSplitPct: 100,
      soloFanouts: 1,
      // The gate-cache skip and the delta attestation hit both reuse a prior pass: 2 of 2 gates.
      gateTreeCacheHitPct: 100,
      gateDeltaReusePct: 50,
      generatedResetFailures: 1,
      mergeInfraFaults: 1,
      regenCommits: 2,
    },
  )
})

test('timeout flake rows: the real ledger producer rows of a wall-cap kill and a case timeout count, others not', () => {
  const first = {
    host: { name: 'h1', cores: 8, load1: 7.5, slotWaitMs: 0, slotsHeld: 6, slotsTotal: 6 },
  }
  const rows = flakeLedgerEntries(
    [
      { file: 'tests/a.test.ts', reason: '<timeout> — TIMEOUT (>55s)', first },
      { file: 'tests/b.test.ts', reason: 'case > x — test timed out after 20000ms', first },
      { file: 'tests/c.test.ts', reason: 'case > y — false !== true', first },
    ],
    { sha: 'abc1234' },
  )
  assert.deepEqual(rows.map(isTimeoutFlakeRow), [true, true, false])
  assert.equal(isTimeoutFlakeRow({ reason: 'TIMEOUT (>55s)' }), false, 'not an isolated-retry row')
})
