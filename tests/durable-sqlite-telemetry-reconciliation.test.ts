/**
 * Durable LLM telemetry reconciliation (< 5s, real `kovo.sqlite` Store, no Docker / live LLM):
 *   - `lookupRunTokenTelemetry` is an exhaustive `unavailable | measured` ADT: a run that recorded nothing is never a
 *     zero-filled summary;
 *   - every summary level (run, provider, turn bucket, worker) shares ONE cache-rate denominator, and estimated
 *     (abort-before-usage-frame) usage never reaches it;
 *   - the seam bridge's `close()` flushes all 20 canonical LLM counters into the run's `kovo.sqlite` events, matching
 *     the in-memory summary exactly; a run with no telemetry flushes an explicit `unavailable` record; a failed write
 *     is counted, never swallowed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { newProject, newRun } from '../src/domain.ts'
import {
  LLM_COUNTERS,
  LLM_FINISH_COUNTERS,
  LLM_STALL_COUNTERS,
} from '../src/server/core/ports/llm-telemetry.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  disposeRunTokenTelemetry,
  lookupRunTokenTelemetry,
  recordProviderUsageTelemetry,
  recordTurnContext,
  runLlmTelemetryCounters,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { Store } from '../src/server/store.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'
import { NO_FRONTIER_STORE, ZERO_SEAM_METRICS } from './helpers/seam-test-factory.ts'

const TARGET = 'http://app.test'
const FLUSH_EVENT = 'v9.option7.llm_telemetry'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStoreRun(t: TestContext): { store: Store; dir: string; runId: string } {
  const dir = tempDir(t, 'kovo-durable-telemetry-')
  const store = new Store(dir)
  t.after(() => store.close())
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Telemetry',
      environment: 'public',
      seeds: ['https://app.example.test'],
    }),
  )
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Reconcile telemetry',
      capabilityTier: 1,
    }),
  )
  t.after(() => disposeRunTokenTelemetry(run.id))
  return { store, dir, runId: run.id }
}

/** The minimal live seam the bridge binds, its run events routed to `event` (a real Store or a failing writer). */
function bridgeSeam(
  t: TestContext,
  event: V9Option7ExecutionSeam['storage']['event'],
): V9Option7ExecutionSeam {
  const seam = {
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    storage: {
      event,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
    v9Llm: null,
    browser: null,
    allowedOrigins: [TARGET],
    swarmRuntime: {
      persistSwarmLead: () => {},
      factLog: new HostFactLog(),
    },
    transcript: { directory: tempDir(t, 'kovo-durable-telemetry-tx-'), sessionId: 'session-1' },
  }
  return seam as unknown as V9Option7ExecutionSeam
}

function flushEvents(dir: string, runId: string): Record<string, unknown>[] {
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
  try {
    const rows = db
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id')
      .all(runId, FLUSH_EVENT) as { detail: string }[]
    return rows.map(r => JSON.parse(r.detail) as Record<string, unknown>)
  } finally {
    db.close()
  }
}

/** One measured served call, one stalled + retried call, and one estimated (aborted) attempt. */
function recordMixedUsage(runId: string): void {
  recordProviderUsageTelemetry({
    runId,
    profileId: 'prof-a',
    inputTokens: 1_000,
    cachedInputTokens: 600,
    cacheWriteInputTokens: 300,
    outputTokens: 50,
    reasoningTokens: 20,
    costUsd: 0.01,
    finish: 'length',
    http429: 2,
    retryWaitMs: 400,
  })
  recordProviderUsageTelemetry({
    runId,
    profileId: 'prof-a',
    inputTokens: 200,
    cachedInputTokens: 100,
    outputTokens: 5,
    costUsd: 0.002,
    stallPhase: 'idle',
    retried: true,
    truncatedToolCalls: 1,
    refused: true,
    finish: 'content_filter',
  })
  recordProviderUsageTelemetry({
    runId,
    profileId: 'prof-a',
    usageProvenance: 'estimated',
    inputTokens: 50_000,
    cachedInputTokens: 0,
    outputTokens: 900,
    costUsd: 0.003,
    stallPhase: 'first_event',
  })
}

describe('RunTelemetryLookup + single cache-rate denominator', () => {
  it('a run that recorded nothing is unavailable, never a zero-filled summary', () => {
    const runId = `never-${randomUUID()}`
    assert.deepEqual(lookupRunTokenTelemetry(runId), {
      kind: 'unavailable',
      runId,
      reason: 'not_tracked',
    })
    assert.deepEqual(lookupRunTokenTelemetry('\n'), {
      kind: 'unavailable',
      runId: '',
      reason: 'invalid_run_id',
    })
    assert.equal(lookupRunTokenTelemetry(runId).kind, 'unavailable', 'a lookup allocates no state')
  })

  it('run, provider, turn and worker cache rates share one denominator that excludes estimated usage', t => {
    const runId = `rate-${randomUUID()}`
    t.after(() => disposeRunTokenTelemetry(runId))
    recordProviderUsageTelemetry({
      runId,
      profileId: 'p',
      inputTokens: 1_000,
      cachedInputTokens: 750,
    })
    recordTurnContext({ runId, workerId: 'w1', inputTokens: 1_000, cachedInputTokens: 750 })
    const before = measuredRunTelemetry(runId)
    // An estimated attempt (aborted before any usage frame) is billed but never enters a cache-rate operand.
    recordProviderUsageTelemetry({
      runId,
      profileId: 'p',
      usageProvenance: 'estimated',
      inputTokens: 40_000,
      costUsd: 0.5,
    })
    recordTurnContext({ runId, workerId: 'w1', usageProvenance: 'estimated', inputTokens: 40_000 })
    const after = measuredRunTelemetry(runId)
    for (const s of [before, after]) {
      assert.equal(s.cacheHitRate, 0.75)
      assert.equal(s.providerBreakdown['p']!.cacheHitRate, 0.75)
      assert.equal(s.turnContext.buckets['0-64K'].cacheHitRate, 0.75)
      assert.equal(s.workerBuckets['w1']!.cacheHitRate, 0.75)
    }
    assert.equal(after.turnContext.turns, 1, 'an estimated turn is never bucketed')
    assert.equal(after.inputTokens, 1_000)
    assert.deepEqual(after.estimatedUsage, {
      attempts: 1,
      inputTokens: 40_000,
      cachedInputTokens: 0,
      outputTokens: 0,
    })
    assert.equal(after.totalCostUsd, 0.5)
  })
})

describe('seam bridge close(): durable 20-counter flush into kovo.sqlite', () => {
  it('flushes all 20 canonical counters, reconciled exactly with the measured summary', async t => {
    const { store, dir, runId } = openStoreRun(t)
    recordMixedUsage(runId)
    const bridge = buildCodingSwarmRuntimeFromSeam(
      bridgeSeam(t, (...args) => store.event(...args)),
      { id: runId },
    )
    const { counters: bridgeCounters } = await bridge.close()
    await bridge.close() // idempotent: one flush
    assert.equal(bridgeCounters['telemetry.llm_flush_measured'], 1)
    const events = flushEvents(dir, runId)
    assert.equal(events.length, 1)
    const [flushed] = events as [{ kind: string; counters: Record<string, number> }]
    assert.equal(flushed.kind, 'measured')
    assert.equal(Object.keys(flushed.counters).length, 20)
    assert.deepEqual(flushed.counters, runLlmTelemetryCounters(measuredRunTelemetry(runId)))
    assert.deepEqual(
      {
        calls: flushed.counters[LLM_COUNTERS.calls],
        input: flushed.counters[LLM_COUNTERS.inputTokens],
        cached: flushed.counters[LLM_COUNTERS.cachedInputTokens],
        cacheWrite: flushed.counters[LLM_COUNTERS.cacheWriteInputTokens],
        output: flushed.counters[LLM_COUNTERS.outputTokens],
        reasoning: flushed.counters[LLM_COUNTERS.reasoningTokens],
        http429: flushed.counters[LLM_COUNTERS.http429],
        retryWaitMs: flushed.counters[LLM_COUNTERS.retryWaitMs],
        retries: flushed.counters[LLM_COUNTERS.retries],
        refusals: flushed.counters[LLM_COUNTERS.refusals],
        empty: flushed.counters[LLM_COUNTERS.emptyResponses],
        wasteMicroUsd: flushed.counters[LLM_COUNTERS.retryStallWasteMicroUsd],
        costMicroUsd: flushed.counters[LLM_COUNTERS.costMicroUsd],
        truncated: flushed.counters[LLM_COUNTERS.truncatedToolCalls],
        estimated: flushed.counters[LLM_COUNTERS.estimatedAttempts],
        contentFilter: flushed.counters[LLM_FINISH_COUNTERS.content_filter],
        length: flushed.counters[LLM_FINISH_COUNTERS.length],
        stallFirstEvent: flushed.counters[LLM_STALL_COUNTERS.first_event],
        stallIdle: flushed.counters[LLM_STALL_COUNTERS.idle],
        stallDeadline: flushed.counters[LLM_STALL_COUNTERS.deadline],
      },
      {
        calls: 3,
        input: 1_200, // the estimated attempt's 50K prompt tokens stay out of measured totals
        cached: 700,
        cacheWrite: 300,
        output: 55,
        reasoning: 20,
        http429: 2,
        retryWaitMs: 400,
        retries: 1,
        refusals: 1,
        empty: 0,
        wasteMicroUsd: 5_000, // stalled+retried (0.002) + stalled estimated (0.003)
        costMicroUsd: 15_000,
        truncated: 1,
        estimated: 1,
        contentFilter: 1,
        length: 1,
        stallFirstEvent: 1,
        stallIdle: 1,
        stallDeadline: 0,
      },
    )
  })

  it('a run with no provider telemetry flushes an explicit unavailable record, never zero counters', async t => {
    const { store, dir, runId } = openStoreRun(t)
    const bridge = buildCodingSwarmRuntimeFromSeam(
      bridgeSeam(t, (...args) => store.event(...args)),
      { id: runId },
    )
    const { counters } = await bridge.close()
    assert.equal(counters['telemetry.llm_flush_unavailable'], 1)
    assert.deepEqual(flushEvents(dir, runId), [{ kind: 'unavailable', reason: 'not_tracked' }])
  })

  it('a failed flush write is counted on the bridge counters, never swallowed', async t => {
    const runId = `flush-fail-${randomUUID()}`
    t.after(() => disposeRunTokenTelemetry(runId))
    recordProviderUsageTelemetry({ runId, inputTokens: 10, outputTokens: 1 })
    const bridge = buildCodingSwarmRuntimeFromSeam(
      bridgeSeam(t, (_runId, kind) => {
        if (kind === FLUSH_EVENT) throw new Error('disk full')
        return undefined
      }),
      { id: runId },
    )
    const { counters } = await bridge.close()
    assert.equal(counters['telemetry.llm_flush_failed'], 1)
    assert.equal(counters['telemetry.llm_flush_measured'], undefined)
  })
})
