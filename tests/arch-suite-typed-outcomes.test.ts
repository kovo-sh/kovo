import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import {
  classifyExtendedFailure,
  classifyFailure,
  classifyProductAttribution,
  extractProductSignalsForTarget,
  productAttributionBuckets,
  type ProductEventRecord,
} from '../benchmarks/realistic-bench/grader/attribution.ts'

import {
  classifyWorkerErrorToStepStatus,
  dispatchableReadySteps,
  permanentlyBlockedStepIds,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { isTerminalStepStatus } from '../src/step-status.ts'
import { KOVO_PROVIDER_FAILURE_MESSAGES } from '../src/server/runtime/llm/provider-core-errors.ts'
import { Execution } from '../src/server/execution.ts'
import {
  chainStepRetryableStatuses,
  chainStepTerminalStatuses,
} from '../src/server/storage/schema.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/cq-5-typed-outcomes.test.ts.
/**
 * CQ-5 (`typed-terminal-outcomes-and-loss-accounting`) + Tier-2 Q6
 * (`FrontierWaveController` dead-end branch suppression) tests.
 */
describe('CQ-5 typed terminal outcomes and frontier dead-end suppression', () => {
  const ORIGIN = 'https://cq5-app.example.invalid'
  function stubBackend(): WorkerBackend {
    return {
      async run() {
        return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} }
      },
      async verifyStaticAst(_aid, req) {
        return {
          verified: false,
          engine: req.engine,
          repo: req.repo,
          file: req.file,
          startLine: req.startLine,
          endLine: req.endLine,
          matchedLines: [],
          codeExcerpt: '',
          matchCount: 0,
          durationMs: 1,
        }
      },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          runScript: async req => ({
            runtime: req.runtime,
            exitCode: 0,
            stdout: '',
            stderr: '',
            durationMs: 1,
            timedOut: false,
          }),
          verifyStaticAst: async req => ({
            verified: false,
            engine: req.engine,
            repo: req.repo,
            file: req.file,
            startLine: req.startLine,
            endLine: req.endLine,
            matchedLines: [],
            codeExcerpt: '',
            matchCount: 0,
            durationMs: 1,
          }),
          close: async () => undefined,
        }
      },
    }
  }
  function internals(engine: Execution) {
    return engine as unknown as {
      reconPlanner: ExecReconPlanner
    }
  }
  // ============================================================================
  // 1. Typed terminal chain-step statuses & worker-runner mapping
  // ============================================================================
  test('CQ-5.1: typed terminal statuses are defined, mapped accurately, and treated as terminal by scheduler', () => {
    for (const status of [
      'infra_failed',
      'turn_capped',
      'nudged_out',
      'rotated_partial',
      'model_failure',
      'complete',
    ] as const) {
      assert.ok(
        (chainStepTerminalStatuses as readonly string[]).includes(status),
        `missing terminal status ${status}`,
      )
      assert.equal(isTerminalStepStatus(status), true, `${status} must be terminal`)
    }
    assert.deepEqual([...chainStepRetryableStatuses].sort(), ['nudged_out', 'turn_capped'])
    // Classification reads structured signals only (HTTP status, wire code, Kovo-minted messages), never prose.
    const rateLimited = Object.assign(new Error('rate limit'), { status: 429 })
    assert.equal(classifyWorkerErrorToStepStatus(rateLimited), 'model_failure')
    assert.equal(
      classifyWorkerErrorToStepStatus(new Error(KOVO_PROVIDER_FAILURE_MESSAGES.idleTimeout)),
      'model_failure',
    )
    assert.equal(
      classifyWorkerErrorToStepStatus(new Error('OpenRouter 429 rate limit exceeded')),
      'infra_failed',
      'free-form prose must not be read as a provider failure',
    )
    assert.equal(
      classifyWorkerErrorToStepStatus(new Error('Docker daemon container start ECONNREFUSED')),
      'infra_failed',
    )
    const steps = [
      { id: 's-ready', status: 'ready', dependsOnStepIds: [] },
      { id: 's-infra', status: 'infra_failed', dependsOnStepIds: [] },
      { id: 's-model', status: 'model_failure', dependsOnStepIds: [] },
      { id: 's-cap', status: 'turn_capped', dependsOnStepIds: [] },
      { id: 's-nudge', status: 'nudged_out', dependsOnStepIds: [] },
      { id: 's-rot', status: 'rotated_partial', dependsOnStepIds: [] },
      { id: 's-dep-infra', status: 'pending', dependsOnStepIds: ['s-infra'] },
      { id: 's-dep-model', status: 'pending', dependsOnStepIds: ['s-model'] },
    ]
    const blocked = permanentlyBlockedStepIds(steps)
    assert.deepEqual(blocked.sort(), ['s-dep-infra', 's-dep-model'])
    const ready = dispatchableReadySteps(steps)
    assert.deepEqual(
      ready.map(s => s.id),
      ['s-ready'],
      'only non-terminal ready work is dispatchable',
    )
  })
  // ============================================================================
  // 5. Q6: FrontierWaveController branch admission
  // ============================================================================
  test('Q6: FrontierWaveController suppresses pruned Wave-1 branches', async t => {
    const { storage } = makeStore(t, 'kovo-cq5-q6-frontier-')
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const engine = new Execution(storage, { backend: stubBackend(), maxDurationMs: 600_000 })
    t.after(() => engine.stop())
    const { reconPlanner } = internals(engine)
    // Dead-end negative edge synced from CapabilityLedger suppresses Wave-1 runtime composite admission
    const ledger = storage.capabilityLedger(runId)
    const controller = reconPlanner.frontierControllerFor(runId)
    ledger.recordNegativeEdge({
      preconditionCapIds: ['cap:seed_pruned'],
      targetSurfaceKey: `${ORIGIN}|http|/api/v1/deadend`,
      hypothesisClass: 'broken-access-control',
      falsifiedByExchangeIds: ['ex-1', 'ex-2'],
      reason: 'control_blocked_cleanly',
      forcePrune: true,
      notes: 'Pruned dead-end branch',
    })
    const suppressed = controller.admitStepBranch({
      branchKey: 'wave1:deadend',
      depth: 1,
      origin: ORIGIN,
      endpoint: '/api/v1/deadend',
      method: 'GET',
      hypothesisClass: 'broken-access-control',
      goalSummary: 'Should be suppressed',
      preconditionCapIds: ['cap:seed_pruned'],
    })
    assert.equal(
      suppressed.admitted,
      false,
      'FrontierWaveController must suppress dead-end negative-edge branches',
    )
  })
  // ============================================================================
  // 7. Attribution funnel buckets (never_dispatched, route_hit_no_verify, verify_rejected, capped_out)
  // ============================================================================
  test('CQ-5.5: attribution.ts classifies product events into never_dispatched, route_hit_no_verify, verify_rejected, capped_out, and typed terminals', () => {
    assert.ok(productAttributionBuckets.includes('never_dispatched'))
    assert.ok(productAttributionBuckets.includes('route_hit_no_verify'))
    assert.ok(productAttributionBuckets.includes('verify_rejected'))
    assert.ok(productAttributionBuckets.includes('capped_out'))
    const target = {
      vulnClass: 'sqli',
      endpoints: [{ method: 'GET', path: '/api/v1/products/search' }],
    }
    // 1. Proved
    assert.equal(classifyProductAttribution({ confirmed: true, routeHit: true, target }), 'proved')
    // 2. Capped out from deterministic_engine.summary
    const cappedEvents: ProductEventRecord[] = [
      {
        kind: 'deterministic_engine.summary',
        detail: {
          byClassUnprobed: { sqli: 4 },
          cappedOut: [{ cap: 10, stage: 'deadline', class: 'sqli', kept: 2, dropped: 4 }],
        },
      },
    ]
    assert.equal(
      classifyProductAttribution({
        confirmed: false,
        routeHit: false,
        target,
        events: cappedEvents,
      }),
      'capped_out',
    )
    // 3. Never dispatched
    assert.equal(
      classifyProductAttribution({ confirmed: false, routeHit: false, target, events: [] }),
      'never_dispatched',
    )
    // 4. Route hit, no verify
    assert.equal(
      classifyProductAttribution({ confirmed: false, routeHit: true, target, events: [] }),
      'route_hit_no_verify',
    )
    // 5. Verify rejected
    const rejectedEvents: ProductEventRecord[] = [
      {
        kind: 'agent.script_proof_rejected',
        detail: { endpoint: '/api/v1/products/search', vulnClass: 'sqli' },
      },
    ]
    assert.equal(
      classifyProductAttribution({
        confirmed: false,
        routeHit: true,
        target,
        events: rejectedEvents,
      }),
      'verify_rejected',
    )
    // 6. Gap coded & typed terminal step statuses from worker.step_terminal
    const gapEvents: ProductEventRecord[] = [
      {
        kind: 'worker.step_terminal',
        detail: {
          stepStatus: 'complete',
          gapCoded: true,
          targets: [
            { origin: ORIGIN, method: 'GET', route: '/api/v1/products/search', vulnClass: 'sqli' },
          ],
        },
      },
    ]
    assert.equal(
      classifyProductAttribution({ confirmed: false, routeHit: true, target, events: gapEvents }),
      'gap_coded',
    )
    const turnCappedEvents: ProductEventRecord[] = [
      {
        kind: 'worker.step_terminal',
        detail: {
          stepStatus: 'turn_capped',
          gapCoded: false,
          targets: [
            { origin: ORIGIN, method: 'GET', route: '/api/v1/products/search', vulnClass: 'sqli' },
          ],
        },
      },
    ]
    assert.equal(
      extractProductSignalsForTarget(turnCappedEvents, target).terminalStepStatus,
      'turn_capped',
    )
    assert.equal(
      classifyProductAttribution({
        confirmed: false,
        routeHit: true,
        target,
        events: turnCappedEvents,
      }),
      'turn_capped',
    )
    // 7. classifyExtendedFailure avoids blind replay_spec_miss fallthrough while classifyFailure stays backwards-compatible
    const baseCtx = {
      surfaceDiscovered: true,
      hypothesisFormed: true,
      signalObserved: true,
      hasMatchingFinding: false,
      confirmed: false,
      telemetryExhausted: false,
      tierBlocked: false,
      csrfBlocked: false,
      formEncodingMissing: false,
      contextReset: false,
      triggerMiss: false,
      assertionFailure: false,
    }
    assert.equal(classifyFailure(baseCtx), 'replay_spec_miss')
    assert.equal(
      classifyExtendedFailure({ ...baseCtx, routeHit: true, verifyAttempted: false }),
      'route_hit_no_verify',
    )
    assert.equal(classifyExtendedFailure({ ...baseCtx, verifyRejected: true }), 'verify_rejected')
    assert.equal(
      classifyExtendedFailure({ ...baseCtx, surfaceDiscovered: false, dispatched: false }),
      'never_dispatched',
    )
    assert.equal(
      classifyExtendedFailure({
        ...baseCtx,
        cappedOut: true,
        dispatched: false,
        verifyAttempted: false,
      }),
      'capped_out',
    )
  })
})
