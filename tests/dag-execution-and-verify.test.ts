/**
 * Execution / exec-verify layer DAG (Council 15 Phase 2B), runtime half: every moved module is re-exported as the
 * SAME binding (one authoritative path) and the flat `Execution` facade composes the standalone helper modules. The
 * import-edge half (no upward Execution edge, inline verifier never imports `orchestration`) is
 * `scripts/static-invariants/dag-execution-and-verify.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe, type TestContext } from 'node:test'
import * as execExchange from '../src/server/orchestration/exec-exchange.ts'
import * as liveness from '../src/server/orchestration/execution-liveness.ts'
import * as lifecycle from '../src/server/lifecycle.ts'
import { Execution } from '../src/server/execution.ts'
import * as grants from '../src/server/orchestration/execution-grants.ts'
import * as lanes from '../src/server/orchestration/execution-lanes.ts'
import * as runLifecycle from '../src/server/orchestration/execution-run-lifecycle.ts'
import * as scheduling from '../src/server/orchestration/execution-scheduling.ts'
import * as wake from '../src/server/orchestration/execution-wake.ts'
import { proofReceiptMode } from '../src/server/proof-receipt.ts'
import { recordVerificationOrRetestFailure } from '../src/server/run-actor.ts'
import { withLabExclusiveLease } from '../src/server/runtime/lab/lab-exclusive-lease.ts'
import * as execVerify from '../src/server/verify/inline/exec-verify.ts'
import * as verifyExchange from '../src/server/verify/inline/exec-verify-exchange.ts'
import { ExecVerifierReplay } from '../src/server/verify/inline/exec-verify-replay.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

describe('moved modules re-export one authoritative binding', () => {
  test('lifecycle.ts re-exports the orchestration liveness checker', () => {
    assert.equal(lifecycle.checkRunLiveness, liveness.checkRunLiveness)
    assert.equal(lifecycle.emitRunLivenessViolations, liveness.emitRunLivenessViolations)
    assert.equal(lifecycle.clearRunLivenessState, liveness.clearRunLivenessState)
    assert.equal(lifecycle.BOARD_MEMBER_IDLE_GRACE_MS, liveness.BOARD_MEMBER_IDLE_GRACE_MS)
  })

  test('exec-exchange.ts re-exports the verify-layer exchange primitives', () => {
    assert.equal(execExchange.ExecServiceModule, verifyExchange.ExecServiceModule)
    assert.equal(execExchange.recordBrokerExchange, verifyExchange.recordBrokerExchange)
    assert.equal(execExchange.createExchangeRecorder, verifyExchange.createExchangeRecorder)
    assert.equal(
      execExchange.recordReportedFindingCoverage,
      verifyExchange.recordReportedFindingCoverage,
    )
    assert.equal(execExchange.findFindingRow, verifyExchange.findFindingRow)
    assert.equal(typeof execExchange.llmRunHooks, 'function')
  })

  test('exec-verify.ts extends the replay layer', () => {
    assert.equal(Object.getPrototypeOf(execVerify.ExecVerifier), ExecVerifierReplay)
    assert.equal(Object.getPrototypeOf(ExecVerifierReplay), verifyExchange.ExecServiceModule)
    for (const m of ['runRetestJob', 'backendSupportsVerifyScript', 'verifyBaselineJob']) {
      assert.equal(
        typeof (execVerify.ExecVerifier.prototype as unknown as Record<string, unknown>)[m],
        'function',
        m,
      )
    }
  })
})

describe('Execution facade composes standalone helpers', () => {
  test('Execution has no base class: every helper module is a plain function over its ExecutionContext', () => {
    assert.equal(Object.getPrototypeOf(Execution), Function.prototype)
    const helpers: Array<[Record<string, unknown>, string[]]> = [
      [
        runLifecycle,
        ['startExecution', 'stopExecution', 'disposeRun', 'ensureRunActor', 'scheduleWake'],
      ],
      [
        grants,
        ['authorize', 'check', 'grantAuditHook', 'grantStateChangeApprover', 'capabilityVaultFor'],
      ],
      [lanes, ['ensureEffectiveConfigRecorded', 'ensureRunPersonasAuthenticated']],
      [
        scheduling,
        ['drainPendingOob', 'driveVerification', 'scheduleFinalReport', 'startRetestWorker'],
      ],
      [wake, ['wakeExecution']],
    ]
    for (const [mod, names] of helpers)
      for (const name of names) assert.equal(typeof mod[name], 'function', name)
  })

  test('scheduler entry points resolve on the Execution prototype chain', () => {
    const proto = Execution.prototype as unknown as Record<string, unknown>
    for (const m of [
      'start',
      'stop',
      'wake',
      'disposeRun',
      'forgetDeletedRun',
      'drainPendingOob',
      'runPatchWorkflow',
      'buildGrant',
      'getRunActor',
    ]) {
      assert.equal(typeof proto[m], 'function', m)
    }
  })
})

describe('effectiveProofReceiptMode (run.effective_config telemetry)', () => {
  /** Reference semantics of the inline resolution it replaced in `Execution.ensureEffectiveConfigRecorded`. */
  function reference(env: Record<string, string | undefined>): string {
    try {
      return proofReceiptMode(env)
    } catch {
      return (env.KOVO_PROOF_RECEIPT ?? 'strict').trim().toLowerCase() || 'strict'
    }
  }

  test('matches the kernel mode, or the normalized raw value when the kernel rejects it', () => {
    const envs: Array<Record<string, string | undefined>> = [
      {},
      { KOVO_PROOF_RECEIPT: 'off' },
      { KOVO_PROOF_RECEIPT: ' Strict ' },
      { KOVO_PROOF_RECEIPT: 'shadow' },
      { KOVO_PROOF_RECEIPT: 'shadow', NODE_ENV: 'test' },
      { KOVO_PROOF_RECEIPT: ' Bogus-Mode ' },
      { KOVO_PROOF_RECEIPT: '   ' },
    ]
    for (const env of envs)
      assert.equal(execVerify.effectiveProofReceiptMode(env), reference(env), JSON.stringify(env))
  })

  test('a rejected shadow request outside NODE_ENV=test records its raw value instead of throwing', () => {
    assert.equal(execVerify.effectiveProofReceiptMode({ KOVO_PROOF_RECEIPT: ' SHADOW ' }), 'shadow')
  })
})

describe('an aborted Verify Fix retest is canceled, never failed', () => {
  const origin = 'http://127.0.0.1:9'

  /** A completed run whose real, queued retest is dispatched and parked in flight behind the run's lab lease. */
  async function inflightRetest(t: TestContext) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-abort-'))
    const store = openPrimedStore(dir)
    const execution = new Execution(store, { deterministicOnly: true })
    const labGate = Promise.withResolvers<void>()
    let labHeld: Promise<void> = Promise.resolve()
    t.after(async () => {
      labGate.resolve()
      await labHeld
      await execution.stop()
      store.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'Retest abort',
      seeds: [origin],
      environment: 'local-lab',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Retest abort',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 50,
      maxRpsPerOrigin: 10,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const asset = store.run(runId).candidates[0]!
    store.command({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: [asset.id],
      consent: true,
      capabilityTier: 2,
    })
    placeRun(store, runId, { status: 'complete', phase: 'complete' })
    const run = store.run(runId)
    const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
    placeWorker(store, author.id, { status: 'canceled' })
    const findingId = randomUUID()
    const finding = {
      origin,
      title: 'Cross-tenant read',
      severity: 'high' as const,
      category: 'broken-access-control' as const,
      cwe: 'CWE-639',
      remediation: 'Enforce ownership',
    }
    const spec = store.createReplaySpec(
      run,
      author,
      findingId,
      {
        ...finding,
        version: 1,
        kind: 'http_chain',
        severityRationale: 'Authorization boundary',
        impact: 'Cross-account data read',
        recheckInstructions: 'Replay request chain',
        assertionsJq: '.status == 200',
        spaCatchallControl: false,
        steps: [
          {
            id: 'probe-1',
            role: 'probe',
            description: 'Read target object',
            request: {
              origin,
              method: 'GET',
              pathAndQuery: '/api/items/1',
              followRedirects: false,
            },
          },
        ],
      },
      [origin],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          controlPassed: true,
          assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
          stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 16 }],
          retriesRemaining: 0,
        },
      },
    )
    store.upsertChainFinding(
      run,
      asset.id,
      {
        ...finding,
        id: findingId,
        status: 'confirmed',
        reason: 'Cross-tenant read replayed',
        evidenceIds: [],
        scopeRevision: run.scopeRevision,
        verificationTier: 'runtime_confirmed',
      },
      spec.id,
      [origin],
    )
    const retest = store.makeWorker(run, 'retest', asset, 'Verify Fix', 'Retest the spec', {
      stepId: findingId,
      sourceOrigins: [origin],
    })
    labHeld = withLabExclusiveLease(runId, 'patch_trial', () => labGate.promise)
    await new Promise(resolve => setImmediate(resolve))

    execution.wake()
    await new Promise(resolve => setImmediate(resolve))
    const kinds = () => store.eventsAfter(runId, 0, 10_000).map(e => e.kind)
    assert.equal(store.worker(retest.id).status, 'running')
    assert.ok(kinds().includes('verify_fix.retest_waiting_on_patch_trial'), 'retest is in flight')
    const job = execution.active.get(retest.id)!
    return { store, execution, run, retestId: retest.id, job, kinds }
  }

  test('revoke: the canceled row and its outcome survive the abort', async t => {
    const { store, execution, run, retestId, job, kinds } = await inflightRetest(t)
    store.updateRun(run.id, { approved: [] })
    execution.wake()
    assert.equal(job.controller.signal.aborted, true)
    await new Promise(resolve => setImmediate(resolve))

    const worker = store.worker(retestId)
    assert.equal(worker.status, 'canceled')
    assert.equal(worker.outcome, 'Assignment authorization changed.')
    assert.equal(kinds().filter(k => k === 'worker.canceled').length, 1)
    assert.ok(!kinds().includes('retest.failed'))
  })

  test('shutdown: the in-flight retest settles canceled', async t => {
    const { store, execution, retestId, job, kinds } = await inflightRetest(t)
    await execution.stop()
    assert.equal(job.controller.signal.aborted, true)

    const worker = store.worker(retestId)
    assert.equal(worker.status, 'canceled')
    assert.equal(worker.lease, null)
    assert.equal(kinds().filter(k => k === 'worker.canceled').length, 1)
    assert.ok(!kinds().includes('retest.failed'))
  })

  test('failure recording touches only the live claim', async t => {
    const { store, run, retestId, job, kinds } = await inflightRetest(t)
    const claimed = job.assignment
    const fail = (lease: string | null, id = claimed.id) =>
      recordVerificationOrRetestFailure(
        store,
        run,
        { ...claimed, id, lease },
        'retest',
        'Verify Fix retest failed',
        'boom',
      )
    fail('stale-lease')
    assert.equal(store.worker(retestId).status, 'running')
    assert.ok(!kinds().includes('retest.failed'))

    // Clean twin: a genuine failure under the live lease is still recorded.
    fail(claimed.lease)
    assert.equal(store.worker(retestId).status, 'failed')
    assert.equal(kinds().filter(k => k === 'retest.failed').length, 1)

    const canceled = store.makeWorker(run, 'retest', undefined, 'Verify Fix', 'Retest the spec')
    placeWorker(store, canceled.id, { status: 'canceled' })
    fail(null, canceled.id)
    assert.equal(store.worker(canceled.id).status, 'canceled')
    assert.equal(kinds().filter(k => k === 'retest.failed').length, 1)
  })
})
