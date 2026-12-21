/**
 * Execution / exec-verify layer DAG (Council 15 Phase 2B), runtime half: every moved module is re-exported as the
 * SAME binding (one authoritative path) and the flat `Execution` facade composes the standalone helper modules. The
 * import-edge half (no upward Execution edge, inline verifier never imports `orchestration`) is
 * `scripts/static-invariants/dag-execution-and-verify.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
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
import * as execVerify from '../src/server/verify/inline/exec-verify.ts'
import * as verifyExchange from '../src/server/verify/inline/exec-verify-exchange.ts'
import { ExecVerifierReplay } from '../src/server/verify/inline/exec-verify-replay.ts'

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
    for (const m of [
      'runRetestJob',
      'backendSupportsVerifyScript',
      'restoreSupersededDependents',
      'verifyBaselineJob',
    ]) {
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
      [
        lanes,
        [
          'ensureEffectiveConfigRecorded',
          'ensureRunPersonasAuthenticated',
          'cancelSiblingTrialsForStep',
        ],
      ],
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
