/**
 * Host-side confirmations ADT (`<1s`, `$0`): explore auto-matrix proofs and auto refused-then-done rows are ONE tagged
 * union read through `settledHostConfirmationsOf`, by both the seam counters and the passive run-facts ledger:
 *   1. only settled auto-matrix rows (one tracked proof each) are listed, never `pending` / `deferred` rows;
 *   2. an `origin_quiesce` refused-then-done rejection is listed but never filed with the kernel;
 *   3. `accountHostSideConfirmations` bumps one `host_side_confirmations.<kind>.<verdict>` per settlement;
 *   4. the ledger counts exactly the kernel filings of an explore and a `--prove` outcome (no second derivation).
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { PassiveRunFactsLedger } from '../src/server/core/coverage/host-run-telemetry.ts'
import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import {
  accountHostSideConfirmations,
  settledHostConfirmationsOf,
} from '../src/server/core/ports/host-side-confirmations.ts'
import type {
  AutoRefusedThenDoneRow,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const witness = { deniedId: 'e1', replayId: 'e2', readbackId: 'e3' }
const matrix = (path: string, verdict: ExploreAutoMatrixRow['verdict']): ExploreAutoMatrixRow => ({
  owner: 'alice',
  replay: { trigger: 'canary_bytes' },
  url: `${TARGET}${path}/1`,
  endpoint: `GET ${TARGET}${path}/{id}`,
  verdict,
})
const rtd = (path: string, verdict: AutoRefusedThenDoneRow['verdict']): AutoRefusedThenDoneRow => ({
  endpoint: `POST ${TARGET}${path}`,
  actor: 'member',
  readbackPersona: 'admin',
  verdict,
})

const EXPLORED: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoMatrix: [
    matrix('/docs', { kind: 'pending' }),
    matrix('/notes', { kind: 'deferred', reason: 'allowance_exhausted' }),
    matrix('/files', { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'f-m' }),
    matrix('/tasks', {
      kind: 'rejected',
      oracle: 'tenancy_canary',
      reasonCode: 'no_diff',
      witness: { kind: 'sweep_absent' },
      leakCells: [],
    }),
  ],
  autoRefusedThenDone: [
    rtd('/settings', { kind: 'persisted', findingId: 'f-r', oracle: 'intra_tenant_rbac' }),
    rtd('/keys', {
      kind: 'rejected',
      rejectedBy: 'window',
      witness: { kind: 'origin_quiesce', ...witness },
    }),
    rtd('/teams', {
      kind: 'rejected',
      rejectedBy: 'clean_twin',
      witness: { kind: 'kernel_verdict', ...witness },
    }),
  ],
}
const PROVED: ProofScriptOutcome = {
  confirmed: false,
  oracle: 'intra_tenant_rbac',
  round: 2,
  failedStage: 'kernel_prove',
  reasonCode: 'no_diff',
  autoRefusedThenDone: [rtd('/billing', { kind: 'sink_refused', reasonCode: 'dup' })],
}

describe('settledHostConfirmationsOf', () => {
  it('lists settled auto-matrix proofs and every refused-then-done row with its kernel filing', () => {
    const settled = settledHostConfirmationsOf(EXPLORED).map(c =>
      c.kind === 'auto_matrix'
        ? [c.kind, c.proof.pathTemplate, c.filedWithKernel]
        : [c.kind, c.row.endpoint, c.filedWithKernel],
    )
    assert.deepEqual(settled, [
      ['auto_matrix', '/files/{id}', true],
      ['auto_matrix', '/tasks/{id}', true],
      ['auto_refused_then_done', `POST ${TARGET}/settings`, true],
      ['auto_refused_then_done', `POST ${TARGET}/keys`, false],
      ['auto_refused_then_done', `POST ${TARGET}/teams`, true],
    ])
    assert.deepEqual(settledHostConfirmationsOf({}), [])
  })

  it('accounts one counter per settlement and returns the outcome unchanged', () => {
    const counters: string[] = []
    assert.equal(
      accountHostSideConfirmations(EXPLORED, n => counters.push(n)),
      EXPLORED,
    )
    assert.deepEqual(counters, [
      'host_side_confirmations.auto_matrix.confirmed',
      'host_side_confirmations.auto_matrix.rejected',
      'host_side_confirmations.auto_refused_then_done.persisted',
      'host_side_confirmations.auto_refused_then_done.pre_kernel',
      'host_side_confirmations.auto_refused_then_done.rejected',
    ])
  })
})

describe('PassiveRunFactsLedger: host-side kernel filings', () => {
  it('counts every kernel filing of explore + --prove outcomes, never a pre-kernel refusal', async () => {
    const facts = new PassiveRunFactsLedger()
    const kernel = testKernelPort({
      runExploreScript: async () => EXPLORED,
      runProofScript: async () => PROVED,
    })
    const rt = facts.observeRuntime({ kernel } as unknown as KovoScanRuntime)
    assert.equal(await rt.kernel.runExploreScript({ script: '' } as never), EXPLORED)
    assert.equal(await rt.kernel.runProofScript({ oracle: 'x', script: '' }), PROVED)
    const summary = facts.summarize(
      {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      {
        distinct2xxOps: 0,
        stopReason: 'completed',
        terminal: {
          provesAuthz: 0,
          provesNonAuthz: 0,
          unprobedSinkLeads: 0,
          tier0Open: 0,
          personaAuthDegradedActive: 0,
          wireIndexFrames: 0,
        },
      },
    )
    // explore: 2 settled matrix proofs + 2 filed refused-then-done rows; --prove: 1 call + 1 filed row.
    assert.equal(summary.proveCalls, 6)
    assert.equal(summary.verified, true)
  })
})
