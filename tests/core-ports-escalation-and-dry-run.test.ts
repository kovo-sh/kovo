/**
 * Core port shapes of the prove seam: a confirmed proof's `escalation` block points at the run-shared receipt
 * capsules dir the seam plane actually serves (`planePath(plane, RECEIPT_CAPSULES_SUBDIR)`), the sandbox exec result
 * ADT keeps inline streams XOR a spill pointer, and the unified `DryRunResult` carries its verdict as the discriminant.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  DryRunResult,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeProveResult,
  RuntimeSandboxExecOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createConfirmedEscalation } from '../src/server/engine/coding-swarm/seam-confirmed-escalation.ts'
import { planePath } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  KOVO_SHARED_DIR,
  RECEIPT_CAPSULES_SUBDIR,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  asLegacySandboxExecResult,
  inlineSandboxExecResult,
  spilledSandboxExecResult,
} from './helpers/sandbox-exec-result.ts'

function escalationPort() {
  return createConfirmedEscalation({
    bump: () => {},
    roleDenials: () => [],
    obligations: () => [],
    runway: () => ({ spendUsd: 0, budgetUsd: null, elapsedSec: 0, remainingSec: null }),
    responseBodyOf: () => null,
  })
}

const REJECTED_PROVE: RuntimeProveResult = {
  confirmed: false,
  oracle: 'tenancy_canary',
  reasonCode: 'round2_mismatch',
}
const proofInput = (): ProofScriptInput => ({ oracle: 'tenancy_canary', script: 'return 1' })

describe('ProofConfirmEscalation.receiptsDir', () => {
  test('a confirmed proof points at the seam plane receipt capsules dir', async () => {
    const port = escalationPort()
    const kernel = port.observeKernel({
      prove: async (): Promise<RuntimeProveResult> => REJECTED_PROVE,
      runExploreScript: async () => assert.fail('explore unused'),
      runProofScript: async (i: ProofScriptInput): Promise<ProofScriptOutcome> => ({
        confirmed: true,
        oracle: i.oracle,
        round: 2,
        receiptId: 'run-1:ex_a,ex_b',
      }),
    })
    const out = await kernel.runProofScript(proofInput())
    const seamPlane = { hostDir: '/host/run-1/shared', mountedAt: KOVO_SHARED_DIR }
    assert.equal(out.escalation?.receiptsDir, planePath(seamPlane, RECEIPT_CAPSULES_SUBDIR))
    assert.equal(out.escalation?.receiptsDir, '/kovo-shared/receipts')
    port.dispose()
  })

  test('a kernel rejection carries no escalation block (no receipts pointer)', async () => {
    const port = escalationPort()
    const kernel = port.observeKernel({
      prove: async (): Promise<RuntimeProveResult> => REJECTED_PROVE,
      runExploreScript: async () => assert.fail('explore unused'),
      runProofScript: async (i: ProofScriptInput): Promise<ProofScriptOutcome> => ({
        confirmed: false,
        oracle: i.oracle,
        round: 2,
        reasonCode: 'round2_mismatch',
      }),
    })
    assert.equal((await kernel.runProofScript(proofInput())).escalation, undefined)
    port.dispose()
  })
})

describe('RuntimeSandboxExecOutcome union invariants', () => {
  test('inline arm: full streams, no spill pointer, totalBytes counts both streams', () => {
    const r = inlineSandboxExecResult({ stdout: 'ok\n', stderr: 'warn' })
    assert.equal(r.truncated, false)
    assert.equal(r.totalBytes, 7)
    assert.equal('outputPath' in r, false)
    assert.equal(asLegacySandboxExecResult(r).stdout, 'ok\n')
  })

  test('spilled arm: empty inline streams, absolute outputPath, head / tail slices', () => {
    const r = spilledSandboxExecResult({
      outputPath: '/kovo-scratch/.spill/1.out',
      totalBytes: 9_000_000,
      head: 'first',
      tail: 'last',
    })
    assert.equal(r.truncated, true)
    assert.equal(r.stdout, '')
    assert.equal(r.stderr, '')
    assert.ok(r.outputPath.startsWith('/'))
    assert.equal(asLegacySandboxExecResult(r).outputPath, r.outputPath)
  })

  test('exhaustive narrowing on `truncated` reaches every arm', () => {
    const shown = (r: RuntimeSandboxExecOutcome): string =>
      r.truncated ? `${r.head}…${r.outputPath}…${r.tail}` : r.stdout
    assert.equal(shown(inlineSandboxExecResult({ stdout: 'x' })), 'x')
    const spilled = spilledSandboxExecResult({
      outputPath: '/s',
      totalBytes: 1,
      head: 'h',
      tail: 't',
    })
    assert.equal(shown(spilled), 'h…/s…t')
  })

  test('illegal half-spilled shapes do not type-check', () => {
    // @ts-expect-error an inline result never carries a spill pointer
    const inlineWithSpill: RuntimeSandboxExecOutcome = {
      ...inlineSandboxExecResult(),
      outputPath: '/x',
    }
    const base = { exitCode: 0, signal: null, timedOut: false, durationMs: 0, totalBytes: 1 }
    // @ts-expect-error a spilled result always carries its outputPath / head / tail / spillTruncated
    const spillWithoutPath: RuntimeSandboxExecOutcome = {
      ...base,
      truncated: true,
      stdout: '',
      stderr: '',
    }
    assert.ok(inlineWithSpill && spillWithoutPath)
  })
})

describe('DryRunResult', () => {
  test('the verdict is the discriminant: no separate always-set ready flag', () => {
    const gaps: DryRunResult = {
      reasonCode: 'dry_run_contract_gaps',
      oracle: 'tenancy_canary',
      checklist: ['mode read (pair): roles missing [victim]'],
      expectedRoles: null,
    }
    assert.equal(gaps.reasonCode === 'dry_run_ready', false)
    // @ts-expect-error a `ready` boolean beside the reason code is unrepresentable
    const withReady: DryRunResult = { ...gaps, ready: true }
    assert.equal(Object.hasOwn(gaps, 'ready'), false)
    assert.ok(withReady)
  })
})
