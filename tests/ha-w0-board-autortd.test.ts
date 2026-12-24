/**
 * Auto refused-then-done receipts reach the run board and run totals (`<5s`, `$0`, real worker + floor + run-facts
 * ledger over a scripted kernel). Only a FindingSink-`persisted` row is receipt-bearing and scores (strict 0% FP):
 *   1. `persistAutoRefusedThenDone` keeps the persisted receipt's oracle on the row (boardable without the receipt);
 *   2. `kovo-run` explore AND `kovo-run --prove` rounds board their persisted rows exactly like a `--prove`
 *      confirmation (board == ledger == worker `confirmed`); an unpersisted kernel confirmation, a sink refusal and a
 *      rejection never score; the passive run-facts ledger counts every kernel filing, so boarding never trips
 *      `confirmed_without_kernel_call`;
 *   3. the Turn-0 floor lists a persisted row in its `confirmations` for `boardFloorConfirmations`.
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { PassiveRunFactsLedger } from '../src/server/core/coverage/host-run-telemetry.ts'
import type {
  AutoRefusedThenDoneReceipt,
  AutoRefusedThenDoneRow,
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { floorAutoMatrixConfirmationsOf } from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { persistAutoRefusedThenDone } from '../src/server/verify/coding-prove/prove-auto-refused-then-done.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const ORACLE = 'intra_tenant_rbac'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const rtd = (path: string, verdict: AutoRefusedThenDoneRow['verdict']): AutoRefusedThenDoneRow => ({
  endpoint: `POST ${TARGET}${path}`,
  actor: 'member',
  readbackPersona: 'admin',
  verdict,
})
const witness = { deniedId: 'e1', replayId: 'e2', readbackId: 'e3' }
const RECEIPT: AutoRefusedThenDoneReceipt = {
  oracle: ORACLE,
  vulnClass: 'bfla',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds: ['e1', 'e2', 'e3'],
  oobEventIds: [],
  target: { kind: 'probe_exchange', exchangeId: 'e2' },
  hypothesis: 'refused write committed anyway',
  settlement: 'single_hop',
}

/** One persisted row, one unpersisted kernel confirmation, one sink refusal, one kernel + one quiesce rejection. */
const ROWS: readonly AutoRefusedThenDoneRow[] = [
  rtd('/settings', { kind: 'persisted', findingId: 'f-explore', oracle: ORACLE }),
  rtd('/members', { kind: 'kernel_confirmed', receipt: RECEIPT }),
  rtd('/roles', { kind: 'sink_refused', reasonCode: 'host_receipt_sink_unbound' }),
  rtd('/teams', {
    kind: 'rejected',
    rejectedBy: 'clean_twin',
    witness: { kind: 'kernel_verdict', ...witness },
  }),
  rtd('/keys', {
    kind: 'rejected',
    rejectedBy: 'window',
    witness: { kind: 'origin_quiesce', ...witness },
  }),
]
const EXPLORED: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoRefusedThenDone: ROWS,
}
/** A rejected `--prove` whose rounds still filed (and persisted) one auto refused-then-done receipt. */
const PROVED: ProofScriptOutcome = {
  confirmed: false,
  oracle: ORACLE,
  round: 2,
  failedStage: 'kernel_prove',
  reasonCode: 'no_diff',
  autoRefusedThenDone: [
    rtd('/billing', { kind: 'persisted', findingId: 'f-prove', oracle: ORACLE }),
  ],
}

function scriptedLlm(): SwarmLlmPort {
  let calls = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  const turns = [
    { command: 'kovo-run', stdin: "await kovo.http('member', '/settings')" },
    {
      command: `kovo-run --prove ${ORACLE}`,
      stdin: "await kovo.http('member', '/billing', { method: 'POST' })",
    },
  ]
  return {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete() {
      const args = turns[calls]
      calls += 1
      const fn = args ? { name: 'bash', arguments: JSON.stringify(args) } : null
      const toolCalls = fn ? [{ id: `c${calls}`, type: 'function' as const, function: fn }] : []
      const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
      return { text: 'probe', toolCalls, finishReason, usage, model: 'mock' }
    },
  }
}

function workerRuntime(llm: SwarmLlmPort): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'member', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'admin', authenticated: true, tenant: 't1', role: 'admin' },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => [ORACLE],
      runExploreScript: async () => EXPLORED,
      runProofScript: async () => PROVED,
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
}

describe('persistAutoRefusedThenDone', () => {
  it('keeps the persisted receipt oracle on the row; a refusal stays unboardable', () => {
    const out = { autoRefusedThenDone: [ROWS[1]!, ROWS[1]!] }
    let n = 0
    const persisted = persistAutoRefusedThenDone(
      out,
      () =>
        ++n === 1
          ? { kind: 'persisted', ref: { findingId: 'f1' } }
          : { kind: 'refused', reasonCode: 'dup' },
      () => {},
    )
    assert.deepEqual(
      persisted.autoRefusedThenDone?.map(r => r.verdict),
      [
        { kind: 'persisted', findingId: 'f1', oracle: ORACLE },
        { kind: 'sink_refused', reasonCode: 'dup' },
      ],
    )
  })
})

describe('worker: auto refused-then-done receipts board like a --prove confirmation', () => {
  it('boards only persisted rows of explore and --prove rounds; board == ledger == run facts', async () => {
    const llm = scriptedLlm()
    const facts = new PassiveRunFactsLedger()
    const board = new SwarmBoard(() => {})
    facts.observeBoard(board)
    const ledger = createSwarmRunLedger()
    const scratchDir = join(mkdtempSync(join(tmpdir(), 'ha-w0-autortd-')), 'w1')
    dirs.push(scratchDir)
    const result = await runMinimalCodingWorker({
      role: { kind: 'child', brief: '' } as const,
      rt: facts.observeRuntime(workerRuntime(llm)),
      llm,
      board,
      ledger,
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir,
      signal: new AbortController().signal,
      admitTurn: () => true,
      admitsWork: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 50,
    })
    assert.deepEqual(result.confirmed, [
      { oracle: ORACLE, subject: `POST ${TARGET}/settings`, receiptId: 'f-explore' },
      { oracle: ORACLE, subject: `POST ${TARGET}/billing`, receiptId: 'f-prove' },
    ])
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(ledger.confirmedByOracle, { [ORACLE]: 2 })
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
    // Explore: 4 kernel filings (the quiesce rejection never reached the kernel); --prove: 1 call + 1 filing.
    assert.equal(summary.proveCalls, 6)
    assert.equal(summary.confirmedCount, 2)
    assert.deepEqual(summary.violations, [])
  })
})

describe('floor: persisted auto refused-then-done rows join the floor confirmations', () => {
  it('lists the persisted row and never a non-persisted one', () => {
    const counters: string[] = []
    const out = floorAutoMatrixConfirmationsOf(EXPLORED, n => void counters.push(n))
    assert.deepEqual(out, [
      {
        opId: `POST ${TARGET}/settings`,
        oracle: ORACLE,
        receiptId: 'f-explore',
        personas: ['member', 'admin'],
      },
    ])
    assert.deepEqual(counters, [
      'auto_refused_then_done.confirmed',
      'auto_refused_then_done.unpersisted',
      'auto_refused_then_done.sink_refused.host_receipt_sink_unbound',
      'auto_refused_then_done.rejected.clean_twin',
      'auto_refused_then_done.rejected.window',
    ])
  })
})
