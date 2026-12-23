/**
 * Explore auto-matrix receipts are boarded and counted (`<5s`, `$0`, real worker / floor / observers over a scripted
 * kernel). The run seam settles an explore round's planted owner readbacks as tracked two-round proofs inside
 * `runExploreScript`; their `autoMatrix` verdicts must reach the same accounting as a `kovo-run --prove` confirmation:
 *
 *   1. `kovo-run` explore (agentic worker): a confirmed row is boarded (`board.markConfirmed`, `ledger.confirmedByOracle`,
 *      the worker's `confirmed`); rejected / deferred / pending rows never score; the worker's own round asks the
 *      seam for no sweep (`off`, DJBLH S2a), so only rows a runtime still returns are boarded;
 *   2. the runtime observer counts each settled row as a prove attempt (`PassiveRunFactsLedger.proveCalls`), so a boarded receipt never trips `confirmed_without_kernel_call`;
 *   3. the Turn-0 floor bootstrap lists a confirmed row in `confirmations` (the ledger counts it when boarded) and admits every auto-matrix proof
 *      through `gate.open()` (deadline + USD);
 *   4. `settleExploreAutoMatrix` never proves a row its `gated` admission refuses (the row stays `pending`).
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { PassiveRunFactsLedger } from '../src/server/core/coverage/host-run-telemetry.ts'
import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  runDepthZeroBrowserBootstrap,
  swarmFloorPersonasOf,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { ExploreReplayLedger } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { seedVisitArchiveOf } from '../src/server/engine/coding-swarm/depth-zero-seed.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'

const seedDirs: string[] = []
after(() => {
  for (const d of seedDirs) rmSync(d, { recursive: true, force: true })
})
/** The landing visits' archive on a real host-only scratch. */
const seedArchive = () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-archive-'))
  seedDirs.push(dir)
  return seedVisitArchiveOf(new WorkerScratch(dir, undefined), () => {})
}

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const row = (path: string, verdict: ExploreAutoMatrixRow['verdict']): ExploreAutoMatrixRow => ({
  owner: 'a',
  replay: { trigger: 'canary_bytes' },
  url: `${TARGET}${path.replace(':id', '5')}`,
  endpoint: `GET ${TARGET}${path}`,
  verdict,
})

/** One settled explore round: a confirmed row, a kernel rejection, a deferred and an unadmitted (pending) row. */
const SETTLED: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoMatrix: [
    row('/api/docs/:id', { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'run:e1:e2' }),
    row('/api/notes/:id', {
      kind: 'rejected',
      oracle: 'tenancy_canary',
      reasonCode: 'oracle_disagreement',
      witness: { kind: 'sweep_absent' },
      leakCells: [],
    }),
    row('/api/files/:id', { kind: 'deferred', reason: 'allowance_exhausted' }),
    row('/api/tags/:id', { kind: 'pending' }),
  ],
}

function scriptedLlm(): SwarmLlmPort {
  let calls = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  return {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete() {
      calls += 1
      const args = { command: 'kovo-run', stdin: "await kovo.http('a', '/api/docs/5')" }
      const fn = { name: 'bash', arguments: JSON.stringify(args) }
      const toolCalls = calls === 1 ? [{ id: 'c0', type: 'function' as const, function: fn }] : []
      const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
      return { text: 'probe', toolCalls, finishReason, usage, model: 'mock' }
    },
  }
}

function workerRuntime(explores: KernelExploreInput[], llm: SwarmLlmPort): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'a', authenticated: true, tenant: 't1', role: null },
      { id: 'b', authenticated: true, tenant: 't2', role: null },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['tenancy_canary'],
      runProofScript: async () => assert.fail('the model never proves in this round'),
      runExploreScript: async i => {
        explores.push(i)
        return SETTLED
      },
    },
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

describe('kovo-run explore: confirmed auto-matrix receipts board like a --prove confirmation', () => {
  it('boards the confirmed row once, never a rejected / deferred / pending one, and counts every proof', async () => {
    const explores: KernelExploreInput[] = []
    const llm = scriptedLlm()
    const facts = new PassiveRunFactsLedger()
    const base = workerRuntime(explores, llm)
    const rt = facts.observeRuntime(base)
    const board = new SwarmBoard(() => {})
    facts.observeBoard(board)
    const ledger = createSwarmRunLedger()
    const ac = new AbortController()
    const scratchDir = join(mkdtempSync(join(tmpdir(), 'kovo-am-boarding-')), 'w1')
    dirs.push(scratchDir)
    const result = await runMinimalCodingWorker({
      role: { kind: 'child', brief: '' } as const,
      rt,
      llm,
      board,
      ledger,
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir,
      signal: ac.signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 50,
    })
    assert.equal(explores.length, 1)
    // An agent's own explore round never asks the seam to sweep (DJBLH S2a): rows a runtime still returns board.
    assert.deepEqual(explores[0]!.autoMatrix, { kind: 'off', reason: 'agent_explore_round' })
    ac.abort()

    assert.equal(board.confirmedCount, 1)
    assert.deepEqual(ledger.confirmedByOracle, { tenancy_canary: 1 })
    assert.deepEqual(result.confirmed, [
      { oracle: 'tenancy_canary', subject: 'GET /api/docs/:id', receiptId: 'run:e1:e2' },
    ])
    // Two settled proofs (confirmed + rejected); the deferred / pending rows were never proved.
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
    assert.equal(summary.proveCalls, 2)
    assert.equal(summary.confirmedCount, 1)
    assert.deepEqual(summary.violations, [])
  })
})

describe('Turn-0 floor bootstrap: auto-matrix receipts reach confirmations under gate.open()', () => {
  const PERSONAS = swarmFloorPersonasOf([
    { id: 'a', authenticated: true, tenant: 't1', role: 'member' },
  ])
  const floorRt = (explores: KernelExploreInput[], counters: Map<string, number>) =>
    ({
      kernel: {
        runExploreScript: async (i: KernelExploreInput) => (explores.push(i), SETTLED),
        runProofScript: async (): Promise<ProofScriptOutcome> => assert.fail('no grant-seed lead'),
      },
      telemetry: {
        recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      },
    }) as unknown as KovoScanRuntime

  it('lists the confirmed row (the ledger counts it only when boarded), counts the rejection, and gates proofs on gate.open()', async () => {
    const explores: KernelExploreInput[] = []
    const counters = new Map<string, number>()
    let open = true
    const r = await runDepthZeroBrowserBootstrap({
      rt: floorRt(explores, counters),
      personas: PERSONAS,
      target: `${TARGET}/`,
      gate: { open: () => open },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.deepEqual(r.confirmations, [
      {
        opId: 'GET /api/docs/:id',
        oracle: 'tenancy_canary',
        receiptId: 'run:e1:e2',
        personas: ['a'],
      },
    ])
    assert.equal(counters.get('t.floor.browser_bootstrap.auto_matrix.confirmed'), 1)
    assert.equal(
      counters.get('t.floor.browser_bootstrap.auto_matrix.rejected.oracle_disagreement'),
      1,
    )
    const admission = explores[0]!.autoMatrix
    assert.equal(admission.kind, 'gated')
    assert.ok(admission.kind === 'gated' && admission.admit())
    open = false
    assert.ok(admission.kind === 'gated' && !admission.admit(), 'a tripped gate refuses the proof')
  })

  it('a round that reports a stop reason still boards its settled receipts before the bootstrap stops', async () => {
    const twoPersonas = swarmFloorPersonasOf([
      { id: 'a', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'b', authenticated: true, tenant: 't2', role: 'member' },
    ])
    const cases = [
      ['BROKER_CIRCUIT_OPEN', 'circuit_open'],
      ['budget_exhausted', 'budget_exhausted'],
      ['origin_quarantined', 'origin_quarantined'],
    ] as const
    for (const [reasonCode, reason] of cases) {
      const explores: KernelExploreInput[] = []
      const counters = new Map<string, number>()
      const stopped: ExploreScriptOutcome = {
        ...SETTLED,
        ok: false,
        error: {
          name: 'Error',
          message: 'origin no longer sendable',
          errorClass: 'http_error',
          reasonCode,
        },
      }
      const rt = {
        kernel: {
          runExploreScript: async (i: KernelExploreInput) => (explores.push(i), stopped),
          runProofScript: async (): Promise<ProofScriptOutcome> => assert.fail('no new send'),
        },
        telemetry: {
          recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        },
      } as unknown as KovoScanRuntime
      const r = await runDepthZeroBrowserBootstrap({
        rt,
        personas: twoPersonas,
        target: `${TARGET}/`,
        gate: { open: () => true },
        archive: seedArchive(),
        counterPrefix: 't',
      })
      assert.equal(explores.length, 1, `${reasonCode}: the stop ends the bootstrap after one visit`)
      assert.deepEqual(r.completion, { kind: 'stopped', reason })
      assert.deepEqual(
        r.confirmations.map(c => c.receiptId),
        ['run:e1:e2'],
        `${reasonCode}: the stopped round's receipt is boarded`,
      )
      assert.equal(counters.get('t.floor.browser_bootstrap.auto_matrix.confirmed'), 1)
    }
  })

  it('a closed gate explores nothing, so no auto-matrix proof ever fires', async () => {
    const explores: KernelExploreInput[] = []
    const r = await runDepthZeroBrowserBootstrap({
      rt: floorRt(explores, new Map()),
      personas: PERSONAS,
      target: `${TARGET}/`,
      gate: { open: () => false },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(explores.length, 0)
    assert.deepEqual(r.confirmations, [])
    assert.deepEqual(r.completion, { kind: 'stopped', reason: 'operator_stop' })
  })
})

describe('settleExploreAutoMatrix: gated admission', () => {
  const pending: ExploreScriptOutcome = {
    ...SETTLED,
    autoMatrix: [
      row('/api/docs/:id', { kind: 'pending' }),
      row('/api/notes/:id', { kind: 'pending' }),
    ],
  }
  const confirm = async (i: ProofScriptInput): Promise<ProofScriptOutcome> => ({
    confirmed: true,
    oracle: i.oracle,
    round: 2,
    receiptId: `rcpt-${i.hypothesis}`,
  })

  it('proves admitted rows and leaves a refused row pending (counted), never proved', async () => {
    const proofs: ProofScriptInput[] = []
    let admits = 1
    let refused = 0
    const out = await settleExploreAutoMatrix(
      pending,
      { kind: 'gated', admit: () => admits-- > 0 },
      async i => (proofs.push(i), confirm(i)),
      () => (refused += 1),
      new ExploreReplayLedger(() => new Map()),
      () => {},
    )
    assert.equal(proofs.length, 1)
    assert.equal(refused, 1)
    assert.deepEqual(
      out.autoMatrix?.map(r => r.verdict.kind),
      ['confirmed', 'pending'],
    )
    const [first] = out.autoMatrix ?? []
    assert.equal(first?.verdict.kind === 'confirmed' && first.verdict.oracle, 'tenancy_canary')
  })
})
