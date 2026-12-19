/**
 * Prove Rejection DX W0 (`<5s`, `$0`, real worker over a scripted kernel): every `kovo-run --prove` execution is staged
 * as `/kovo-scratch/exchanges/p<N>.{js,out,json}` (script, stdout, structured outcome) beside `last-run.out`:
 *   1. a rejection (`p1`) and a confirmation (`p2`) each land atomically (no temp file left behind), `last-run.out`
 *      still holds the latest full stdout, and the explore script store still lists only `r<N>` ids;
 *   2. credentials in the script and in the rendered stdout are scrubbed through the shared `redact()` path on disk;
 *   3. `p<N>.json` carries the typed outcome (`disposition`, `witnessKind`, `facts`, `reasonCode`, `opKey`, ...);
 *   4. the final seam verdict surfaces `witnessKind` on `v9.option7.verify_result` and its
 *      `coding_prove.verify_result.witness_kind.<kind|none>` counter (rejections only).
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  reportSeamVerdict,
  seamKernelSnapshotPort,
} from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const ORACLE = 'intra_tenant_rbac'
/** Neutral synthetic credential (never real-shaped) in the script AND the host hint the stdout renders. */
const SECRET = 'synthetic-prove-staging-credential-0001'
const SCRIPT = `await kovo.http('member', '/notes/1', { headers: { Authorization: 'Bearer ${SECRET}' } })`
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const REJECTED: ProofScriptOutcome = {
  confirmed: false,
  oracle: ORACLE,
  round: 2,
  failedStage: 'kernel_prove',
  reasonCode: 'no_diff',
  hint: `round 2 replayed Authorization: Bearer ${SECRET}`,
  rejectionFacts: {
    witness: { kind: 'contract_slot' },
    contractGaps: [{ slot: 'anon_control' }],
    truncation: { truncated: false },
  },
}
const CONFIRMED: ProofScriptOutcome = {
  confirmed: true,
  oracle: ORACLE,
  round: 2,
  pathTemplate: '/notes/:id',
  receiptId: 'run-1:e1,e2',
}

function scriptedLlm(): SwarmLlmPort {
  let calls = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  const turns = [
    { command: 'kovo-run', stdin: "await kovo.http('member', '/notes')" },
    { command: `kovo-run --prove ${ORACLE} --mode read --op 'GET /notes/:id'`, stdin: SCRIPT },
    { command: `kovo-run --prove ${ORACLE}`, stdin: SCRIPT },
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
      return {
        text: 'probe',
        toolCalls,
        finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
        usage,
        model: 'mock',
      }
    },
  }
}

function workerRuntime(llm: SwarmLlmPort, counters: string[]): MinimalSwarmRuntime {
  const proves = [REJECTED, CONFIRMED]
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'member', authenticated: true, tenant: 't1', role: 'member' }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => [ORACLE],
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
        exchanges: [],
      }),
      runProofScript: async () => proves.shift()!,
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: n => void counters.push(n),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
}

describe('worker: every kovo-run --prove execution is staged as exchanges/p<N>.{js,out,json}', () => {
  it('stages p1 (rejected) and p2 (confirmed) atomically, scrubbed, beside an intact last-run.out', async () => {
    const llm = scriptedLlm()
    const counters: string[] = []
    const scratchDir = join(mkdtempSync(join(tmpdir(), 'prove-staging-')), 'w1')
    dirs.push(scratchDir)
    await runMinimalCodingWorker({
      role: { kind: 'child', mode: 'verify', brief: '' } as const,
      rt: workerRuntime(llm, counters),
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir,
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 50,
    })
    const exchanges = join(scratchDir, 'exchanges')
    const files = readdirSync(exchanges).sort()
    for (const f of ['p1.js', 'p1.out', 'p1.json', 'p2.js', 'p2.out', 'p2.json', 'r1.js'])
      assert.ok(files.includes(f), `${f} staged: ${files.join(', ')}`)
    assert.deepEqual(
      files.filter(f => f.endsWith('.tmp')),
      [],
      'atomic writes leave no temp file',
    )
    assert.deepEqual(new WorkerScratch(scratchDir, undefined).exploreScripts.keys(), ['r1'])
    const read = (f: string) => readFileSync(join(exchanges, f), 'utf8')
    for (const f of files.filter(n => n.startsWith('p')))
      assert.ok(!read(f).includes(SECRET), `${f} is scrubbed`)
    assert.ok(
      read('p1.js').includes("kovo.http('member', '/notes/1'"),
      'the script survives scrubbing',
    )
    assert.ok(read('p1.out').includes('no_diff'), 'the rejection stdout is persisted')

    const p1 = JSON.parse(read('p1.json'))
    assert.deepEqual(p1, {
      version: 1,
      id: 'p1',
      round: 2,
      oracle: ORACLE,
      mode: 'read',
      opKey: 'GET /notes/:id',
      confirmed: false,
      receiptId: null,
      reasonCode: 'no_diff',
      disposition: 'rejected',
      witnessKind: 'contract_slot',
      facts: REJECTED.rejectionFacts,
      errorClass: null,
      failedStage: 'kernel_prove',
      exitCode: p1.exitCode,
    })
    assert.notEqual(p1.exitCode, 0)
    const p2 = JSON.parse(read('p2.json'))
    assert.equal(p2.disposition, 'confirmed')
    assert.equal(p2.receiptId, 'run-1:e1,e2')
    assert.equal(p2.opKey, '/notes/:id')
    assert.equal(p2.witnessKind, null)
    assert.equal(p2.exitCode, 0)

    // `last-run.out` still holds the latest call's full (unchanged) stdout.
    assert.equal(read('../last-run.out'), read('p2.out'))
    assert.ok(read('p2.out').includes('run-1:e1,e2'))
    const staged = counters.filter(n => n === 'coding_swarm_minimal.prove_run_staged')
    assert.equal(staged.length, 2)
  })
})

describe('seam verdict: witnessKind on v9.option7.verify_result', () => {
  it('stamps the rejected verdict event and tallies the final-verdict witness kind (none when absent)', () => {
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    const counters: string[] = []
    const seam = {
      onEvent: (kind: string, _m: string, detail: Record<string, unknown>) =>
        void events.push({ kind, detail }),
    } as unknown as V9Option7ExecutionSeam
    const kis = seamKernelSnapshotPort(seam, 'run', () => {}, 1024)
    const sink = { seam, kis: kis.linkage, bump: (n: string) => void counters.push(n) }
    const route = { kind: 'unattributed', gap: 'no_recorded_exchange' } as const
    const preKernel = { kind: 'pre_kernel', stage: 'oracle_unroutable' } as const
    const verdict = { oracle: ORACLE, failedStage: 'kernel_prove', findingId: null }
    const rejected = { ...verdict, confirmed: false, reasonCode: 'no_diff' }
    reportSeamVerdict(
      sink,
      'two_round',
      'agent_prove',
      { ...rejected, witnessKind: 'obligation' },
      preKernel,
      route,
    )
    reportSeamVerdict(
      sink,
      'two_round',
      'agent_prove',
      { ...rejected, witnessKind: null },
      preKernel,
      route,
    )
    const results = events.filter(e => e.kind === 'v9.option7.verify_result')
    assert.deepEqual(
      results.map(e => e.detail['witnessKind']),
      ['obligation', null],
    )
    assert.deepEqual(
      counters.filter(n => n.startsWith('coding_prove.verify_result.witness_kind.')),
      [
        'coding_prove.verify_result.witness_kind.obligation',
        'coding_prove.verify_result.witness_kind.none',
      ],
    )
  })
})
