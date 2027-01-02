/**
 * A child worker ends by `end_task` alone: any number of text-only replies keep its session open, a direct message that
 * lands during one is read on the next turn, and its first `end_task` is accepted whatever else is on the board. Real
 * worker loop and board; only the LLM is scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { UNANCHORED_LEAD, type SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const AREA = 'src/api'
const NARRATIONS = 3
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function workerRuntime(counters: Map<string, number>): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => 0),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({ listOracles: () => ['bola'] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: { execBash: async () => inlineSandboxExecResult({ stdout: '' }) },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      mainPartMoney: () => ({ kind: 'unlimited' }),
      elapsedSec: () => 0,
    },
  }
}

/** Child `w1` narrates {@link NARRATIONS} times, then calls `end_task`; `post` hits the board while turn `during` is generated. */
async function finishWhile(during: number, post: (board: SwarmBoard) => void) {
  const { board } = factBoundBoard()
  board.recordWorkerLifecycle('w1', { phase: 'spawned', area: AREA })
  board.recordWorkerLifecycle('w2', { phase: 'spawned', area: AREA })
  const counters = new Map<string, number>()
  const requests: string[] = []
  const delivered: string[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => requests.length,
    spendUsd: () => 0,
    complete: async req => {
      requests.push(JSON.stringify(req.messages))
      if (requests.length === during) {
        const before = board.head
        post(board)
        for (const e of board.readScopedDeltaFor('w1', before).events)
          delivered.push(e.kind === 'note' ? e.audience : e.kind)
      }
      const ends = requests.length > NARRATIONS
      const end = { name: 'end_task', arguments: JSON.stringify({ summary: 'src/api covered' }) }
      return {
        text: ends ? '' : `reply ${requests.length}`,
        toolCalls: ends ? [{ id: 'end', type: 'function', function: end }] : [],
        finishReason: ends ? 'tool_calls' : 'stop',
        usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 },
        model: 'mock',
      }
    },
  }
  const root = mkdtempSync(join(tmpdir(), 'direct-msg-hold-'))
  dirs.push(root)
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt: workerRuntime(counters),
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: AREA,
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(join(root, 'w1')),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
  })
  assert.equal(result.stopReason, 'finished')
  return {
    requests,
    delivered,
    summary: result.summary,
    ended: counters.get('coding_swarm_minimal.end_task'),
  }
}

const confirmBy = (board: SwarmBoard, workerId: string) =>
  board.markConfirmed({
    kind: 'floor',
    workerId,
    oracle: 'bola',
    receiptId: 'rcpt-1',
    operationKey: 'GET /api/items/:id',
    origin: null,
  })

test('narration never ends the session, and a direct note posted during it is read on the next turn', async () => {
  const r = await finishWhile(
    2,
    board => void board.postMessage('root', 'w1', 'recheck the export'),
  )
  assert.deepEqual(r.delivered, ['worker'])
  assert.equal(r.requests.length, NARRATIONS + 1)
  assert.doesNotMatch(r.requests[1]!, /recheck the export/)
  assert.match(r.requests[2]!, /recheck the export/)
  assert.equal(r.summary, 'src/api covered')
})

describe('the first end_task is accepted whatever lands on the board meanwhile', () => {
  /** `delivered`: what `w1`'s scoped delta carries, so a case that reaches it proves `end_task` waited for nothing. */
  const cases: readonly {
    readonly name: string
    readonly delivered: readonly string[]
    readonly post: (board: SwarmBoard) => void
  }[] = [
    { name: 'nothing', delivered: [], post: () => {} },
    {
      name: 'direct note to this worker',
      delivered: ['worker'],
      post: b => void b.postMessage('root', 'w1', 'recheck the export'),
    },
    { name: 'board note', delivered: [], post: b => void b.postNote('w2', 'root only') },
    {
      name: 'shared fact',
      delivered: ['fact'],
      post: b =>
        void b.postFact(
          'w2',
          'ids are sequential',
          UNANCHORED_LEAD,
          { kind: 'source_only' },
          () => null,
        ),
    },
    {
      name: 'overlapping lead',
      delivered: ['lead'],
      post: b => void b.postLead('w2', AREA, 'check the export', { kind: 'model_authored' }),
    },
    {
      name: 'system alert',
      delivered: ['all_workers'],
      post: b => void b.postSystemAlert('host', 'auth degraded'),
    },
    {
      name: 'direct note to another worker',
      delivered: [],
      post: b => void b.postMessage('root', 'w2', 'recheck the export'),
    },
    { name: 'sibling confirmation', delivered: ['confirmed'], post: b => void confirmBy(b, 'w2') },
    {
      name: 'attempt-group confirmation',
      delivered: ['confirmed', 'attempt_group'],
      post: b => {
        for (const id of ['w1', 'w2']) b.claimAttempt(id, AREA, { group: 'g', k: 2 })
        confirmBy(b, 'w2')
      },
    },
    {
      name: 'sibling lifecycle',
      delivered: ['lifecycle'],
      post: b => void b.recordWorkerLifecycle('w3', { phase: 'spawned', area: AREA }),
    },
  ]
  for (const c of cases) {
    test(c.name, async () => {
      const r = await finishWhile(NARRATIONS + 1, c.post)
      assert.deepEqual(r.delivered, c.delivered)
      assert.equal(r.requests.length, NARRATIONS + 1)
      assert.equal(r.ended, 1)
      assert.equal(r.summary, 'src/api covered')
    })
  }
})
