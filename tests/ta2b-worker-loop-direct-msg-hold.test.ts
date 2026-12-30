/**
 * An exiting child worker is held open only by a note addressed to it: a direct message that lands while its final
 * reply is generated is read before the session ends, sibling board traffic never buys it another turn, and the one
 * text-only warning still answers its first text-only reply. Real worker loop and board; only the LLM is scripted.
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
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'

const TARGET = 'http://app.test'
const AREA = 'src/api'
const HELD = 'coding_swarm_minimal.board.read_before_finish'
const WARNED = 'coding_swarm_minimal.llm.text_only_warning'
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
    repo: null,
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

/** Run child `w1` on text-only replies; `post` hits the board while its second (session-ending) reply is generated. */
async function finishWhile(post: (board: SwarmBoard) => void) {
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
      if (requests.length === 2) {
        const before = board.head
        post(board)
        for (const e of board.readScopedDeltaFor('w1', before).events)
          delivered.push(e.kind === 'note' ? e.audience : e.kind)
      }
      return {
        text: `reply ${requests.length}`,
        toolCalls: [],
        finishReason: 'stop',
        usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 },
        model: 'mock',
      }
    },
  }
  const root = mkdtempSync(join(tmpdir(), 'direct-msg-hold-'))
  dirs.push(root)
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', brief: '' } as const,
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
  return { requests, delivered, held: counters.get(HELD) ?? 0, warned: counters.get(WARNED) ?? 0 }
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

describe('a direct message holds an exiting worker open', () => {
  test('the worker reads the note in one more turn before it finishes', async () => {
    const r = await finishWhile(board => void board.postMessage('root', 'w1', 'recheck the export'))
    assert.deepEqual(r.delivered, ['worker'])
    assert.equal(r.held, 1)
    assert.equal(r.requests.length, 3)
    assert.match(r.requests[2]!, /recheck the export/)
    assert.equal(r.warned, 1, 'the hold never repeats the text-only warning')
  })

  test('sibling traffic beside the direct note does not hide it', async () => {
    const r = await finishWhile(board => {
      board.postMessage('root', 'w1', 'recheck the export')
      board.postSystemAlert('host', 'auth degraded')
    })
    assert.equal(r.held, 1)
    assert.equal(r.requests.length, 3)
  })
})

describe('sibling board traffic never holds an exiting worker open', () => {
  /** `delivered`: what `w1`'s scoped delta carries, so a case that reaches it proves the hold ignored it. */
  const cases: readonly {
    readonly name: string
    readonly delivered: readonly string[]
    readonly post: (board: SwarmBoard) => void
  }[] = [
    { name: 'nothing', delivered: [], post: () => {} },
    { name: 'board note', delivered: [], post: b => void b.postNote('w2', 'root only') },
    {
      name: 'shared fact',
      delivered: ['fact'],
      post: b => void b.postFact('w2', 'ids are sequential', UNANCHORED_LEAD),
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
      const r = await finishWhile(c.post)
      assert.deepEqual(r.delivered, c.delivered)
      assert.equal(r.held, 0)
      assert.equal(r.requests.length, 2, 'the second text-only reply ends the session')
      assert.equal(r.warned, 1)
    })
  }
})

test('the text-only end notice is given once, then never again', () => {
  const shape = new WorkerTurnShape()
  assert.match(shape.endWarning(() => null) ?? '', /your next text-only reply ends this session/)
  assert.equal(
    shape.endWarning(() => null),
    null,
  )
})
