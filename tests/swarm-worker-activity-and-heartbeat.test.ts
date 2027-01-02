/**
 * C87 W0-S3 guards (`<5s`, `$0`):
 *   1. a thinking-only turn (0 tool calls, 0 text, non-empty thinking) is non-empty: it never advances the
 *      empty-response glitch streak and resets one in progress;
 *   2. every open lead is handed to the Root once, whoever is running.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'

import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { realSwarmRuntime } from './helpers/real-swarm-runtime.ts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const T0 = 1_000_000

/** A pool with one running child parked on a never-served LLM turn, on a frozen clock `T0`. */
async function parkedPool(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c87-heartbeat-'))
  roots.push(dir)
  const controller = new AbortController()
  let release!: (value: SwarmLlmResponse) => void
  const pending = new Promise<SwarmLlmResponse>(resolve => {
    release = resolve
  })
  const llm: SwarmLlmPort = {
    model: 'fixture',
    calls: () => 0,
    spendUsd: () => 0,
    complete: () => pending,
  }
  const { rt } = await realSwarmRuntime(t, { clock: liveRuntimeAtWall(() => T0) })
  const board = new SwarmBoard()
  const counters: string[] = []
  const pool = new SwarmWorkerPool({
    rt,
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: 'http://127.0.0.1:9/',
    sessionPrefix: 'c87-test',
    signal: controller.signal,
    admitTurn: () => !controller.signal.aborted,
    budgetUsd: 1,
    deadlineMs: () => null,
    outage: UNMETERED_OUTAGE,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot: dir,
    counter: name => void counters.push(name),
    failRun: err => {
      throw err
    },
  })
  board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'area' })
  pool.launch({
    workerId: 'w1',
    area: 'area',
    brief: 'verify',
    lead: UNANCHORED_LEAD,
    duty: 'prover',
    start: { toolCallId: 'call_1', lead: null },
    context: { kind: 'fresh' },
  })
  const close = async (): Promise<void> => {
    controller.abort()
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    release({ text: 'done', toolCalls: [], finishReason: 'stop', model: 'fixture', usage })
    await pool.drain()
    pool.dispose()
    board.dispose()
  }
  return { pool, close, board, counters }
}

describe('WorkerTurnShape: thinking-only turns are non-empty', () => {
  const glitch = { text: '', toolCalls: [] }
  const thought = { text: '', toolCalls: [], thinking: 'weighing the items handler' }

  it('a thinking-only turn is re-asked without advancing the glitch streak', () => {
    const a = new WorkerTurnShape()
    for (let i = 0; i < SWARM_EMPTY_RESPONSE_RETRIES + 3; i++) {
      a.noteTurn(thought)
      assert.equal(a.textOnlyTurn().kind, 'thought_only', `thinking-only turn ${i + 1}`)
    }
    for (let i = 0; i < SWARM_EMPTY_RESPONSE_RETRIES; i++) {
      a.noteTurn(glitch)
      assert.equal(a.textOnlyTurn().kind, 'retry', `glitch ${i + 1}`)
    }
    a.noteTurn(glitch)
    assert.equal(a.textOnlyTurn().kind, 'exhausted')
  })

  it('a thinking-only turn resets a glitch streak in progress', () => {
    const a = new WorkerTurnShape()
    for (let i = 0; i < SWARM_EMPTY_RESPONSE_RETRIES; i++) {
      a.noteTurn(glitch)
      assert.equal(a.textOnlyTurn().kind, 'retry')
    }
    a.noteTurn(thought)
    assert.equal(a.textOnlyTurn().kind, 'thought_only')
    for (let i = 0; i < SWARM_EMPTY_RESPONSE_RETRIES; i++) {
      a.noteTurn(glitch)
      assert.equal(a.textOnlyTurn().kind, 'retry', 'the streak restarted at the thinking turn')
    }
    a.noteTurn({ text: ' ', toolCalls: [], thinking: '  \n' })
    assert.equal(a.textOnlyTurn().kind, 'exhausted', 'whitespace-only thinking is still a glitch')
  })
})

describe('open leads handed to the Root (c90 M4-A)', () => {
  it(
    'surfaces every new lead note (a running verify worker hides none) and counts the injection',
    { timeout: 2000 },
    async t => {
      const { pool, close, board, counters } = await parkedPool(t)
      try {
        board.postLead('w9', 'area/sub', 'covered by the running verify w1', {
          kind: 'model_authored',
        })
        board.postLead('w9', 'billing', 'no verify worker on billing', { kind: 'model_authored' })
        assert.deepEqual(pool.events.openLeadsDelta().openLeads, [
          {
            seq: 2,
            workerId: 'w9',
            targetArea: 'area/sub',
            origin: null,
            route: null,
            oracle: null,
            text: 'covered by the running verify w1',
          },
          {
            seq: 3,
            workerId: 'w9',
            targetArea: 'billing',
            origin: null,
            route: null,
            oracle: null,
            text: 'no verify worker on billing',
          },
        ])
        assert.equal(counters.filter(c => c === 'root.host_facts_injected').length, 1)
      } finally {
        await close()
      }
    },
  )
})
