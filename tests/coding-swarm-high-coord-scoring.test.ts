import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  RuntimeLlmPort,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  runWorkerSession,
  workerTools,
} from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import type { SwarmContext } from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import {
  EscalationBoard,
  LeadPlanner,
} from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'

const TARGET = 'http://127.0.0.1:9/'
const spillDirs: string[] = []
after(() => {
  for (const d of spillDirs) rmSync(d, { recursive: true, force: true })
})

let seq = 0
const tc = (name: string, args: Record<string, unknown> | string): RuntimeLlmToolCall => ({
  id: `call_${(seq += 1)}`,
  type: 'function',
  function: { name, arguments: typeof args === 'string' ? args : JSON.stringify(args) },
})

const reply = (toolCalls: RuntimeLlmToolCall[], text = ''): RuntimeLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
  model: 'mock/flash',
})

/** Port replaying one scripted response per call, then a text-only stop. */
function scriptedPort(turns: RuntimeLlmToolCall[][]): RuntimeLlmPort & { seen: string[][] } {
  let i = 0
  const seen: string[][] = []
  return {
    model: 'mock/flash',
    calls: () => i,
    spendUsd: () => 0,
    seen,
    async complete(req) {
      seen.push(req.messages.filter(m => m.role === 'tool').map(m => m.content ?? ''))
      const t = turns[i]
      i += 1
      return reply(t ?? [], t ? '' : 'done')
    },
  }
}

/** Kernel whose proof-script verdict is keyed by `script` (`ok:<receipt>`, `ok-noreceipt`, else rejected). */
function harness(llm: RuntimeLlmPort) {
  const counters: Record<string, number> = {}
  const sent: string[] = []
  const rt = {
    allowedOrigins: [new URL(TARGET).origin],
    personas: [
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true },
    ],
    llm,
    broker: {
      async send(persona: string) {
        sent.push(persona)
        return { status: 200, headers: {}, body: '{}' }
      },
      factLogCount: () => 0,
    },
    kernel: {
      async prove(input: { oracle: string }) {
        return { confirmed: false, oracle: input.oracle, reasonCode: 'no_evidence' }
      },
      async runProofScript(input: { oracle: string; script: string }): Promise<ProofScriptOutcome> {
        if (input.script === 'ok-noreceipt')
          return { confirmed: true, oracle: input.oracle, round: 2 }
        if (input.script.startsWith('ok:')) {
          return {
            confirmed: true,
            oracle: input.oracle,
            round: 2,
            receiptId: input.script.slice(3),
          }
        }
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'control_premise',
          reasonCode: 'victim_persona_not_bound',
        }
      },
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    telemetry: {
      recordCounter: (name: string, delta = 1) =>
        void (counters[name] = (counters[name] ?? 0) + delta),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  } as unknown as HighCoordRuntime
  const spillDir = mkdtempSync(join(tmpdir(), 'kovo-high-coord-scoring-'))
  spillDirs.push(spillDir)
  const board = new EscalationBoard()
  const ctx: SwarmContext = {
    rt,
    board,
    target: TARGET,
    budgetUsd: 5,
    contextWindow: 1_000_000,
    toolOutputMaxBytes: 64_000,
    briefMaxBytes: 32_000,
    spillDir,
    planner: null,
    turns: 0,
    spillSeq: 0,
    sends: 0,
    sends2xx: 0,
    sessions: 0,
    budgetExhausted: false,
    ok2xxOps: new Set(),
    confirmedByOracle: {},
    recorded: new Map(),
    checkpoints: new Map(),
  }
  const lead = (path = '/api/docs/{id}') =>
    board.addLead({ oracle: 'tenancy_canary', method: 'GET', pathTemplate: path, brief: 'b' })
  return { ctx, board, counters, sent, lead }
}

const script = (s: string) => tc('run_proof_script', { oracle: 'tenancy_canary', script: s })

describe('coding-swarm-high-coord receipt-deduped scoring', () => {
  it('never scores a receipt-less confirmation (fail closed, recorded as a rejection)', async () => {
    const h = harness(scriptedPort([[script('ok-noreceipt')]]))
    const l = h.lead()
    await runWorkerSession(h.ctx, l, workerTools(h.ctx))
    assert.deepEqual(h.ctx.confirmedByOracle, {})
    assert.notEqual(l.status, 'confirmed')
    assert.equal(h.board.confirmed.length, 0)
    assert.equal(h.counters['coding_swarm_high_coord.confirmed_without_receipt'], 1)
    assert.equal(l.rejections.at(-1)?.reasonCode, 'confirmed_without_receipt')
  })

  it('scores each receipt at most once run-wide, including floor receipts', async () => {
    const turns = [[script('ok:rcpt-floor')], [], [script('ok:rcpt-a')], [script('ok:rcpt-a')], []]
    const h = harness(scriptedPort(turns))
    h.board.recordFloorConfirmations([
      {
        opId: 'GET /api/x',
        oracle: 'tenancy_canary',
        receiptId: 'rcpt-floor',
        personas: ['alice'],
      },
    ])
    const tools = workerTools(h.ctx)
    const first = h.lead('/a')
    await runWorkerSession(h.ctx, first, tools)
    assert.notEqual(first.status, 'confirmed', 'a floor receipt never re-scores')
    const second = h.lead('/b')
    assert.equal((await runWorkerSession(h.ctx, second, tools)).kind, 'confirmed')
    const third = h.lead('/c')
    await runWorkerSession(h.ctx, third, tools)
    assert.notEqual(third.status, 'confirmed', 'a worker receipt never re-scores')
    assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 })
    assert.equal(h.counters['coding_swarm_high_coord.duplicate_receipt'], 2)
  })

  it('two confirmations of one lead in one turn score once', async () => {
    const h = harness(scriptedPort([[script('ok:r1'), script('ok:r2')]]))
    const out = await runWorkerSession(h.ctx, h.lead(), workerTools(h.ctx))
    assert.equal(out.kind, 'confirmed')
    assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 })
  })

  it('an earlier escalation + rejection in the same turn cannot re-open a confirmed lead', async () => {
    for (const order of ['escalate-first', 'confirm-first'] as const) {
      const esc = tc('escalate', { note: 'stuck' })
      const calls =
        order === 'escalate-first'
          ? [esc, script('rejected-1'), script('ok:r-same-turn')]
          : [script('ok:r-same-turn'), esc, script('rejected-1')]
      const h = harness(scriptedPort([calls]))
      const l = h.lead()
      const out = await runWorkerSession(h.ctx, l, workerTools(h.ctx))
      assert.equal(out.kind, 'confirmed', order)
      assert.equal(l.status, 'confirmed', order)
      assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 }, order)
    }
  })

  it('rejects an unknown http_request persona with the valid persona list and never sends', async () => {
    const port = scriptedPort([
      [
        tc('http_request', { persona: 'mallory', method: 'GET', path: '/api/docs/1' }),
        tc('http_request', { persona: 'anonymous', method: 'GET', path: '/api/docs/1' }),
      ],
    ])
    const h = harness(port)
    await runWorkerSession(h.ctx, h.lead(), workerTools(h.ctx))
    const err = JSON.parse(port.seen[1]![0]!) as Record<string, unknown>
    assert.equal(err.error, 'tool_error')
    assert.equal(err.code, 'unknown_persona')
    assert.deepEqual(err.validPersonas, ['alice', 'bob', 'anonymous'])
    assert.deepEqual(h.sent, ['anonymous'], 'only the valid persona reached the broker')
    assert.equal(h.counters['coding_swarm_high_coord.tool.unknown_persona'], 1)
  })
})

describe('coding-swarm-high-coord LeadPlanner.diagnose', () => {
  it('malformed refine_lead JSON returns a structured tool_error instead of crashing', async () => {
    const h = harness(scriptedPort([]))
    const l = h.lead()
    const messagesSeen: string[] = []
    const planner = new LeadPlanner(
      h.ctx.rt,
      h.board,
      async messages => {
        for (const m of messages) if (m.role === 'tool') messagesSeen.push(m.content ?? '')
        return reply([tc('refine_lead', '{"leadId": "lead-1", "action": "ret')])
      },
      [],
      { contextWindow: 1_000_000, toolOutputMaxBytes: 64_000 },
      async messages => {
        for (const m of messages) if (m.role === 'tool') messagesSeen.push(m.content ?? '')
      },
    )
    const ref = await planner.diagnose({
      leadId: l.id,
      revision: 0,
      cause: 'worker_requested',
      history: [],
      workerNote: 'n',
    })
    assert.deepEqual(ref, { action: 'abandon', reason: 'coordinator_refinement_args_invalid' })
    const toolErr = messagesSeen
      .map(c => JSON.parse(c) as Record<string, unknown>)
      .find(c => c.error === 'tool_error')
    assert.equal(toolErr?.tool, 'refine_lead')
    assert.equal(h.counters['coding_swarm_high_coord.coordinator.tool_errors'], 1)
  })
})
