import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  RuntimeLlmMessage,
  RuntimeLlmPort,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmHighCoordEngine } from '../src/server/experiments/coding-swarm-high-coord/index.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'

const TARGET = 'http://127.0.0.1:9/'
const STAGE = 'control_premise'
const REASON = 'victim_persona_not_bound'

interface Captured {
  readonly req: RuntimeLlmRequest
  readonly messages: RuntimeLlmMessage[]
}

let callSeq = 0
const tc = (name: string, args: Record<string, unknown>): RuntimeLlmToolCall => ({
  id: `call_${(callSeq += 1)}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

function reply(toolCalls: RuntimeLlmToolCall[], inputTokens = 100, text = ''): RuntimeLlmResponse {
  return {
    text,
    toolCalls,
    finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
    model: 'mock/flash',
  }
}

const lastUser = (msgs: readonly RuntimeLlmMessage[]): string =>
  [...msgs].reverse().find(m => m.role === 'user')?.content ?? ''
const toolTurns = (msgs: readonly RuntimeLlmMessage[]): number =>
  msgs.filter(m => m.role === 'assistant').length

/** Scripted swarm: coordinator plans one lead; the worker is rejected twice the same way until re-planned. */
function scriptedLlm(opts: { readonly readRepo?: boolean; readonly transientOnce?: boolean } = {}) {
  const captured: Captured[] = []
  let spend = 0
  let threw = false
  const port: RuntimeLlmPort = {
    model: 'mock/flash',
    calls: () => captured.length,
    spendUsd: () => spend,
    async complete(req) {
      captured.push({ req, messages: req.messages.map(m => ({ ...m })) })
      spend += 0.001
      if (opts.transientOnce && !threw) {
        threw = true
        const err = new Error('upstream timed out')
        err.name = 'TimeoutError'
        throw err
      }
      const msgs = req.messages
      if (req.reasoningEffort === 'high') {
        const user = lastUser(msgs)
        if (user.includes('initial_decomposition')) {
          const sawRepo = msgs.some(m => m.role === 'tool')
          if (opts.readRepo && !sawRepo) {
            return reply([
              tc('read_repo_slice', { path: 'src/routes.ts', startLine: 1, endLine: 20 }),
            ])
          }
          return reply([
            tc('emit_plan', {
              facts: ['tenant boundary enforced by middleware on /api/*'],
              leads: [
                {
                  oracle: 'tenancy_canary',
                  method: 'GET',
                  pathTemplate: '/api/docs/{id}',
                  brief:
                    'Cross-tenant read differential: control as owner, variant as foreign tenant.',
                },
              ],
            }),
          ])
        }
        if (user.includes('"task":"escalation"')) {
          return reply([
            tc('refine_lead', {
              leadId: 'lead-1',
              action: 'pivot',
              diagnosis: 'victim persona was never bound; bind the second tenant as victim',
              brief: 'Bind victim=bob explicitly in kovo.args and re-run the 2-round script.',
            }),
          ])
        }
        return reply([])
      }
      // Bulk worker (medium).
      const brief = msgs[1]?.content ?? ''
      const turn = toolTurns(msgs)
      if (brief.includes('victim=bob')) {
        return reply([
          tc('run_proof_script', {
            oracle: 'tenancy_canary',
            script: 'r2',
            args: { victim: 'bob' },
          }),
        ])
      }
      if (turn === 0)
        return reply([tc('http_request', { persona: 'alice', method: 'GET', path: '/api/docs/1' })])
      return reply([
        tc('run_proof_script', {
          oracle: 'tenancy_canary',
          script: `r1-${turn}`,
          args: { victim: 'alice' },
        }),
      ])
    },
  }
  return { port, captured }
}

function fakeRuntime(init: {
  readonly llm: RuntimeLlmPort | null
  readonly repo?: HighCoordRuntime['repo']
  readonly bodyBytes?: number
  readonly signal?: AbortSignal
}) {
  const counters: Record<string, number> = {}
  const turns: RuntimeTranscriptTurn[] = []
  const scripts: ProofScriptInput[] = []
  let flushed = 0
  const rt: HighCoordRuntime = {
    allowedOrigins: [new URL(TARGET).origin],
    personas: [
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true },
    ],
    llm: init.llm,
    ...(init.signal ? { signal: init.signal } : {}),
    broker: {
      async send(_persona, req) {
        const body = init.bodyBytes
          ? 'x'.repeat(init.bodyBytes)
          : JSON.stringify({ path: new URL(req.url).pathname })
        return { status: 200, headers: { 'content-type': 'application/json' }, body }
      },
      factLogCount: () => 0,
    },
    kernel: {
      async prove(input) {
        return { confirmed: false, oracle: input.oracle, reasonCode: 'no_evidence' }
      },
      listOracles: () => ['tenancy_canary', 'sqli_boolean'],
      async runProofScript(input): Promise<ProofScriptOutcome> {
        scripts.push(input)
        if ((input.args as { victim?: string } | undefined)?.victim === 'bob') {
          return { confirmed: true, oracle: input.oracle, round: 2, receipt: { id: 'rcpt-1' } }
        }
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          pathTemplate: '/api/docs/{id}',
          failedStage: STAGE,
          reasonCode: REASON,
        }
      },
    },
    vault: {
      listTemplates: () => [
        { method: 'GET', pathTemplate: '/api/health' },
        { method: 'GET', pathTemplate: '/api/docs/{id}' },
      ],
      roleDenialCount: () => 0,
    },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: init.repo ?? null,
    transcript: {
      recordTurn: t => void turns.push(t),
      flush: async () => void (flushed += 1),
    },
    telemetry: {
      recordCounter: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
      spendUsd: () => init.llm?.spendUsd() ?? 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  return { rt, counters, turns, scripts, flushed: () => flushed }
}

const sessionKey = (c: Captured): string =>
  `${c.req.reasoningEffort}|${c.messages[1]?.content ?? ''}`

describe('coding-swarm-high-coord engine', () => {
  it('registers as a single-selector experiment', () => {
    assert.equal(
      resolveExperimentEngine('coding-swarm-high-coord').engine,
      codingSwarmHighCoordEngine,
    )
    assert.equal(codingSwarmHighCoordEngine.experimental, true)
  })

  it('coordinator runs high, workers medium; stuck lead re-wakes coordinator and unlocks confirmation', async () => {
    const { port, captured } = scriptedLlm()
    const { rt, counters, turns, scripts, flushed } = fakeRuntime({ llm: port })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })

    const coord = captured.filter(c => c.req.reasoningEffort === 'high')
    const workers = captured.filter(c => c.req.reasoningEffort === 'medium')
    assert.equal(coord.length, 2, 'decomposition + one escalation wake')
    assert.ok(workers.length >= 4)
    assert.equal(
      coord.length + workers.length,
      captured.length,
      'every request names its effort tier',
    )
    for (const c of captured)
      assert.equal(c.req.maxOutputTokens, undefined, 'no max_output_tokens cap')

    const wake = JSON.parse(lastUser(coord[1]!.messages)) as {
      packet: {
        cause: string
        history: { failedStage: string; reasonCode: string; oracle: string; pathTemplate: string }[]
      }
    }
    assert.equal(wake.packet.cause, 'repeated_rejection')
    assert.equal(wake.packet.history.length, 2)
    for (const h of wake.packet.history) {
      assert.deepEqual(
        {
          failedStage: h.failedStage,
          reasonCode: h.reasonCode,
          oracle: h.oracle,
          pathTemplate: h.pathTemplate,
        },
        {
          failedStage: STAGE,
          reasonCode: REASON,
          oracle: 'tenancy_canary',
          pathTemplate: '/api/docs/{id}',
        },
      )
    }

    assert.equal(res.confirmedCount, 1)
    assert.deepEqual(res.confirmedByOracle, { tenancy_canary: 1 })
    assert.equal(res.nonAuthzConfirmedCount, 0)
    assert.equal(
      scripts.at(-1)?.args?.victim,
      'bob',
      'confirmation came from the refined worker attempt',
    )
    assert.equal(counters['coding_swarm_high_coord.escalations'], 1)
    assert.ok(res.distinct2xxOps >= 2, 'liveness floor + worker probe')
    assert.equal(res.turnsUsed, captured.length)

    // Append-only per session: each request's messages extend the previous request's messages exactly.
    const bySession = new Map<string, Captured[]>()
    for (const c of captured)
      bySession.set(sessionKey(c), [...(bySession.get(sessionKey(c)) ?? []), c])
    for (const reqs of bySession.values()) {
      for (let i = 1; i < reqs.length; i += 1) {
        const prev = reqs[i - 1]!.messages
        assert.deepEqual(reqs[i]!.messages.slice(0, prev.length), prev, 'KV prefix preserved')
        assert.ok(reqs[i]!.messages.length > prev.length)
      }
    }

    // Durable transcript: every session recorded with contiguous turn indices, then flushed.
    const sessions = new Map<string, number[]>()
    for (const t of turns)
      sessions.set(t.sessionId, [...(sessions.get(t.sessionId) ?? []), t.turnIndex])
    assert.ok(sessions.has('high-coord-lead'))
    assert.ok(sessions.size >= 3, 'coordinator + two worker sessions')
    for (const idx of sessions.values())
      assert.deepEqual(
        idx,
        idx.map((_, i) => i),
      )
    assert.equal(flushed(), 1)
  })

  it('works black-box (repo: null) and never offers repo tools', async () => {
    const { port, captured } = scriptedLlm()
    const { rt } = fakeRuntime({ llm: port, repo: null })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 1)
    const coordTools = captured.find(c => c.req.reasoningEffort === 'high')!.req.tools ?? []
    assert.ok(!coordTools.some(t => t.function.name === 'read_repo_slice'))
  })

  it('white-box coordinator reads repo slices before planning', async () => {
    const { port, captured } = scriptedLlm({ readRepo: true })
    const reads: string[] = []
    const repo = {
      rootDir: '/repo',
      readSlice: async (p: string) => (
        reads.push(p),
        'router.get("/api/docs/:id", tenantGuard, handler)'
      ),
    }
    const { rt } = fakeRuntime({ llm: port, repo })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.deepEqual(reads, ['src/routes.ts'])
    assert.equal(res.confirmedCount, 1)
    assert.equal(captured.filter(c => c.req.reasoningEffort === 'high').length, 3)
  })

  it('spills oversized tool output at write time and names the spill file in context', async () => {
    const { port, captured } = scriptedLlm()
    const { rt, counters } = fakeRuntime({ llm: port, bodyBytes: 200_000 })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    const spilled = captured
      .flatMap(c => c.messages)
      .find(m => m.role === 'tool' && m.content?.includes('[spilled to outputs/turn-'))
    assert.ok(spilled, 'tool result references outputs/turn-<N>.txt')
    assert.ok(Buffer.byteLength(spilled!.content!) < 200_000)
    assert.ok((counters['coding_swarm_high_coord.tool_output_spilled'] ?? 0) >= 1)
  })

  it('retries a transient TimeoutError and still completes', async () => {
    const { port } = scriptedLlm({ transientOnce: true })
    const { rt, counters } = fakeRuntime({ llm: port })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(counters['coding_swarm_high_coord.llm_transient_retry'], 1)
    assert.equal(res.confirmedCount, 1)
  })

  it('respects the abort signal, USD budget, and maxTurns', async () => {
    const aborted = scriptedLlm()
    const ac = new AbortController()
    ac.abort()
    const a = await codingSwarmHighCoordEngine.run(
      fakeRuntime({ llm: aborted.port, signal: ac.signal }).rt,
      {
        target: TARGET,
        budgetUsd: 5,
      },
    )
    assert.equal(aborted.captured.length, 0)
    assert.equal(a.confirmedCount, 0)

    const broke = scriptedLlm()
    await codingSwarmHighCoordEngine.run(fakeRuntime({ llm: broke.port }).rt, {
      target: TARGET,
      budgetUsd: 0,
    })
    assert.equal(broke.captured.length, 0)

    const capped = scriptedLlm()
    const c = await codingSwarmHighCoordEngine.run(fakeRuntime({ llm: capped.port }).rt, {
      target: TARGET,
      budgetUsd: 5,
      maxTurns: 2,
    })
    assert.equal(capped.captured.length, 2)
    assert.equal(c.turnsUsed, 2)
  })

  it('folds a session only at the 80% context-window overflow checkpoint, carrying the note forward', async () => {
    const { port, captured } = scriptedLlm()
    const big: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        const res = await port.complete(req)
        return req.reasoningEffort === 'medium'
          ? { ...res, usage: { ...res.usage, inputTokens: 1_000_000 } }
          : res
      },
    }
    const { rt, counters } = fakeRuntime({ llm: big })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5, maxTurns: 4 })
    assert.ok((counters['coding_swarm_high_coord.context_checkpoint'] ?? 0) >= 1)
    const resumed = captured.filter(c => c.req.reasoningEffort === 'medium').at(-1)!
    assert.match(resumed.messages[1]!.content!, /context checkpoint/)
  })

  it('no-LLM run keeps the deterministic liveness floor and confirms nothing', async () => {
    const { rt, counters } = fakeRuntime({ llm: null })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 0)
    assert.equal(res.distinct2xxOps, 1)
    assert.equal(counters['coding_swarm_high_coord.no_llm_floor_only'], 1)
  })
})
