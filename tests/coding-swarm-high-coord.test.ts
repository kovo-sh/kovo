import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { describe, it, mock } from 'node:test'
import type {
  RuntimeLlmMessage,
  RuntimeLlmPort,
  RuntimeLlmRequest,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeProveInput,
  RuntimeTranscriptTurn,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import '../src/server/experiments/coding-swarm-high-coord/index.ts'
import { ROUTE_TRIAGE_SYSTEM_PROMPT } from '../src/server/core/coverage/llm-route-triage.ts'
import {
  EscalationBoard,
  LeadPlanner,
} from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import { resolveProfileContextWindow } from '../src/server/provider-runtime-policy.ts'
import { resolveRunWorkerConcurrency } from '../src/server/run-safety-budgets.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  isSwarmNonAuthzOracle,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { loadExperimentEngines } from '../scripts/arena-race.ts'
import { stopReasonFromCounters, UNREPORTED_STOP_REASON } from '../scripts/lib/arena-fairness.ts'

const codingSwarmHighCoordEngine = resolveExperimentEngine('coding-swarm-high-coord').engine

const TARGET = 'http://127.0.0.1:9/'
const srcServerDir = fileURLToPath(new URL('../src/server/', import.meta.url))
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

const CACHED_INPUT_TOKENS = 40

function reply(toolCalls: RuntimeLlmToolCall[], inputTokens = 100, text = ''): RuntimeLlmResponse {
  return {
    text,
    toolCalls,
    finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
    usage: {
      inputTokens,
      cachedInputTokens: CACHED_INPUT_TOKENS,
      outputTokens: 10,
      costUsd: 0.001,
    },
    model: 'mock/flash',
  }
}

const lastUser = (msgs: readonly RuntimeLlmMessage[]): string =>
  [...msgs].reverse().find(m => m.role === 'user')?.content ?? ''
const toolTurns = (msgs: readonly RuntimeLlmMessage[]): number =>
  msgs.filter(m => m.role === 'assistant').length

/** Scripted swarm: coordinator plans one lead; the worker is rejected twice the same way until re-planned. */
function scriptedLlm(
  opts: {
    readonly readRepo?: boolean
    readonly transientOnce?: boolean
    readonly extraLeads?: readonly Record<string, unknown>[]
  } = {},
) {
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
                ...(opts.extraLeads ?? []),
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
        // Re-decomposition with nothing uncovered left: the explicit exhaustion signal (empty emit_plan).
        return reply([tc('emit_plan', { leads: [] })])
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
  readonly proveConfirms?: boolean
  /** Broker-vault wire templates (each one not floor-confirmed becomes a host-projected worker lead). */
  readonly templates?: readonly RuntimeWireTemplate[]
}) {
  const counters: Record<string, number> = {}
  const turns: RuntimeTranscriptTurn[] = []
  const scripts: ProofScriptInput[] = []
  const proves: RuntimeProveInput[] = []
  const sent: { persona: string; method: string; path: string }[] = []
  let flushed = 0
  let exchange = 0
  const rt: HighCoordRuntime = {
    allowedOrigins: [new URL(TARGET).origin],
    personas: [
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true },
    ],
    llm: init.llm,
    broker: {
      async send(persona, req) {
        sent.push({ persona, method: req.method, path: new URL(req.url).pathname })
        const body = init.bodyBytes
          ? 'x'.repeat(init.bodyBytes)
          : JSON.stringify({ path: new URL(req.url).pathname })
        const headers = {
          'content-type': 'application/json',
          'x-kovo-exchange-id': `ex-${++exchange}`,
        }
        return { status: 200, headers, body }
      },
      factLogCount: () => 0,
    },
    kernel: {
      async prove(input) {
        proves.push(input)
        if (init.proveConfirms) {
          return {
            confirmed: true,
            oracle: input.oracle,
            reasonCode: 'confirmed',
            receiptId: 'rcpt-floor-1',
          }
        }
        return { confirmed: false, oracle: input.oracle, reasonCode: 'no_evidence' }
      },
      listOracles: () => ['tenancy_canary', 'sqli_boolean'],
      async runProofScript(input): Promise<ProofScriptOutcome> {
        scripts.push(input)
        if ((input.args as { victim?: string } | undefined)?.victim === 'bob') {
          return { confirmed: true, oracle: input.oracle, round: 2, receiptId: 'run:x1+x2' }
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
      listTemplates: () => init.templates ?? [],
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
  return { rt, counters, turns, scripts, proves, sent, flushed: () => flushed }
}

/** Two vault templates: a parameter-free GET (floor-probed) and a parameterized read (floor-skipped). */
const VAULT_TEMPLATES: readonly RuntimeWireTemplate[] = [
  { method: 'GET', pathTemplate: '/api/health' },
  { method: 'GET', pathTemplate: '/api/docs/{id}' },
]

const HEALTH_ONLY: readonly RuntimeWireTemplate[] = [VAULT_TEMPLATES[0]!]

const sessionKey = (c: Captured): string =>
  `${c.req.reasoningEffort}|${c.messages[1]?.content ?? ''}`

/** Port routing coordinator (high) and worker (medium) calls to scripted handlers; $0.001 per call. */
function routedLlm(handlers: {
  readonly coordinator: (
    user: string,
    msgs: readonly RuntimeLlmMessage[],
  ) => Promise<RuntimeLlmResponse>
  readonly worker: (op: string, msgs: readonly RuntimeLlmMessage[]) => Promise<RuntimeLlmResponse>
}) {
  const captured: Captured[] = []
  let spend = 0
  const port: RuntimeLlmPort = {
    model: 'mock/flash',
    calls: () => captured.length,
    spendUsd: () => spend,
    async complete(req) {
      captured.push({ req, messages: req.messages.map(m => ({ ...m })) })
      spend += 0.001
      if (req.reasoningEffort === 'high')
        return handlers.coordinator(lastUser(req.messages), req.messages)
      const head = (req.messages[1]?.content ?? '').split('\n')[0]!.slice('LEAD '.length)
      return handlers.worker((JSON.parse(head) as { op: string }).op, req.messages)
    },
  }
  return { port, captured }
}

const planLead = (path: string) => ({
  oracle: 'tenancy_canary',
  method: 'GET',
  pathTemplate: path,
  brief: 'Cross-tenant read differential: control as owner, variant as foreign tenant.',
})
/** Resolves once `ready()` holds (checked every macrotask); rejects after 3s so a blocked engine fails, never hangs. */
async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = Date.now() + 3000
  while (!ready()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await new Promise(r => setImmediate(r))
  }
}

const taskOf = (user: string): { task: string; pass?: number } =>
  JSON.parse(user.split('\n')[0]!) as { task: string; pass?: number }
const workerOps = (captured: readonly Captured[]): string[] => [
  ...new Set(
    captured
      .filter(c => c.req.reasoningEffort === 'medium')
      .map(
        c =>
          (
            JSON.parse(c.messages[1]!.content!.split('\n')[0]!.slice('LEAD '.length)) as {
              op: string
            }
          ).op,
      ),
  ),
]

describe('coding-swarm-high-coord engine', () => {
  it('self-registers as a single-selector experiment (arena-race imports it like lead-coordinator)', async () => {
    await loadExperimentEngines()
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
    assert.equal(
      coord.length,
      5,
      'live decomposition batch + closing empty batch + one escalation wake + two empty re-decompositions',
    )
    assert.deepEqual(
      coord
        .slice(3)
        .map(c => (JSON.parse(lastUser(c.messages).split('\n')[0]!) as { task: string }).task),
      ['redecomposition', 'redecomposition'],
    )
    assert.ok(workers.length >= 4)
    assert.equal(
      coord.length + workers.length,
      captured.length,
      'every request names its effort tier',
    )
    for (const c of captured)
      assert.equal(c.req.maxOutputTokens, undefined, 'no max_output_tokens cap')

    const wakeLines = lastUser(coord[2]!.messages).split('\n')
    const wake = JSON.parse(wakeLines[0]!) as { task: string; packet: { cause: string } }
    assert.equal(wake.task, 'escalation')
    assert.equal(wake.packet.cause, 'repeated_rejection')
    const history = wakeLines
      .filter(l => l.startsWith('{"oracle"'))
      .map(l => JSON.parse(l) as Record<string, string>)
    assert.equal(history.length, 2)
    for (const h of history) {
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
    assert.equal(
      counters['coding_swarm_high_coord.coordinator_wakes'],
      5,
      'planner.wakes recorded once',
    )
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
    assert.ok(!coordTools.some(t => t.function.name === 'list_repo_files'))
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
    // read + live emit_plan + closing empty batch, then two empty re-decomposition passes once the queue drained.
    assert.equal(captured.filter(c => c.req.reasoningEffort === 'high').length, 6)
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

  it('fails fast on an LLM error the hosted port already gave up on (no second retry loop)', async () => {
    const { port, captured } = scriptedLlm({ transientOnce: true })
    const { rt, counters } = fakeRuntime({ llm: port })
    await assert.rejects(
      codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 }),
      /upstream timed out/,
    )
    assert.equal(captured.length, 1)
    assert.equal(counters['coding_swarm_high_coord.llm_transient_retry'], undefined)
  })

  it('respects the USD budget and maxTurns', async () => {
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

  it('folds a session only at the checkpoint ratio after progress, carrying the note forward', async () => {
    const { port, captured } = scriptedLlm()
    const big: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        const res = await port.complete(req)
        // Overflow only once the session already executed a tool round (a progressing session).
        return req.reasoningEffort === 'medium' && toolTurns(req.messages) >= 1
          ? { ...res, usage: { ...res.usage, inputTokens: 1_000_000 } }
          : res
      },
    }
    const { rt, counters } = fakeRuntime({ llm: big })
    // decomposition batch + its concurrent closing turn + three worker turns (the last resumes from the note).
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5, maxTurns: 5 })
    assert.ok((counters['coding_swarm_high_coord.context_checkpoint'] ?? 0) >= 1)
    const resumed = captured.filter(c => c.req.reasoningEffort === 'medium').at(-1)!
    assert.match(resumed.messages[1]!.content!, /context checkpoint/)
  })

  it('a session that overflows before any tool call stops re-queuing its lead (no livelock)', async () => {
    const { port, captured } = scriptedLlm()
    const full: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        const res = await port.complete(req)
        return req.reasoningEffort === 'medium'
          ? { ...res, usage: { ...res.usage, inputTokens: 1_000_000 } }
          : res
      },
    }
    const { rt, counters, sent } = fakeRuntime({ llm: full })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5, maxTurns: 50 })
    assert.equal(captured.filter(c => c.req.reasoningEffort === 'medium').length, 1)
    assert.equal(counters['coding_swarm_high_coord.context_checkpoint_without_progress'], 1)
    assert.equal(counters['coding_swarm_high_coord.lead_stuck_checkpoint_livelock'], 1)
    assert.equal(counters['coding_swarm_high_coord.worker_sessions'], 1)
    assert.ok(
      !sent.some(r => r.path === '/api/docs/1'),
      'overflowing round never executes its tools',
    )
  })

  it('bounds the worker opening turn under a huge board and many checkpoints', async () => {
    const { port, captured } = scriptedLlm()
    let n = 0
    const facts = Array.from({ length: 3000 }, (_, i) => `fact ${i}: ${'f'.repeat(120)}`)
    const flood: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        if (req.reasoningEffort === 'high') {
          return reply([
            tc('emit_plan', {
              facts,
              leads: [
                {
                  oracle: 'tenancy_canary',
                  method: 'GET',
                  pathTemplate: '/api/docs/{id}',
                  brief: 'b',
                },
              ],
            }),
          ])
        }
        captured.push({ req, messages: req.messages.map(m => ({ ...m })) })
        const progressed = toolTurns(req.messages) >= 1
        n += 1
        const call = tc('http_request', { persona: 'alice', method: 'GET', path: `/api/docs/${n}` })
        return reply([call], progressed ? 1_000_000 : 100, 'n'.repeat(60_000))
      },
    }
    const { rt, counters } = fakeRuntime({ llm: flood })
    // Two planner turns (live batch + closing empty batch), the rest worker sessions.
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5, maxTurns: 42 })
    const budget = resolveSwarmSessionBriefMaxBytes(
      resolveProfileContextWindow({ model: 'mock/flash' }),
    )
    const openings = captured
      .filter(c => c.req.reasoningEffort === 'medium')
      .map(c => c.messages[1]!.content!)
    assert.ok(openings.length >= 40)
    assert.ok((counters['coding_swarm_high_coord.context_checkpoint'] ?? 0) >= 19)
    for (const o of openings)
      assert.ok(Buffer.byteLength(o) <= budget, `${Buffer.byteLength(o)} <= ${budget}`)
    assert.match(openings.at(-1)!, /context checkpoint/)
    assert.ok((counters['coding_swarm_high_coord.brief.omitted.board'] ?? 0) > 0)
    assert.ok((counters['coding_swarm_high_coord.checkpoint_note.omitted_bytes'] ?? 0) > 0)
    assert.ok((counters['coding_swarm_high_coord.checkpoint_note.dropped'] ?? 0) > 0)
  })

  it('rejects missing / mistyped worker tool args with a structured error and never sends', async () => {
    const { port, captured } = scriptedLlm()
    const bad: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        if (req.reasoningEffort === 'high') return port.complete(req)
        captured.push({ req, messages: req.messages.map(m => ({ ...m })) })
        if (toolTurns(req.messages) >= 1) return reply([tc('finish', { note: 'done' })])
        return reply([
          tc('http_request', { method: 'GET', path: '/api/docs/1' }),
          tc('http_request', {
            persona: 'alice',
            method: 'GET',
            path: '/api/docs/1',
            headers: 'x',
          }),
          tc('http_request', {
            persona: 'alice',
            method: 'GET',
            path: '/api/docs/1',
            headers: { a: 1 },
          }),
          tc('http_request', { persona: 'alice', path: '/api/docs/1' }),
          tc('prove', { oracle: 'tenancy_canary', hypothesis: 'h' }),
          tc('run_proof_script', { script: 's' }),
          tc('read_spill', { turn: 0, offset: 0 }),
          tc('escalate', {}),
        ])
      },
    }
    const { rt, counters, sent, proves, scripts } = fakeRuntime({ llm: bad })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(!sent.some(r => r.path === '/api/docs/1'), 'no defaulted request was sent')
    assert.equal(proves.filter(p => p.oracle === 'tenancy_canary').length, 0)
    assert.equal(scripts.length, 0)
    assert.equal(counters['coding_swarm_high_coord.tool.invalid_args'], 8)
    const next = captured.filter(c => c.req.reasoningEffort === 'medium')[1]!
    const errors = next.messages
      .filter(m => m.role === 'tool')
      .map(
        m =>
          JSON.parse(m.content!) as {
            error: string
            tool: string
            field: string
            expected: string
          },
      )
    assert.deepEqual(
      errors.map(e => [e.error, e.tool, e.field]),
      [
        ['invalid_args', 'http_request', 'persona'],
        ['invalid_args', 'http_request', 'headers'],
        ['invalid_args', 'http_request', 'headers'],
        ['invalid_args', 'http_request', 'method'],
        ['invalid_args', 'prove', 'evidenceRefs'],
        ['invalid_args', 'run_proof_script', 'oracle'],
        ['invalid_args', 'read_spill', 'turn'],
        ['invalid_args', 'escalate', 'note'],
      ],
    )
  })

  it('bounds coordinator repo slices and rejects invalid slice ranges', async () => {
    const reads: string[] = []
    const repo = {
      rootDir: '/repo',
      readSlice: async (p: string) => (reads.push(p), 'r'.repeat(500_000)),
    }
    const { port } = scriptedLlm()
    const captured: RuntimeLlmMessage[][] = []
    const coordinator: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        if (req.reasoningEffort !== 'high') return port.complete(req)
        captured.push(req.messages.map(m => ({ ...m })))
        const toolMsgs = req.messages.filter(m => m.role === 'tool').length
        if (toolMsgs === 0)
          return reply([tc('read_repo_slice', { path: 'a.ts', startLine: 9, endLine: 2 })])
        if (toolMsgs === 1)
          return reply([tc('read_repo_slice', { path: 'a.ts', startLine: 1, endLine: 9 })])
        return reply([])
      },
    }
    const { rt, counters } = fakeRuntime({ llm: coordinator, repo })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.deepEqual(reads, ['a.ts'], 'the invalid range never reached rt.repo')
    const tools = captured
      .at(-1)!
      .filter(m => m.role === 'tool')
      .map(m => m.content!)
    assert.match(tools[0]!, /"error":"invalid_args".*"field":"endLine"/)
    assert.ok(Buffer.byteLength(tools[1]!) < 100_000)
    assert.match(tools[1]!, /bytes omitted; request a narrower line range/)
    assert.equal(counters['coding_swarm_high_coord.coordinator.repo_slice_truncated'], 1)
  })

  it('coordinator survives a guessed missing repo path (ENOENT tool_error) and lists real files', async () => {
    const reads: string[] = []
    const listed: (string | undefined)[] = []
    const repo = {
      rootDir: '/repo',
      async readSlice(p: string) {
        reads.push(p)
        if (p !== 'app/routes.rb') {
          const err = new Error(`ENOENT: no such file or directory, realpath '/repo/${p}'`)
          Object.assign(err, { code: 'ENOENT' })
          throw err
        }
        return 'resources :docs'
      },
      async listFiles(prefix?: string) {
        listed.push(prefix)
        return ['app/routes.rb', 'app/models/doc.rb']
      },
    }
    const { port } = scriptedLlm()
    const coordMsgs: RuntimeLlmMessage[][] = []
    const coordTools: string[][] = []
    const coordinator: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        if (req.reasoningEffort !== 'high') return port.complete(req)
        coordMsgs.push(req.messages.map(m => ({ ...m })))
        coordTools.push((req.tools ?? []).map(t => t.function.name))
        const toolMsgs = req.messages.filter(m => m.role === 'tool').length
        if (toolMsgs === 0)
          return reply([
            tc('read_repo_slice', { path: 'app/guessed.rb', startLine: 1, endLine: 5 }),
          ])
        if (toolMsgs === 1) return reply([tc('list_repo_files', { prefix: 'app' })])
        if (toolMsgs === 2)
          return reply([tc('read_repo_slice', { path: 'app/routes.rb', startLine: 1, endLine: 5 })])
        return port.complete(req)
      },
    }
    const { rt, counters } = fakeRuntime({ llm: coordinator, repo })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 1, 'the run completes after the missing-file read')
    assert.deepEqual(reads, ['app/guessed.rb', 'app/routes.rb'])
    assert.deepEqual(listed, ['app'])
    assert.ok(coordTools[0]!.includes('list_repo_files'))
    const toolOut = coordMsgs[3]!.filter(m => m.role === 'tool').map(m => m.content!)
    const err = JSON.parse(toolOut[0]!) as Record<string, unknown>
    assert.equal(err.ok, false)
    assert.equal(err.error, 'tool_error')
    assert.equal(err.tool, 'read_repo_slice')
    assert.equal(err.code, 'ENOENT')
    assert.match(toolOut[1]!, /2 file\(s\) under app:\napp\/routes\.rb\napp\/models\/doc\.rb/)
    assert.equal(toolOut[2], 'resources :docs')
    assert.equal(counters['coding_swarm_high_coord.coordinator.tool_errors'], 1)
  })

  it('coordinator returns tool_error for non-JSON planner args instead of throwing', async () => {
    const { port } = scriptedLlm()
    let first = true
    const coordinator: RuntimeLlmPort = {
      ...port,
      async complete(req) {
        if (req.reasoningEffort !== 'high' || !first) return port.complete(req)
        first = false
        const bad = tc('emit_plan', {})
        return reply([{ ...bad, function: { ...bad.function, arguments: '{"leads": [' } }])
      },
    }
    const { rt, counters } = fakeRuntime({ llm: coordinator })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 1, 'the coordinator re-emits a valid plan on the next wake')
    assert.equal(counters['coding_swarm_high_coord.coordinator.tool_errors'], 1)
  })

  it('a throwing worker tool returns a structured tool_error and never crashes the swarm', async () => {
    const { port, captured } = scriptedLlm()
    const { rt, counters, scripts } = fakeRuntime({ llm: port })
    const send = rt.broker.send
    // The shared floor runs before any LLM call; fail only the agentic worker's broker send.
    rt.broker.send = async (persona, req) => {
      if (captured.length === 0) return send(persona, req)
      throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    }
    const runScript = rt.kernel.runProofScript!
    let scriptCalls = 0
    rt.kernel.runProofScript = async input => {
      scriptCalls += 1
      if (scriptCalls === 1) throw new TypeError('script runner exploded')
      return runScript(input)
    }
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 1, 'the lead still confirms after both tool failures')
    const toolErrors = captured
      .flatMap(c => c.messages)
      .filter(m => m.role === 'tool' && m.content?.includes('"error":"tool_error"'))
      .map(m => JSON.parse(m.content!) as Record<string, unknown>)
    const codes = new Set(toolErrors.map(e => `${e.tool}:${e.code}`))
    assert.ok(codes.has('http_request:ECONNRESET'))
    assert.ok(codes.has('run_proof_script:TypeError'))
    assert.equal(counters['coding_swarm_high_coord.tool_errors'], 2)
    assert.ok(scripts.length >= 1)
  })

  it('a budget refusal thrown by a worker tool stops the run cleanly (no uncaught error)', async () => {
    const { port } = scriptedLlm()
    const { rt, counters } = fakeRuntime({ llm: port })
    rt.kernel.runProofScript = async () => {
      throw Object.assign(new Error('budget exhausted'), { name: 'LlmBudgetExceededError' })
    }
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(res.confirmedCount, 0)
    assert.equal(counters['coding_swarm_high_coord.tool_errors'], 1)
    assert.equal(stopReasonFromCounters(counters), 'budget')
  })

  it('coordinator history stays bounded across many escalation wakes (checkpoint reset, system kept)', async () => {
    const contextWindow = 32_000
    const { rt, counters } = fakeRuntime({ llm: null })
    const board = new EscalationBoard()
    const lead = board.addLead({
      oracle: 'tenancy_canary',
      method: 'GET',
      pathTemplate: '/a/{id}',
      brief: 'b',
    })
    let wake = 0
    const sizes: number[] = []
    const systems = new Set<string>()
    const sessions = new Set<string>()
    const recorded = new Map<string, RuntimeLlmMessage[]>()
    const planner = new LeadPlanner(
      rt,
      board,
      async (messages, _tools, _effort, sessionId) => {
        const bytes = messages.reduce((n, m) => n + Buffer.byteLength(JSON.stringify(m)), 0)
        sizes.push(bytes)
        systems.add(messages[0]!.content!)
        sessions.add(sessionId)
        wake += 1
        const refine = tc('refine_lead', {
          leadId: lead.id,
          action: 'retry',
          diagnosis: 'd'.repeat(400),
          brief: 'next',
          facts: [`fact-${wake}-${'x'.repeat(300)}`],
        })
        return reply([refine], Math.ceil(bytes / 4))
      },
      [],
      { contextWindow, toolOutputMaxBytes: 16_384 },
      async (messages, sessionId) => {
        const done = recorded.get(sessionId) ?? []
        recorded.set(sessionId, [...done, ...messages.slice(done.length)])
      },
    )
    for (let i = 0; i < 300; i += 1) {
      const history = Array.from({ length: 50 }, () => ({
        oracle: 'tenancy_canary',
        method: 'GET',
        pathTemplate: '/a/{id}',
        failedStage: STAGE,
        reasonCode: REASON,
      }))
      await planner.diagnose({
        leadId: lead.id,
        revision: i,
        cause: 'repeated_rejection',
        history,
        workerNote: 'w'.repeat(20_000),
      })
    }
    assert.equal(planner.wakes, 300)
    assert.ok((counters['coding_swarm_high_coord.coordinator.checkpoint_resets'] ?? 0) >= 2)
    const ceiling = contextWindow * 4 * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
    const perWake = resolveSwarmSessionBriefMaxBytes(contextWindow)
    for (const b of sizes) assert.ok(b <= ceiling + perWake, `${b} <= ${ceiling + perWake}`)
    assert.equal(systems.size, 1, 'messages[0] never mutated')
    assert.ok(sessions.size >= 3, 'each reset starts a fresh transcript session')
    const all = [...recorded.values()].flat()
    assert.equal(
      all.filter(m => m.role === 'assistant').length,
      300,
      'every wake recorded across resets',
    )
    assert.equal(
      all.filter(m => m.role === 'tool').length,
      300,
      'refine_lead acks recorded before resets',
    )
    assert.ok((counters['coding_swarm_high_coord.coordinator.omitted.board'] ?? 0) > 0)
    assert.ok((counters['coding_swarm_high_coord.coordinator.omitted_bytes'] ?? 0) > 0)
  })

  it('preserves the coordinator abandon reason on the lead, its digest line, and a board fact', () => {
    const board = new EscalationBoard()
    const lead = board.addLead({
      oracle: 'bola',
      method: 'get',
      pathTemplate: '/api/x',
      brief: 'b',
    })
    const history = [
      { oracle: 'bola', method: 'GET', pathTemplate: '/api/x', failedStage: 's', reasonCode: 'r' },
    ]
    const packet = {
      leadId: lead.id,
      revision: 0,
      cause: 'repeated_rejection' as const,
      history,
      workerNote: '',
    }
    const requeue = board.applyRefinement(lead, packet, {
      action: 'abandon',
      reason: 'route is public by design',
    })
    assert.equal(requeue, false)
    assert.equal(lead.status, 'abandoned')
    assert.equal(lead.abandonReason, 'route is public by design')
    assert.ok(board.facts.includes(`${lead.id} abandoned: route is public by design`))
    const line = JSON.parse(board.leadLines(['abandoned'])[0]!) as { abandonReason?: string }
    assert.equal(line.abandonReason, 'route is public by design')
  })

  it('no-LLM run executes the shared floor: cross-persona sends + one kernel prove per 2xx template', async () => {
    const { rt, counters, proves, sent } = fakeRuntime({ llm: null, templates: VAULT_TEMPLATES })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.deepEqual(
      sent.map(r => `${r.persona} ${r.method} ${r.path}`),
      ['alice GET /api/health', 'bob GET /api/health'],
    )
    assert.equal(proves.length, 1)
    assert.equal(proves[0]!.opId, 'GET /api/health')
    assert.equal(proves[0]!.oracle, 'bola')
    assert.deepEqual(proves[0]!.evidenceRefs, ['ex-1', 'ex-2'])
    assert.equal(res.confirmedCount, 0, 'kernel rejected: nothing confirmed')
    assert.equal(res.distinct2xxOps, 1)
    assert.equal(counters['coding_swarm_high_coord.no_llm_floor_only'], 1)
    assert.equal(counters['coding_swarm_high_coord.floor.prove_calls'], 1)
  })

  it('agentic mode keeps the floor confirmation and never re-plans the settled operation', async () => {
    const noLlm = await codingSwarmHighCoordEngine.run(
      fakeRuntime({ llm: null, proveConfirms: true, templates: HEALTH_ONLY }).rt,
      {
        target: TARGET,
        budgetUsd: 5,
      },
    )
    assert.equal(noLlm.confirmedCount, 1)
    const { port, captured } = scriptedLlm({
      extraLeads: [
        {
          oracle: 'bola',
          method: 'GET',
          pathTemplate: '/api/health',
          brief: 'persona differential',
        },
      ],
    })
    const { rt, counters } = fakeRuntime({ llm: port, proveConfirms: true, templates: HEALTH_ONLY })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(res.confirmedCount >= noLlm.confirmedCount, 'agentic dominates --no-llm')
    assert.equal(
      counters['coding_swarm_high_coord.projected_leads'],
      undefined,
      'settled op never projected',
    )
    assert.equal(res.confirmedByOracle.bola, 1)
    const kickoff = captured.find(c => c.req.reasoningEffort === 'high')!.messages[1]!.content!
    assert.match(kickoff, /rcpt-floor-1/, 'coordinator sees the floor receipt')
    assert.ok(
      kickoff.includes('"personas":["alice","bob"]'),
      'floor personas survive on the verdict',
    )
    assert.ok(
      kickoff.includes(
        'deterministic floor: 1 parameter-free GET op(s) probed across personas, 1 kernel differential(s), 1 confirmed',
      ),
      'coordinator sees the floor coverage summary (opsProbed / proveCalls)',
    )
    // The live batch and the closing re-emission both skip the floor-settled operation.
    assert.equal(counters['coding_swarm_high_coord.lead_skipped_already_confirmed'], 2)
    const brief = captured.find(c => c.req.reasoningEffort === 'medium')!.messages[1]!.content!
    assert.match(brief, /rcpt-floor-1/, 'workers see the floor receipt')
    const leadOps = captured
      .filter(c => c.req.reasoningEffort === 'medium')
      .map(
        c =>
          (
            JSON.parse(c.messages[1]!.content!.split('\n')[0]!.slice('LEAD '.length)) as {
              op: string
            }
          ).op,
      )
    assert.ok(
      leadOps.length > 0 && !leadOps.includes('GET /api/health'),
      'no worker re-proves the floor op',
    )
  })
  it('records every LeadPlanner turn (high effort, cached tokens, trailing tool acks) to rt.transcript', async () => {
    const { port, captured } = scriptedLlm()
    const { rt, turns } = fakeRuntime({ llm: port })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    const coordCalls = captured.filter(c => c.req.reasoningEffort === 'high').length
    const lead = turns.filter(t => t.sessionId.startsWith('high-coord-lead'))
    assert.equal(lead[0]?.role, 'system', 'coordinator system prompt recorded')
    const assistant = lead.filter(t => t.role === 'assistant')
    assert.equal(assistant.length, coordCalls, 'decomposition + escalation wake recorded')
    for (const t of assistant) {
      assert.equal(t.metadata?.reasoningEffort, 'high')
      assert.equal(t.metadata?.cachedInputTokens, CACHED_INPUT_TOKENS)
      assert.equal(typeof t.metadata?.inputTokens, 'number')
    }
    const toolAcks = lead.filter(t => t.role === 'tool').map(t => JSON.parse(t.content) as object)
    assert.equal(
      toolAcks.length,
      coordCalls,
      'emit_plan + refine_lead acks recorded (the two empty re-decompositions emit an empty plan)',
    )
    const worker = turns.filter(
      t => !t.sessionId.startsWith('high-coord-lead') && t.role === 'assistant',
    )
    assert.ok(worker.length > 0 && worker.every(t => t.metadata?.reasoningEffort === 'medium'))
  })

  it('re-decomposes uncovered leads when the queue drains with budget left; stops on two empty passes', async () => {
    const { port, captured } = routedLlm({
      coordinator: async user => {
        const t = taskOf(user)
        if (t.task === 'initial_decomposition') {
          return reply([tc('emit_plan', { leads: [planLead('/api/docs/{id}')] })])
        }
        if (t.pass === 1) {
          return reply([
            tc('emit_plan', { leads: [planLead('/api/docs/{id}'), planLead('/api/items/{id}')] }),
          ])
        }
        if (t.pass === 2) return reply([tc('emit_plan', { leads: [planLead('/api/items/{id}')] })])
        return reply([tc('emit_plan', { leads: [] })])
      },
      worker: async () => reply([tc('finish', { note: 'no differential observed' })]),
    })
    const { rt, counters } = fakeRuntime({ llm: port, templates: VAULT_TEMPLATES })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(res.spendUsd < 5, 'stopped by the empty-plan streak, not the budget')
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
    // Host-projected template leads run first (object-scoped docs ahead of the bare health collection read, per
    // `prioritizeSurface`); the planner's items lead lands in the replan pass.
    assert.deepEqual(workerOps(captured), [
      'GET /api/docs/{id}',
      'GET /api/health',
      'GET /api/items/{id}',
    ])
    assert.equal(counters['coding_swarm_high_coord.projected_leads'], 2)
    assert.equal(counters['coding_swarm_high_coord.coordinator.replan_passes'], 3)
    // Each pass re-emitting only explored leads is its closing (empty) batch.
    assert.equal(counters['coding_swarm_high_coord.lead_skipped_already_explored'], 5)
    const coord = captured.filter(c => c.req.reasoningEffort === 'high')
    assert.equal(
      coord.length,
      6,
      'decomposition (batch + close) + replan (batch + close) + two empty replans',
    )
    const pass1 = lastUser(coord[2]!.messages)
    assert.equal(taskOf(pass1).task, 'redecomposition')
    const uncovered = pass1.split('UNCOVERED WIRE TEMPLATES:')[1]!.split('EXPLORED LEADS:')
    assert.doesNotMatch(uncovered[0]!, /\/api\//, 'every template already had a (projected) lead')
    assert.match(
      uncovered[1]!,
      /"lead":"lead-2","oracle":"bola","op":"GET \/api\/health".*"status":"abandoned"/,
    )
    for (let i = 1; i < coord.length; i += 1) {
      const prev = coord[i - 1]!.messages
      assert.deepEqual(
        coord[i]!.messages.slice(0, prev.length),
        prev,
        'coordinator KV prefix preserved',
      )
    }
  })

  it('empty planner passes rotate to unvisited live surface (distinct Server Actions, mid-run growth) before exhausting', async () => {
    const actionA = { method: 'POST', pathTemplate: '/settings', opId: 'next-action:aa11' }
    const actionB = { method: 'POST', pathTemplate: '/settings', opId: 'next-action:bb22' }
    const late = { method: 'GET', pathTemplate: '/api/late/{id}' }
    // A worker-side discovery grows the vault once replan 1 starts: a run-start snapshot never sees it.
    const vaultTemplates: RuntimeWireTemplate[] = [actionA, actionB]
    const { port, captured } = routedLlm({
      // The planner never posts: every pass (decomposition + every replan) is an empty emit_plan.
      coordinator: async user => {
        if (taskOf(user).task === 'redecomposition' && !vaultTemplates.includes(late))
          vaultTemplates.push(late)
        return reply([tc('emit_plan', { leads: [] })])
      },
      worker: async () => reply([tc('finish', { note: 'no differential observed' })]),
    })
    const { rt, counters } = fakeRuntime({ llm: port, templates: vaultTemplates })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(res.spendUsd < 5, 'still a planner stop, not the budget')
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
    // Both Server Actions on one URL are distinct operations, and the late template was projected before exhaustion.
    assert.deepEqual(workerOps(captured).sort(), ['GET /api/late/{id}', 'POST /settings'])
    assert.equal(counters['coding_swarm_high_coord.projected_leads'], 3)
    assert.equal(
      counters['coding_swarm_high_coord.worker_sessions'],
      3,
      'one session per Server Action + late op',
    )
    // Decomposition + replan 1 are empty (the old run-start snapshot stopped here with the late op unvisited); the
    // late op projected during replan 1 resets the streak, so exhaustion needs replan 2 empty over the live surface.
    assert.equal(counters['coding_swarm_high_coord.planning_passes'], 3)
    assert.equal(counters['coding_swarm_high_coord.planning_passes_empty'], 3)
    assert.equal(counters['coding_swarm_high_coord.coordinator.replan_passes'], 2)
    const lastReplan = captured.filter(c => c.req.reasoningEffort === 'high').at(-1)!
    const uncovered = lastUser(lastReplan.messages)
      .split('UNCOVERED WIRE TEMPLATES:')[1]!
      .split('EXPLORED LEADS:')[0]!
    assert.doesNotMatch(
      uncovered,
      /\/settings|\/api\/late/,
      'exhausted only once every live operation had a lead',
    )
  })

  it('one model route triage call ranks families before projection; a failed call keeps structural order', async () => {
    const run = async (triage: () => Promise<RuntimeLlmResponse>) => {
      const { port, captured } = routedLlm({
        coordinator: async () => reply([tc('emit_plan', { leads: [] })]),
        worker: async () => reply([tc('finish', { note: 'no differential observed' })]),
      })
      let triageCalls = 0
      const routed: RuntimeLlmPort = {
        ...port,
        async complete(req) {
          if (req.messages[0]?.content !== ROUTE_TRIAGE_SYSTEM_PROMPT) return port.complete(req)
          triageCalls += 1
          assert.equal(req.tools, undefined, 'triage is tool-less')
          assert.ok(
            captured.every(c => c.req.reasoningEffort !== 'medium'),
            'triage precedes every worker',
          )
          return triage()
        },
      }
      const { rt, counters } = fakeRuntime({ llm: routed, templates: VAULT_TEMPLATES })
      await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
      assert.equal(triageCalls, 1)
      return { counters, ops: workerOps(captured) }
    }
    const ranked = await run(async () =>
      reply([], 100, JSON.stringify({ rankedFamilies: ['/api/health', '/api/docs'] })),
    )
    const c = (name: string) => ranked.counters[`coding_swarm_high_coord.route_triage.${name}`]
    assert.equal(c('applied'), 1)
    assert.equal(c('families_ranked'), 2)
    assert.equal(c('families_total'), 2)
    // The model rank overrides the structural order (object-scoped docs ahead of the bare health read).
    assert.deepEqual(ranked.ops, ['GET /api/health', 'GET /api/docs/{id}'])

    const failed = await run(async () => {
      throw new Error('upstream unavailable')
    })
    assert.equal(failed.counters['coding_swarm_high_coord.route_triage.fallback.llm_error'], 1)
    assert.equal(failed.counters['coding_swarm_high_coord.route_triage.applied'], undefined)
    assert.deepEqual(failed.ops, ['GET /api/docs/{id}', 'GET /api/health'])
  })

  it('keeps streaming fresh live batches until the USD budget stops the run', async () => {
    let fresh = 0
    const { port, captured } = routedLlm({
      coordinator: async () => {
        fresh += 1
        return reply([tc('emit_plan', { leads: [planLead(`/api/p${fresh}/{id}`)] })])
      },
      worker: async () => reply([tc('finish', { note: 'no differential observed' })]),
    })
    const { rt, counters } = fakeRuntime({ llm: port })
    const budgetUsd = 0.03
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd })
    assert.ok(res.spendUsd >= budgetUsd, 'ran until the operator budget was spent')
    assert.equal(stopReasonFromCounters(counters), 'budget')
    // A planner that never runs dry keeps one decomposition pass open; every batch is dispatched while it runs.
    assert.ok((counters['coding_swarm_high_coord.coordinator.plan_batches'] ?? 0) >= 5)
    assert.equal(counters['coding_swarm_high_coord.coordinator.replan_passes'], undefined)
    assert.ok(workerOps(captured).length >= 5, 'every live batch was executed')
  })

  it('nudges a prose-only planner turn into emit_plan, then spawns execution workers', async () => {
    const { port, captured } = routedLlm({
      coordinator: async (user, msgs) => {
        const t = taskOf(user)
        if (t.task === 'initial_decomposition' && !msgs.some(m => m.role === 'tool')) {
          return reply([
            tc('read_repo_slice', { path: 'src/routes.ts', startLine: 1, endLine: 20 }),
          ])
        }
        if (t.task === 'initial_decomposition') {
          return reply([], 100, 'Emitting the fresh batch of differential leads.')
        }
        if (t.task === 'emit_plan_required') {
          return reply([tc('emit_plan', { leads: [planLead('/api/docs/{id}')] })])
        }
        return reply([tc('emit_plan', { leads: [] })])
      },
      worker: async () => reply([tc('finish', { note: 'no differential observed' })]),
    })
    const repo = { rootDir: '/repo', readSlice: async () => 'router.get("/api/docs/:id", h)' }
    const { rt, counters } = fakeRuntime({ llm: port, repo })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(counters['coding_swarm_high_coord.coordinator.prose_only_nudges'], 1)
    assert.equal(counters['coding_swarm_high_coord.coordinator.prose_only_exits'], undefined)
    assert.deepEqual(workerOps(captured), ['GET /api/docs/{id}'], 'execution worker ran the lead')
    const coord = captured.filter(c => c.req.reasoningEffort === 'high')
    const nudge = coord[2]!.messages
    assert.equal(nudge.at(-2)?.role, 'assistant', 'prose turn kept (append-only)')
    assert.equal(taskOf(lastUser(nudge)).task, 'emit_plan_required')
    assert.deepEqual(
      nudge.slice(0, coord[1]!.messages.length),
      coord[1]!.messages,
      'KV prefix kept',
    )
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
  })

  it('a planner that stays prose-only after the nudge ends each pass cleanly (no spin)', async () => {
    const { port, captured } = routedLlm({
      coordinator: async () => reply([], 100, 'Nothing to add.'),
      worker: async () => reply([tc('finish', { note: 'unreachable' })]),
    })
    const { rt, counters } = fakeRuntime({ llm: port })
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.ok(res.spendUsd < 5)
    assert.equal(workerOps(captured).length, 0)
    // decomposition + one replan, each: prose -> nudge -> prose.
    assert.equal(captured.filter(c => c.req.reasoningEffort === 'high').length, 4)
    assert.equal(counters['coding_swarm_high_coord.coordinator.prose_only_nudges'], 2)
    assert.equal(counters['coding_swarm_high_coord.coordinator.prose_only_exits'], 2)
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
  })

  it('always attests a concrete engine stop reason (never unreported), including on errors', async () => {
    const noLlm = fakeRuntime({ llm: null })
    await codingSwarmHighCoordEngine.run(noLlm.rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(stopReasonFromCounters(noLlm.counters), 'floor_complete')

    const turns = fakeRuntime({ llm: scriptedLlm().port })
    await codingSwarmHighCoordEngine.run(turns.rt, { target: TARGET, budgetUsd: 5, maxTurns: 1 })
    assert.equal(stopReasonFromCounters(turns.counters), 'max_turns')

    const failing: RuntimeLlmPort = {
      ...scriptedLlm().port,
      complete: async () => {
        throw new Error('provider rejected request')
      },
    }
    const broken = fakeRuntime({ llm: failing })
    await assert.rejects(
      codingSwarmHighCoordEngine.run(broken.rt, { target: TARGET, budgetUsd: 5 }),
    )
    assert.equal(stopReasonFromCounters(broken.counters), 'engine_error')
    for (const c of [noLlm, turns, broken]) {
      assert.notEqual(stopReasonFromCounters(c.counters), UNREPORTED_STOP_REASON)
    }
  })

  it('idle workers keep claiming queued leads while other leads wait on the serialized coordinator', async () => {
    const { initialConcurrency: concurrency } = resolveRunWorkerConcurrency({
      budgetUsd: 5,
      approvedHosts: 1,
      mountedRepos: 0,
    })
    const lastPath = `/api/r${concurrency}/{id}`
    let releaseLast!: () => void
    const lastClaimed = new Promise<void>(resolve => (releaseLast = resolve))
    const { port } = routedLlm({
      coordinator: async user => {
        const t = taskOf(user)
        if (t.task === 'initial_decomposition') {
          const leads = Array.from({ length: concurrency + 1 }, (_, i) =>
            planLead(`/api/r${i}/{id}`),
          )
          return reply([tc('emit_plan', { leads })])
        }
        if (t.task !== 'escalation') return reply([])
        // A blocking diagnosis: before the fix every worker slot waited here and the last lead was never claimed.
        let timer: NodeJS.Timeout | undefined
        const stalled = new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error('last lead never claimed while escalating')),
            3000,
          )
        })
        await Promise.race([lastClaimed, stalled]).finally(() => clearTimeout(timer))
        return reply([tc('refine_lead', { action: 'abandon', diagnosis: 'premise unavailable' })])
      },
      worker: async op => {
        if (op === `GET ${lastPath}`) {
          releaseLast()
          return reply([tc('finish', { note: 'no differential observed' })])
        }
        return reply([tc('escalate', { note: 'persona pair cannot bind the premise' })])
      },
    })
    const { rt, counters } = fakeRuntime({ llm: port })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    assert.equal(counters['coding_swarm_high_coord.escalations_dispatched_async'], concurrency)
    assert.equal(counters['coding_swarm_high_coord.escalations'], concurrency)
    assert.equal(counters['coding_swarm_high_coord.lead_abandoned_by_coordinator'], concurrency)
  })

  it('default pool drains leads with >= 6 concurrent workers; KOVO_WORKER_CONCURRENCY scales it', async () => {
    const scaled = resolveRunWorkerConcurrency({ budgetUsd: 2, approvedHosts: 1, mountedRepos: 0 })
    assert.ok(
      scaled.initialConcurrency >= 6,
      'an unbounded-window $2 cell launches at least 6 workers',
    )
    const leadCount = 12
    for (const workers of [undefined, 8]) {
      let inflight = 0
      let maxInflight = 0
      const { port, captured } = routedLlm({
        coordinator: async user =>
          taskOf(user).task === 'initial_decomposition'
            ? reply([
                tc('emit_plan', {
                  leads: Array.from({ length: leadCount }, (_, i) => planLead(`/api/c${i}/{id}`)),
                }),
              ])
            : reply([]),
        worker: async () => {
          inflight += 1
          maxInflight = Math.max(maxInflight, inflight)
          await new Promise(r => setTimeout(r, 10))
          inflight -= 1
          return reply([tc('finish', { note: 'no differential observed' })])
        },
      })
      const { rt, counters } = fakeRuntime({ llm: port })
      const saved = process.env.KOVO_WORKER_CONCURRENCY
      if (workers === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
      else process.env.KOVO_WORKER_CONCURRENCY = String(workers)
      try {
        await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 2 })
      } finally {
        if (saved === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
        else process.env.KOVO_WORKER_CONCURRENCY = saved
      }
      const expected = workers ?? scaled.initialConcurrency
      assert.equal(counters['coding_swarm_high_coord.concurrency.initial'], expected)
      assert.equal(
        counters['coding_swarm_high_coord.concurrency.ramped'],
        undefined,
        'no spend signal => no ramp',
      )
      assert.equal(maxInflight, expected, 'every worker slot claims a lead at once')
      // Each lead is claimed by exactly one worker session (no duplicate claims across concurrent workers).
      const sessions = captured.filter(c => c.req.reasoningEffort === 'medium')
      const ops = workerOps(captured)
      assert.equal(ops.length, leadCount)
      assert.equal(sessions.length, leadCount)
    }
  })

  it('adaptive lanes: cheap live burn ramps the wave width on settled leads and every lead drains once', async () => {
    mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
    const saved = process.env.KOVO_WORKER_CONCURRENCY
    delete process.env.KOVO_WORKER_CONCURRENCY
    try {
      const leadCount = 12
      let inflight = 0
      let maxInflight = 0
      const { port, captured } = routedLlm({
        coordinator: async user =>
          taskOf(user).task === 'initial_decomposition'
            ? reply([
                tc('emit_plan', {
                  leads: Array.from({ length: leadCount }, (_, i) => planLead(`/api/d${i}/{id}`)),
                }),
              ])
            : reply([]),
        worker: async () => {
          inflight += 1
          maxInflight = Math.max(maxInflight, inflight)
          mock.timers.tick(6_000)
          await new Promise(r => setTimeout(r, 5))
          inflight -= 1
          return reply([tc('finish', { note: 'no differential observed' })])
        },
      })
      const { rt, counters } = fakeRuntime({ llm: port })
      // $2 / 250s: the window sizes 3 initial lanes under the 6-slot ceiling.
      await codingSwarmHighCoordEngine.run(rt, {
        target: TARGET,
        budgetUsd: 2,
        deadlineMs: Date.now() + 250_000,
      })
      assert.equal(counters['coding_swarm_high_coord.concurrency.initial'], 3)
      assert.equal(counters['coding_swarm_high_coord.concurrency.max'], 6)
      assert.ok(
        (counters['coding_swarm_high_coord.concurrency.ramped'] ?? 0) >= 1,
        'spare runway ramped',
      )
      assert.ok(maxInflight > 3, 'ramped lanes ran concurrently above the initial width')
      assert.ok(maxInflight <= 6)
      const sessions = captured.filter(c => c.req.reasoningEffort === 'medium')
      assert.equal(workerOps(captured).length, leadCount)
      assert.equal(sessions.length, leadCount, 'each lead claimed by exactly one session')
    } finally {
      if (saved === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
      else process.env.KOVO_WORKER_CONCURRENCY = saved
      mock.timers.reset()
    }
  })

  it('starts workers on host-projected leads while the planner reads, and picks up live emit_plan batches', async () => {
    const events: string[] = []
    let projectedHttp = false
    let liveProof = false
    let decompositionTurn = 0
    const { port, captured } = routedLlm({
      coordinator: async user => {
        if (taskOf(user).task !== 'initial_decomposition')
          return reply([tc('emit_plan', { leads: [] })])
        decompositionTurn += 1
        events.push(`plan:${decompositionTurn}`)
        const read = tc('read_repo_slice', { path: 'src/routes.ts', startLine: 1, endLine: 20 })
        switch (decompositionTurn) {
          case 1:
            return reply([read])
          case 2:
            // Blocking decompose(): no worker could ever send before the planner's first emit_plan -> timeout.
            await until('a host-projected worker HTTP send', () => projectedHttp)
            return reply([read])
          case 3:
            return reply([tc('emit_plan', { leads: [planLead('/api/a/{id}')] })])
          case 4:
            // The first live batch is executed (kernel proof run) while the decomposition pass is still open.
            await until('a proof run on the live batch', () => liveProof)
            return reply([read])
          case 5:
            return reply([tc('emit_plan', { leads: [planLead('/api/b/{id}')] })])
          default:
            return reply([tc('emit_plan', { leads: [] })])
        }
      },
      worker: async (op, msgs) => {
        const turn = toolTurns(msgs)
        events.push(`work:${op}:${turn}`)
        if (op === 'GET /api/a/{id}' || op === 'GET /api/b/{id}') {
          if (turn > 0) {
            liveProof = true
            return reply([tc('finish', { note: 'kernel rejected the differential' })])
          }
          return reply([
            tc('run_proof_script', {
              oracle: 'tenancy_canary',
              script: 'r1',
              args: { victim: 'alice' },
            }),
          ])
        }
        if (turn > 0) {
          projectedHttp = true
          return reply([tc('finish', { note: 'no differential observed' })])
        }
        const path = op.slice('GET '.length).replace('{id}', '1')
        return reply([tc('http_request', { persona: 'alice', method: 'GET', path })])
      },
    })
    const repo = { rootDir: '/repo', readSlice: async () => 'router.get("/api/a/:id", h)' }
    const { rt, counters, sent, scripts } = fakeRuntime({
      llm: port,
      repo,
      templates: VAULT_TEMPLATES,
    })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })

    assert.equal(counters['coding_swarm_high_coord.projected_leads'], 2)
    assert.ok(
      sent.some(r => r.path === '/api/docs/1'),
      'projected worker sent HTTP during planning',
    )
    assert.ok(
      scripts.some(sc => sc.oracle === 'tenancy_canary'),
      'live batch reached the kernel',
    )
    const at = (e: string): number => events.indexOf(e)
    assert.ok(
      at('work:GET /api/docs/{id}:0') < at('plan:3'),
      'workers ran before the first emit_plan',
    )
    assert.ok(
      at('work:GET /api/a/{id}:0') < at('plan:5'),
      'live batch ran before decomposition ended',
    )
    assert.ok(at('work:GET /api/b/{id}:0') > at('plan:5'), 'second live batch dispatched too')
    // Decomposition: two live batches + its closing empty batch; then two empty re-decomposition passes.
    assert.equal(counters['coding_swarm_high_coord.coordinator.plan_batches'], 5)
    assert.equal(counters['coding_swarm_high_coord.leads_planned'], 2)
    assert.ok((counters['coding_swarm_high_coord.worker_waves'] ?? 0) >= 2)
    assert.deepEqual(workerOps(captured).sort(), [
      'GET /api/a/{id}',
      'GET /api/b/{id}',
      'GET /api/docs/{id}',
      'GET /api/health',
    ])
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
    const coord = captured.filter(c => c.req.reasoningEffort === 'high')
    for (let i = 1; i < coord.length; i += 1) {
      const prev = coord[i - 1]!.messages
      assert.deepEqual(
        coord[i]!.messages.slice(0, prev.length),
        prev,
        'coordinator KV prefix preserved',
      )
    }
  })

  it('diagnoses a worker escalation between decomposition turns, then resumes the planning pass', async () => {
    let counters: Record<string, number> = {}
    let decompositionTurn = 0
    const { port, captured } = routedLlm({
      coordinator: async user => {
        const t = taskOf(user)
        if (t.task === 'escalation') {
          return reply([
            tc('refine_lead', {
              leadId: 'lead-1',
              action: 'abandon',
              diagnosis: 'premise unavailable',
            }),
          ])
        }
        if (t.task !== 'initial_decomposition') return reply([tc('emit_plan', { leads: [] })])
        decompositionTurn += 1
        if (decompositionTurn === 1)
          return reply([tc('emit_plan', { leads: [planLead('/api/a/{id}')] })])
        // Still reading: the worker's escalation is already queued behind this turn, ahead of the next one.
        await until(
          'the worker escalation',
          () => (counters['coding_swarm_high_coord.escalations_dispatched_async'] ?? 0) > 0,
        )
        return reply([tc('read_repo_slice', { path: 'src/routes.ts', startLine: 1, endLine: 20 })])
      },
      worker: async () => reply([tc('escalate', { note: 'persona pair cannot bind the premise' })]),
    })
    const repo = { rootDir: '/repo', readSlice: async () => 'router.get("/api/a/:id", h)' }
    const fake = fakeRuntime({ llm: port, repo })
    counters = fake.counters
    await codingSwarmHighCoordEngine.run(fake.rt, { target: TARGET, budgetUsd: 5 })
    const tasks = captured
      .filter(c => c.req.reasoningEffort === 'high')
      .map(c => taskOf(lastUser(c.messages)).task)
    assert.deepEqual(tasks, [
      'initial_decomposition',
      'initial_decomposition',
      'escalation',
      'resume_planning',
      'redecomposition',
      'redecomposition',
    ])
    assert.equal(counters['coding_swarm_high_coord.lead_abandoned_by_coordinator'], 1)
    assert.equal(stopReasonFromCounters(counters), 'planner_exhausted')
  })

  it('imports nothing from src/server/app/ (promotable into src/server/engine/)', () => {
    const dir = fileURLToPath(
      new URL('../src/server/experiments/coding-swarm-high-coord/', import.meta.url),
    )
    const roots = readdirSync(dir)
      .filter(f => f.endsWith('.ts'))
      .map(f => join(dir, f))
    assert.ok(roots.length >= 5)
    // Structural module graph (TypeScript AST over the directory's own modules), not source-text probes.
    const program = ts.createProgram(roots, { noResolve: true, allowImportingTsExtensions: true })
    let seen = 0
    for (const file of roots) {
      const sf = program.getSourceFile(file)
      assert.ok(sf, `${file} parsed`)
      for (const stmt of sf.statements) {
        const spec =
          (ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) &&
          stmt.moduleSpecifier &&
          ts.isStringLiteral(stmt.moduleSpecifier)
            ? stmt.moduleSpecifier.text
            : null
        if (spec === null) continue
        seen += 1
        const target = relative(srcServerDir, resolve(dir, spec)).split(sep)
        assert.notEqual(target[0], 'app', `${relative(dir, file)} imports app/: ${spec}`)
      }
    }
    assert.ok(seen > 0, 'import scan matched module specifiers')
  })

  it('coordinator and workers share the static proof-script API preamble; scripts are the primary tool', async () => {
    const { port, captured } = scriptedLlm()
    const { rt } = fakeRuntime({ llm: port })
    await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    const systems = new Set(captured.map(c => c.messages[0]!.content!))
    assert.equal(systems.size, 2, 'one byte-stable prompt per tier (coordinator, worker)')
    for (const system of systems) assert.ok(system.includes(CODING_SWARM_PROOF_API_PREAMBLE))
    const worker = captured.find(c => c.req.reasoningEffort === 'medium')!
    const names = (worker.req.tools ?? []).map(t => t.function.name)
    assert.ok(names.indexOf('run_proof_script') >= 0)
    assert.ok(names.indexOf('run_proof_script') < names.indexOf('prove'), names.join(','))
  })

  it('redirects a script-settled oracle sent to prove and forwards the dialect mode', async () => {
    const port: RuntimeLlmPort = {
      model: 'mock/flash',
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req) {
        if (req.reasoningEffort === 'high') {
          if (!lastUser(req.messages).includes('initial_decomposition')) return reply([])
          const lead = {
            oracle: 'tenancy_canary',
            method: 'GET',
            pathTemplate: '/api/docs/{id}',
            brief: 'b',
          }
          return reply([tc('emit_plan', { facts: [], leads: [lead] })])
        }
        const turn = toolTurns(req.messages)
        if (turn === 0) {
          return reply([
            tc('prove', { oracle: 'tenancy_canary', hypothesis: 'h', evidenceRefs: ['ex-1'] }),
          ])
        }
        if (turn === 1) {
          const args = { victim: 'bob' }
          return reply([
            tc('run_proof_script', { oracle: 'tenancy_canary', mode: 'read', script: 's', args }),
          ])
        }
        return reply([tc('finish', { note: 'done' })])
      },
    }
    const { rt, counters, scripts } = fakeRuntime({ llm: port })
    const prove = rt.kernel.prove
    rt.kernel.prove = async input =>
      input.oracle === 'tenancy_canary'
        ? { confirmed: false, oracle: input.oracle, reasonCode: 'oracle_not_routable' }
        : prove(input)
    const captured: RuntimeLlmMessage[][] = []
    const complete = port.complete.bind(port)
    port.complete = async req => {
      captured.push(req.messages.map(m => ({ ...m })))
      return complete(req)
    }
    const res = await codingSwarmHighCoordEngine.run(rt, { target: TARGET, budgetUsd: 5 })
    const proveOut = captured
      .flat()
      .filter(m => m.role === 'tool' && m.content?.includes('oracle_not_routable'))
      .map(m => JSON.parse(m.content!) as { hint?: string })
    assert.ok(proveOut.length > 0)
    const hint = proveOut[0]!.hint ?? ''
    assert.ok(hint.includes('run_proof_script({"oracle":"tenancy_canary"'), hint)
    assert.equal(counters['coding_swarm_high_coord.prove.script_oracle_redirect'], 1)
    assert.equal(scripts[0]?.mode, 'read')
    assert.equal(res.confirmedCount, 1)
    assert.equal(res.nonAuthzConfirmedCount, 0, 'tenancy_canary is AuthZ')
    assert.equal(isSwarmNonAuthzOracle('bola'), false)
  })
})
