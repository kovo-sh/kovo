/**
 * Seam bridge ADTs + canonical LLM counter forwarding (< 5s, real loopback HTTP providers, no Docker / live LLM):
 *   - `createV9TurnDriver` -> `createSeamLlmPort` -> `buildCodingSwarmRuntimeFromSeam`: every canonical `LLM_COUNTERS`
 *     key (`llm.calls`, tokens, cached tokens, HTTP 429, failovers, retries, refusals, empty responses) and `llm.finish.*`
 *     reach the bridge snapshot, on served turns AND on thrown (pool-exhausted) turns;
 *   - the transcript path no longer double-meters `llm.cached_input_tokens` (one authoritative path: the LLM port);
 *   - `RunWorkspacePort` (`docker_pool` | `unavailable`) and `RunLlmBinding` (`disabled_no_llm`) fail closed on an
 *     out-of-contract variant via `assertNever`, and an unavailable workspace binds nothing.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import {
  assertNever,
  resolveRunWorkspacePort,
  runWorkspaceCounter,
  type RunLlmBinding,
  type RunWorkspacePort,
} from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import {
  bindSeamWorkspace,
  disposeSeamWorkspace,
  seamWorkspaceFields,
  type SeamBridgeState,
  type SeamWorkspaceBinding,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { V9Option7ExecutionSeam, V9SeamLlm } from '../src/server/engine/index.ts'
import { createV9TurnDriver, readTurnLlmCounters } from '../src/server/engine/live-turn-driver.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-seam-llm-counters-'))
const dirs: string[] = [dataDir]
// Loopback plaintext providers are a local-lab model endpoint (the egress gate refuses them otherwise).
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
const servers: Server[] = []
after(async () => {
  for (const s of servers) {
    s.closeAllConnections?.()
    await new Promise<void>(resolve => s.close(() => resolve()))
  }
  env[Symbol.dispose]()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const TARGET = 'http://app.test'

type Reply =
  | { readonly status: number; readonly headers?: Record<string, string> }
  | { readonly sse: string }

/** A Responses-API SSE stream (`response.completed` carries usage; `text === ''` = an empty completion). */
function completedSse(text: string): string {
  const content = text ? [{ type: 'output_text', text }] : []
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } },
    ...(text
      ? [
          {
            type: 'response.output_item.added',
            output_index: 0,
            item: { type: 'message', id: 'msg_1', role: 'assistant', content: [] },
          },
          { type: 'response.output_text.delta', output_index: 0, delta: text },
        ]
      : []),
    {
      type: 'response.completed',
      response: {
        id: 'resp_1',
        status: 'completed',
        output: text ? [{ type: 'message', id: 'msg_1', role: 'assistant', content }] : [],
        usage: {
          input_tokens: 1000,
          input_tokens_details: { cached_tokens: 900 },
          output_tokens: 10,
        },
      },
    },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

/** A Responses-API SSE stream over a terminal `response` shape (status / output / incomplete details). */
function signalSse(
  response: Record<string, unknown>,
  frames: readonly Record<string, unknown>[],
): string {
  const usage = { input_tokens: 5, output_tokens: 1 }
  const events = [
    { type: 'response.created', response: { id: 'r', status: 'in_progress' } },
    ...frames,
    { type: 'response.completed', response: { id: 'r', usage, ...response } },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

/** A loopback provider answering requests from `replies` in order (the last reply repeats). */
async function provider(replies: readonly Reply[]): Promise<string> {
  let i = 0
  const server = createServer((req, res) => {
    req.resume()
    const reply = replies[Math.min(i++, replies.length - 1)]!
    if ('status' in reply) {
      res.writeHead(reply.status, { 'content-type': 'application/json', ...reply.headers })
      res.end(JSON.stringify({ error: { message: `upstream ${reply.status}` } }))
      return
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' })
    res.end(reply.sse)
  })
  servers.push(server)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
}

function profile(id: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

/** The production seam LLM binding: a real `createV9TurnDriver` over `pool`. */
function seamLlm(pool: readonly ResolvedModelProfile[]): V9SeamLlm {
  const turnDriver = createV9TurnDriver({
    storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
    signal: new AbortController().signal,
    run: {
      id: `run-${randomUUID()}`,
      projectId: 'p',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: testRunHorizon(Date.now() + 30_000),
    turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { turnDriver, model: 'seam-model', contextWindow: 128_000 }
}

/** The minimal live seam the bridge binds (no worker shell pool, no browser, durable transcript in a temp dir). */
function bridgeSeam(v9Llm: V9SeamLlm | null): V9Option7ExecutionSeam {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-seam-llm-bridge-'))
  dirs.push(dir)
  const seam = {
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
    v9Llm,
    browser: null,
    allowedOrigins: [TARGET],
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      factLog: { size: 0, orderedExchanges: () => [], getExchange: () => undefined },
    },
    transcript: { directory: dir, sessionId: 'session-1' },
  }
  return seam as unknown as V9Option7ExecutionSeam
}

const ask = { messages: [{ role: 'user' as const, content: 'go' }], tools: [] }

describe('canonical LLM counters: live turn driver -> seam LLM port -> seam bridge', () => {
  it('a served turn after a 429 failover lands every usage / back-pressure / finish counter', async () => {
    const throttled = profile('a', await provider([{ status: 429 }]), 1)
    const healthy = profile('b', await provider([{ sse: completedSse('probing') }]), 2)
    const bridge = buildCodingSwarmRuntimeFromSeam(bridgeSeam(seamLlm([throttled, healthy])), {
      id: 'run-served',
    })
    const res = await bridge.runtime.llm!.complete(ask)
    assert.equal(res.text, 'probing')
    const { counters } = await bridge.close()
    assert.equal(counters[LLM_COUNTERS.calls], 1)
    assert.equal(counters[LLM_COUNTERS.inputTokens], 1000)
    assert.equal(counters[LLM_COUNTERS.cachedInputTokens], 900)
    assert.equal(counters[LLM_COUNTERS.outputTokens], 10)
    assert.equal(counters[LLM_COUNTERS.http429], 1)
    assert.equal(counters[LLM_COUNTERS.profileFailovers], 1)
    assert.equal(counters[LLM_FINISH_COUNTERS.stop], 1)
    assert.equal(counters['seam.workspace.unavailable.no_worker_shell_pool'], 1)
  })

  it('response signals (empty / refusal / length) reach the sink under the shared classifier keys', async () => {
    const message = (content: Record<string, unknown>[]) => [
      { type: 'message', id: 'm', role: 'assistant', content },
    ]
    const added = {
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'message', id: 'm', role: 'assistant', content: [] },
    }
    const refusal = signalSse(
      { status: 'completed', output: message([{ type: 'refusal', refusal: 'no' }]) },
      [added, { type: 'response.refusal.delta', output_index: 0, delta: 'no' }],
    )
    const length = signalSse(
      {
        status: 'incomplete',
        incomplete_details: { reason: 'max_output_tokens' },
        output: message([{ type: 'output_text', text: 'x' }]),
      },
      [added, { type: 'response.output_text.delta', output_index: 0, delta: 'x' }],
    )
    const cases: readonly (readonly [string, string, Readonly<Record<string, number>>])[] = [
      [
        'empty',
        completedSse(''),
        { [LLM_COUNTERS.emptyResponses]: 1, [LLM_FINISH_COUNTERS.stop]: 1 },
      ],
      ['refusal', refusal, { [LLM_COUNTERS.refusals]: 1, [LLM_FINISH_COUNTERS.stop]: 1 }],
      ['length', length, { [LLM_FINISH_COUNTERS.length]: 1 }],
    ]
    for (const [name, sse, expected] of cases) {
      const counters = new Map<string, number>()
      const port = createSeamLlmPort(
        seamLlm([profile(name, await provider([{ sse }]), 1)]),
        [TARGET],
        (key, delta) => void counters.set(key, (counters.get(key) ?? 0) + delta),
      )
      await port.complete(ask)
      assert.equal(counters.get(LLM_COUNTERS.calls), 1, name)
      for (const [key, n] of Object.entries(expected))
        assert.equal(counters.get(key), n, `${name}: ${key}`)
      const signalKeys = [
        LLM_COUNTERS.emptyResponses,
        LLM_COUNTERS.refusals,
        LLM_FINISH_COUNTERS.length,
      ]
      for (const key of signalKeys.filter(k => !(k in expected)))
        assert.equal(counters.get(key), undefined, `${name}: no ${key}`)
    }
  })

  it('a pool-exhausted (thrown) turn still forwards its retries and 429s through the error', async () => {
    const counters = new Map<string, number>()
    const sink = (name: string, delta: number): void =>
      void counters.set(name, (counters.get(name) ?? 0) + delta)
    // One profile: the driver re-sends a transient 429 to the SAME profile (a retry, never a failover) until a
    // non-transient 401 ends the horizon-bounded re-sends.
    const replies = [{ status: 429, headers: { 'retry-after': '1' } }, { status: 401 }]
    const solo = profile('s', await provider(replies), 1)
    const port = createSeamLlmPort(seamLlm([solo]), [TARGET], sink)
    const err = await port.complete(ask).then(
      () => assert.fail('a pool-exhausted turn must throw'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof ProviderFailureError)
    assert.equal(counters.get(LLM_COUNTERS.retries), 1)
    assert.ok(
      (counters.get(LLM_COUNTERS.retryWaitMs) ?? 0) > 0,
      'the honored Retry-After wait is metered',
    )
    assert.equal(counters.get(LLM_COUNTERS.http429), 1)
    assert.equal(counters.get(LLM_COUNTERS.profileFailovers), undefined)
    assert.equal(counters.get(LLM_COUNTERS.calls), undefined, 'no completed response')
    assert.deepEqual(readTurnLlmCounters(err), Object.fromEntries(counters))
  })

  it('transcript metadata no longer double-meters llm.cached_input_tokens', async () => {
    const bridge = buildCodingSwarmRuntimeFromSeam(bridgeSeam(null), { id: 'run-transcript' })
    assert.equal(bridge.runtime.llm, null)
    await bridge.runtime.transcript.recordTurn({
      sessionId: 'w1',
      turnIndex: 0,
      role: 'assistant',
      content: 'done',
      metadata: { cachedInputTokens: 42 },
    })
    const { counters } = await bridge.close()
    assert.equal(counters[LLM_COUNTERS.cachedInputTokens], undefined)
  })
})

describe('seam ADTs fail closed', () => {
  const state = (): SeamBridgeState & { readonly seen: Map<string, number> } => {
    const seen = new Map<string, number>()
    return {
      runId: 'run-adt',
      seam: {} as V9Option7ExecutionSeam,
      counters: seen,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void seen.set(name, (seen.get(name) ?? 0) + delta),
      seen,
    }
  }
  const observeNothing = { observeSandbox: () => ({}) }

  it('RunWorkspacePort: no worker shell pool is a named unavailable variant that binds nothing', async () => {
    const port = resolveRunWorkspacePort({ persistSwarmLead: () => {} })
    assert.deepEqual(port, { kind: 'unavailable', reason: 'no_worker_shell_pool' })
    const st = state()
    const binding = bindSeamWorkspace(st, port, () => undefined)
    assert.equal(st.seen.get('seam.workspace.unavailable.no_worker_shell_pool'), 1)
    assert.deepEqual(seamWorkspaceFields(binding, observeNothing), {})
    await disposeSeamWorkspace(binding)
  })

  it('RunWorkspacePort: a worker shell pool binds docker workspaces under the run scratch root', async () => {
    const pool = { acquire: async () => assert.fail('no lease before a command') }
    const port = resolveRunWorkspacePort({
      persistSwarmLead: () => {},
      workerShellPool: pool as never,
      runScratchDir: null,
    })
    assert.equal(port.kind, 'docker_pool')
    assert.equal(runWorkspaceCounter(port), 'seam.workspace.docker_pool')
    const binding = bindSeamWorkspace(state(), port, () => undefined)
    const fields = seamWorkspaceFields(binding, { observeSandbox: f => f })
    assert.equal(typeof fields.openWorkspace, 'function')
    assert.equal(typeof fields.sandbox?.execBash, 'function')
    await disposeSeamWorkspace(binding)
  })

  it('an out-of-contract workspace variant throws instead of falling through', async () => {
    const rogue = { kind: 'host_scratch' } as unknown as RunWorkspacePort
    assert.throws(() => runWorkspaceCounter(rogue), /unhandled RunWorkspacePort variant/)
    assert.throws(() => bindSeamWorkspace(state(), rogue, () => undefined), /RunWorkspacePort/)
    const rogueBinding = { kind: 'host_scratch' } as unknown as SeamWorkspaceBinding
    assert.throws(() => seamWorkspaceFields(rogueBinding, observeNothing), /SeamWorkspaceBinding/)
    await assert.rejects(disposeSeamWorkspace(rogueBinding), /SeamWorkspaceBinding/)
  })

  it('RunLlmBinding: disabled_no_llm is an explicit, exhaustively handled variant', () => {
    const describeBinding = (b: RunLlmBinding): string => {
      switch (b.kind) {
        case 'live':
          return 'live'
        case 'cassette':
          return `cassette.${b.mode}`
        case 'disabled_no_llm':
          return 'no_llm'
        default:
          return assertNever(b, 'RunLlmBinding')
      }
    }
    assert.equal(describeBinding({ kind: 'disabled_no_llm' }), 'no_llm')
    const rogue = { kind: 'implicit_null' } as unknown as RunLlmBinding
    assert.throws(() => describeBinding(rogue), /unhandled RunLlmBinding variant/)
  })
})
