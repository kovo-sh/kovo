/**
 * Root read boundary + live runway facts (< 5s, no network, no LLM):
 *   - a `finish_scan` paired with other tool calls in ONE Root turn is not applied until a later turn was served with
 *     their results (`RootOrchestrator.noteToolResult`); a spent budget still accepts at once (never a gate);
 *   - the `elapsed E/W` progress line re-reads the run deadline every turn (credited provider stalls move it);
 *   - `route_ledger=<discovered>d/<wire_sent>s` is on every full footer, `0d/0s` included.
 * The last describe block drives the REAL production engine with a scripted LLM at the provider boundary.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'

import type { KovoEngineConfig } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

const NOW = 1_000_000
const ORIGIN = 'http://127.0.0.1:9'
const FINISH = { disposition: 'inconclusive', summary: 'done' }

function harness(spendUsd = 0.1) {
  const counters: string[] = []
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: ORIGIN,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no spawn expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 1, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    surfaceTally: () => ledger.tally(),
    routeCoverage: () => ({ ...ledger.coverage(), anchoredDirs: [] }),
    spendUsd: () => spendUsd,
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 1, deadlineMs: NOW + 108_000, concurrencyTopology: {} },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const dispatch = (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  const note = (n: number) => {
    for (let i = 0; i < n; i += 1) root.noteToolResult()
  }
  return { root, ledger, counters, dispatch, note }
}

describe('finish_scan paired with unread same-turn tool results', () => {
  it('is not applied: one raw fact line, no disposition; the next served turn applies it', async () => {
    const { root, counters, dispatch, note } = harness()
    note(5)
    const held = await dispatch('finish_scan', FINISH)
    assert.ok(held.kind === 'output')
    assert.equal(
      held.text,
      '[host facts] finish_scan not applied: tool calls returned tool_results=5 ' +
        'that no earlier turn has read yet; a finish_scan in a later turn applies',
    )
    assert.equal(root.disposition, null)
    assert.ok(counters.includes('root.finish.held_same_turn_tool_results'))
    assert.ok(!counters.includes('root.finish.held_same_turn_delivery'), 'no wait delivery')

    root.acknowledgeDeliveries()
    assert.equal((await dispatch('finish_scan', FINISH)).kind, 'finished')
    assert.equal(root.disposition, 'inconclusive')
  })

  it('names both causes when a wait delivery is unread too', async () => {
    const { dispatch, note } = harness()
    note(2)
    await dispatch('wait_for_workers', {})
    const held = await dispatch('finish_scan', FINISH)
    assert.ok(held.kind === 'output')
    assert.match(
      held.text,
      /delivered reports=1 open_leads=0 and tool calls returned tool_results=2 /,
    )
  })

  it('a spent budget accepts at once with 5 unread results (never a hard gate)', async () => {
    const { dispatch, note } = harness(1)
    note(5)
    assert.equal((await dispatch('finish_scan', FINISH)).kind, 'finished')
  })
})

describe('route_ledger footer fact', () => {
  it('shows an empty ledger as 0d/0s and counts discovered operations live', () => {
    const { root, ledger } = harness()
    assert.match(root.hostFacts(), / route_ledger=0d\/0s /, 'an unknown surface is shown')
    ledger.seedDeclaredRoutes([
      { method: 'GET', pathTemplate: '/api/a/{id}' },
      { method: 'POST', pathTemplate: '/api/a' },
    ])
    assert.match(root.hostFacts(), / route_ledger=2d\/0s /)
    assert.match(renderRootProgressLegend(), /; route_ledger: /)
  })
})

// ---- the production engine under a scripted LLM ----

let seq = 0
const reply = (calls: readonly (readonly [string, object])[]): SwarmLlmResponse => ({
  text: '',
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: 'tool_calls',
  usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
  model: 'mock',
})

/** Runs the engine; `script(n)` answers Root turn `n` (0-based). Returns every request's messages. */
async function runEngine(cfg: KovoEngineConfig, script: (n: number) => SwarmLlmResponse) {
  const seen: SwarmLlmRequest['messages'][] = []
  const counters = new Map<string, number>()
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: async req => {
      seen.push([...req.messages])
      return script(seen.length - 1)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => NOW),
    runId: 'run-same-turn-finish',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => [],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    sandbox: {
      execBash: async ({ command }) => inlineSandboxExecResult({ stdout: `body of ${command}` }),
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0.1,
      elapsedSec: () => 10,
    },
    runScratchDir: null,
  }
  await codingSwarmEngine.run(rt, cfg)
  return { seen, counters }
}

describe('Root session: same-turn reads and the live deadline', () => {
  it('[cat x5, finish_scan] then [finish_scan]: two turns, and turn 2 reads all five outputs', async () => {
    const files = [1, 2, 3, 4, 5].map(i => `cat src/h${i}.ts`)
    const { seen, counters } = await runEngine(
      { target: `${ORIGIN}/`, budgetUsd: 1, deadlineMs: NOW + 108_000, signal: undefined },
      n =>
        n === 0
          ? reply([
              ...files.map(command => ['bash', { command }] as const),
              ['finish_scan', FINISH],
            ])
          : reply([['finish_scan', FINISH]]),
    )
    assert.equal(seen.length, 2)
    const tools = seen[1]!.filter(m => m.role === 'tool').map(m => m.content ?? '')
    assert.equal(tools.length, 6)
    files.forEach((f, i) => assert.ok(tools[i]!.includes(`body of ${f}`), f))
    assert.match(tools[5]!, /finish_scan not applied: tool calls returned tool_results=5 /)
    assert.equal(counters.get('coding_swarm.root.finish.inconclusive'), 1)
  })

  it('a deadline moved by 60s after the Root started widens the next elapsed E/W window by 60s', async () => {
    let deadlineMs = NOW + 108_000
    const cfg: KovoEngineConfig = {
      target: `${ORIGIN}/`,
      budgetUsd: 1,
      get deadlineMs() {
        return deadlineMs
      },
      signal: undefined,
    }
    const { seen } = await runEngine(cfg, n => {
      if (n === 1) deadlineMs += 60_000 // credited while the provider served turn 1
      return n < 2 ? reply([['bash', { command: 'ls' }]]) : reply([['finish_scan', FINISH]])
    })
    const windows = seen
      .slice(1)
      .map(m => /\[host progress\] .*elapsed 10s\/(\d+)s/.exec(m.at(-1)!.content ?? '')?.[1])
    assert.deepEqual(windows, ['118', '178'])
  })
})
