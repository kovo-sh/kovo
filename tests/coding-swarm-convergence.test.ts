/**
 * G0 earned-completion falsifiers for the shared coding worker on a bound host barrier (`coverage` option of
 * `runMinimalCodingWorker`, C39-W2-A2): a worker's text-only reply never ends the session while host-tracked work is
 * open, and continuations are append-only. The Coordinator engine binds no coverage ledger (`PassiveRunFactsLedger`),
 * so engine-level barrier / park-wake choreography is no longer exercised here.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  HostCompletionGate,
  HostCoverageLedger,
  type CompletionDirective,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { SourceModuleRank } from '../src/server/core/coverage/source-map-frontier.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
import {
  renderCoverageWork,
  type SwarmCoveragePort,
} from '../src/server/engine/coding-swarm/coverage-yield.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmMessage,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

// ---- Host coverage (real ledger + barrier behind the hosted port shape) ----

function hostCoverage(ledger: HostCoverageLedger) {
  const gate = new HostCompletionGate(ledger)
  const uninspectedAtConvergence: number[] = []
  const port: SwarmCoveragePort = {
    register: (sig, tier) => ledger.register(sig, tier),
    settle: (key, outcome, reason, receipt) => ledger.settle(key, outcome, reason, receipt),
    frontier: () => ledger.frontier(),
    yieldDecision: () => ledger.yieldDecision(),
    requestYieldOrComplete: (workerId): CompletionDirective => {
      const d = gate.requestYieldOrComplete(workerId)
      if (d.decision === 'coverage_converged') {
        const gating = ledger.exportSnapshot().sourceModules.filter(m => !m.inspected && m.tier < 2)
        uninspectedAtConvergence.push(gating.length)
      }
      return d
    },
    claimNextObligation: workerId => gate.claim(workerId),
  }
  return { port, uninspectedAtConvergence, dispose: () => gate.dispose() }
}

// ---- Mock LLM ----

interface Call {
  readonly messages: readonly SwarmLlmMessage[]
}
type Step = (c: Call) => SwarmLlmResponse

let toolSeq = 0
const resp = (text: string, cmd?: { command: string; stdin?: string }): SwarmLlmResponse => ({
  text,
  toolCalls: cmd
    ? [
        {
          id: `call-${++toolSeq}`,
          type: 'function' as const,
          function: { name: 'bash', arguments: JSON.stringify(cmd) },
        },
      ]
    : [],
  finishReason: cmd ? 'tool_calls' : 'stop',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'mock',
})

function mockLlm(step: Step) {
  const calls: Call[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    calls: () => calls.length,
    spendUsd: () => 0,
    async complete(req) {
      const call = { messages: req.messages.map(m => ({ ...m })) }
      calls.push(call)
      await new Promise(r => setTimeout(r, 5))
      return step(call)
    },
  }
  return { port, calls }
}

/** The latest coverage assignment in the session, if no tool call has acted on it yet. */
function pendingAssignment(messages: readonly SwarmLlmMessage[]): string | null {
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i]!
    if (m.role === 'tool') return null
    if (m.role === 'user' && m.content?.includes('Coverage obligation')) return m.content
  }
  return null
}

// ---- Fake runtime ----

function fakeRuntime(llm: SwarmLlmPort, over: Partial<MinimalSwarmRuntime> = {}) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true }],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{"ok":true}' }),
      factLogCount: () => 0,
    },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    ...over,
  }
  const counter = (name: string) => counters.get(`coding_swarm_minimal.${name}`)
  return { rt, counter }
}

const sha256 = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex')

// ---- G0-1: custom-router repo with zero AST routes ----

const RUST_MODULES: SourceModuleRank[] = [
  {
    rel: 'src/router.rs',
    ext: '.rs',
    score: 9,
    routeRegistrations: 4,
    pathLiteralCalls: 4,
    walkTier: 0,
  },
  {
    rel: 'src/handlers/orders.rs',
    ext: '.rs',
    score: 5,
    routeRegistrations: 0,
    pathLiteralCalls: 2,
    walkTier: 1,
  },
  {
    rel: 'src/handlers/users.rs',
    ext: '.rs',
    score: 4,
    routeRegistrations: 0,
    pathLiteralCalls: 1,
    walkTier: 1,
  },
  {
    rel: 'src/util/fmt.rs',
    ext: '.rs',
    score: 0,
    routeRegistrations: 0,
    pathLiteralCalls: 0,
    walkTier: 2,
  },
]
const GATING = ['src/handlers/orders.rs', 'src/handlers/users.rs', 'src/router.rs']

function rustRepoRun(diligent: boolean) {
  const ledger = new HostCoverageLedger({
    actors: [{ role: 'alice', authenticated: true }],
    oracleFamiliesFor: () => ['tenancy_read'],
    whiteBox: true,
    dynamicDiscovery: false,
  })
  // A custom router the AST walker cannot parse: Route-IR projects ZERO routes, so handler modules gate exit.
  ledger.seedRouteIr(TARGET, [])
  ledger.seedSourceModules(RUST_MODULES)
  const host = hostCoverage(ledger)
  const reads: string[] = []
  const llm = mockLlm(c => {
    const work = pendingAssignment(c.messages)
    const rel = work === null ? null : /inspect source module (\S+)/.exec(work)?.[1]
    return diligent && rel ? resp('reading', { command: `cat ${rel}` }) : resp('done')
  })
  const f = fakeRuntime(llm.port, {
    repo: {
      rootDir: '/repo',
      readSlice: async path => {
        reads.push(path)
        ledger.recordSourceInspection(path)
        return `// ${path}`
      },
      listFiles: async () => RUST_MODULES.map(m => m.rel),
    },
  })
  // The worker is spawned on its first claimed work item, exactly as a barrier-owning pool would.
  const first = host.port.requestYieldOrComplete('w1')
  if (first.decision !== 'continue')
    throw new Error(`expected a first work item, got ${first.decision}`)
  const scratch = mkdtempSync(join(tmpdir(), 'swarm-convergence-'))
  dirs.push(scratch)
  const board = new MinimalSwarmBoard(() => {})
  const run = runMinimalCodingWorker({
    rt: f.rt,
    llm: llm.port,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:src',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: join(scratch, 'w1'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    coverage: host.port,
    assignment: first.work,
  }).finally(() => board.dispose())
  return { run, ledger, host, llm, reads, counter: f.counter }
}

describe('coding worker earned completion (bound coverage barrier)', () => {
  it('refuses early exit on a zero-route custom-router repo until handler modules are inspected', async () => {
    const lazy = rustRepoRun(false)
    const lazyResult = await lazy.run
    // Every text stop was refused while gating modules stayed open: the barrier handed out each one in turn and
    // the worker settled `blocked_fixed_point` — never `coverage_converged` with uninspected handler modules.
    assert.equal(lazy.llm.calls.length, GATING.length)
    assert.equal(lazy.counter('coverage.yield.continue'), GATING.length - 1)
    assert.equal(lazy.counter('coverage.yield.blocked_fixed_point'), 1)
    assert.equal(lazy.counter('coverage.yield.coverage_converged'), undefined)
    assert.equal(lazyResult.stopReason, 'blocked_fixed_point')
    assert.deepEqual(lazy.host.uninspectedAtConvergence, [])
    assert.equal(lazyResult.turns, GATING.length)
    lazy.host.dispose()

    const diligent = rustRepoRun(true)
    const diligentResult = await diligent.run
    assert.deepEqual([...new Set(diligent.reads)].sort(), GATING)
    // The tier-2 utility module never gates completion and is never assigned.
    assert.ok(!diligent.reads.includes('src/util/fmt.rs'))
    assert.ok((diligent.counter('coverage.yield_evaluated') ?? 0) >= GATING.length)
    assert.equal(diligent.counter('coverage.yield.coverage_converged'), 1)
    assert.equal(diligentResult.stopReason, 'coverage_converged')
    assert.ok(diligent.host.uninspectedAtConvergence.length > 0)
    assert.ok(diligent.host.uninspectedAtConvergence.every(n => n === 0))
    diligent.host.dispose()
  })

  it('appends continuation nudges: messages[0..k] SHA-256 prefix is immutable across yields', async () => {
    const r = rustRepoRun(true)
    await r.run
    const calls = r.llm.calls
    let nudges = 0
    for (let i = 1; i < calls.length; i++) {
      const prev = calls[i - 1]!.messages
      const next = calls[i]!.messages
      assert.ok(next.length > prev.length, `call ${i} must strictly extend the history`)
      assert.equal(sha256(next.slice(0, prev.length)), sha256(prev), `call ${i} rewrote the prefix`)
      const added = next.slice(prev.length)
      const nudge = added.find(m => m.role === 'user' && m.content?.includes('Coverage obligation'))
      if (nudge === undefined) continue
      nudges += 1
      // A nudge follows the worker's own text-only reply (the refused early exit), never a spliced entry.
      const before = next[next.indexOf(nudge) - 1]!
      assert.equal(before.role, 'assistant')
      assert.equal(before.tool_calls, undefined)
    }
    assert.equal(nudges, GATING.length - 1)
    r.host.dispose()
  })

  it('coverage work prompts name only the live kovo-run builtin, never a retired exit=127 tombstone', () => {
    const ledger = new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['tenancy_read'],
      whiteBox: false,
      dynamicDiscovery: false,
    })
    ledger.seedRouteIr(TARGET, [
      {
        method: 'GET',
        pathTemplate: '/orders/{id}',
        sourceFile: 'src/orders.ts',
        guardChain: [],
        paramSlots: [],
      },
    ])
    const gate = new HostCompletionGate(ledger)
    const obligation = gate.claim('w1')
    assert.equal(obligation?.kind, 'obligation')
    const saturation = {
      distinctSpecies: 3,
      singletons: 2,
      doubletons: 1,
      observations: 5,
      replaysIgnored: 0,
      gtC: 0.6,
      chao1LowerBound: 5,
      isSaturated: false,
    }
    const prompts = [obligation!, { kind: 'discovery_frontier' as const, saturation }].map(
      renderCoverageWork,
    )
    assert.match(prompts[0]!, /Settle it with kovo-run --prove /)
    assert.match(prompts[1]!, /with kovo-run <<'EOF' explore scripts/)
    for (const p of prompts) assert.doesNotMatch(p, /kovo-(?:http|prove)\b/)
    gate.dispose()
  })
})
