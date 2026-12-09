/**
 * G0 earned-completion falsifiers for the coding swarm on the host barrier (`rt.coverage`, C39-W2-A2): a worker's
 * text-only reply never ends the run while host-tracked work is open; continuations are append-only; parked workers
 * cost `$0` and wake on a sibling's `variant_sweep` / `impact_escalation` obligations.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  HostCompletionGate,
  HostCoverageLedger,
  paramShapeHash,
  type CompletionDirective,
  type HostCoverageLedgerPorts,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { SourceModuleRank } from '../src/server/core/coverage/source-map-frontier.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderCoverageWork,
  type SwarmCoveragePort,
} from '../src/server/engine/coding-swarm/coverage-yield.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const TARGET = 'http://app.test'
const EMPTY_SHAPE = paramShapeHash([])

// ---- Host coverage (real ledger + barrier behind the hosted port shape) ----

type Event =
  | { readonly kind: 'decision'; readonly workerId: string; readonly decision: string }
  | { readonly kind: 'settle'; readonly key: string; readonly outcome: string }

function hostCoverage(ledger: HostCoverageLedger) {
  const gate = new HostCompletionGate(ledger)
  const events: Event[] = []
  const uninspectedAtConvergence: number[] = []
  const port: SwarmCoveragePort = {
    register: (sig, tier) => ledger.register(sig, tier),
    settle: (key, outcome, reason, receipt) => {
      events.push({ kind: 'settle', key, outcome })
      return ledger.settle(key, outcome, reason, receipt)
    },
    frontier: () => ledger.frontier(),
    yieldDecision: () => ledger.yieldDecision(),
    requestYieldOrComplete: (workerId): CompletionDirective => {
      const d = gate.requestYieldOrComplete(workerId)
      events.push({ kind: 'decision', workerId, decision: d.decision })
      if (d.decision === 'coverage_converged') {
        const gating = ledger.exportSnapshot().sourceModules.filter(m => !m.inspected && m.tier < 2)
        uninspectedAtConvergence.push(gating.length)
      }
      return d
    },
    claimNextObligation: workerId => gate.claim(workerId),
  }
  return { port, events, uninspectedAtConvergence, dispose: () => gate.dispose() }
}

// ---- Mock LLM ----

interface Call {
  readonly workerId: string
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
      const first = req.messages.find(m => m.role === 'user')?.content ?? ''
      const workerId = /Worker id: (\S+)/.exec(first)?.[1] ?? '?'
      const call = { workerId, messages: req.messages.map(m => ({ ...m })) }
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

function fakeRuntime(
  llm: SwarmLlmPort,
  coverage: SwarmCoveragePort,
  over: Partial<MinimalSwarmRuntime> = {},
) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    coverage,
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

async function withWorkerConcurrency<T>(workers: number, fn: () => Promise<T>): Promise<T> {
  const key = 'KOVO_WORKER_CONCURRENCY'
  const saved = process.env[key]
  process.env[key] = String(workers)
  try {
    return await fn()
  } finally {
    if (saved === undefined) delete process.env[key]
    else process.env[key] = saved
  }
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

function rustRepoRun(diligent: boolean, workers: number) {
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
  const f = fakeRuntime(llm.port, host.port, {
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
  const run = withWorkerConcurrency(workers, () =>
    codingSwarmEngine.run(f.rt, { target: TARGET, budgetUsd: 1 }),
  )
  return { run, ledger, host, llm, reads, counter: f.counter }
}

describe('coding swarm earned completion (rt.coverage barrier)', () => {
  it('refuses early exit on a zero-route custom-router repo until handler modules are inspected', async () => {
    const lazy = rustRepoRun(false, 1)
    const lazyResult = await lazy.run
    // Every text stop was refused while gating modules stayed open: the barrier handed out each one in turn and
    // the run settled `blocked_fixed_point` — never `coverage_converged` with uninspected handler modules.
    assert.equal(lazy.llm.calls.length, GATING.length)
    assert.equal(lazy.counter('coverage.yield.continue'), GATING.length - 1)
    assert.equal(lazy.counter('host.stop.blocked_fixed_point'), 1)
    assert.equal(lazy.counter('host.stop.coverage_converged'), undefined)
    assert.equal(lazy.counter('worker.stop.blocked_fixed_point'), 1)
    assert.equal(lazy.counter('stop.run_end'), undefined)
    assert.deepEqual(lazy.host.uninspectedAtConvergence, [])
    assert.equal(lazyResult.turnsUsed, GATING.length)
    lazy.host.dispose()

    const diligent = rustRepoRun(true, 2)
    await diligent.run
    assert.deepEqual([...new Set(diligent.reads)].sort(), GATING)
    // The tier-2 utility module never gates completion and is never assigned.
    assert.ok(!diligent.reads.includes('src/util/fmt.rs'))
    assert.equal(diligent.counter('coverage.obligations_seeded'), 0)
    assert.equal(diligent.counter('coverage.claimed.source_module'), 2)
    assert.ok((diligent.counter('coverage.yield_evaluated') ?? 0) >= GATING.length)
    assert.equal(diligent.counter('host.stop.coverage_converged'), 1)
    assert.equal(diligent.counter('areas.discovered'), undefined)
    assert.ok(diligent.host.uninspectedAtConvergence.length > 0)
    assert.ok(diligent.host.uninspectedAtConvergence.every(n => n === 0))
    diligent.host.dispose()
  })

  it('appends continuation nudges: messages[0..k] SHA-256 prefix is immutable across yields', async () => {
    const r = rustRepoRun(true, 1)
    await r.run
    const calls = r.llm.calls.filter(c => c.workerId === 'w1')
    assert.equal(calls.length, r.llm.calls.length)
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
    assert.equal(new Set(calls.map(c => sha256(c.messages.slice(0, 2)))).size, 1)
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

  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`parks quiescent workers at $0 and wakes them on VARIANT_SWEEP / IMPACT_ESCALATION (${twin} twin)`, async () => {
      const ports: HostCoverageLedgerPorts = {
        actors: [{ role: 'alice', authenticated: true }],
        oracleFamiliesFor: s => [s.method === 'GET' ? 'tenancy_read' : 'tenancy_write'],
        impactEscalationsFor: fam => (fam === 'tenancy_read' ? ['impact_followup'] : []),
      }
      const ledger = new HostCoverageLedger({ ...ports, whiteBox: false, dynamicDiscovery: false })
      const routes = ['GET', 'PUT'].map(method => ({
        method,
        pathTemplate: '/orders/{id}',
        sourceFile: 'src/orders.ts',
        guardChain: [],
        paramSlots: [],
      }))
      ledger.seedRouteIr(TARGET, routes)
      const host = hostCoverage(ledger)
      const proofs: string[] = []
      let receipts = 0
      const runProofScript = async (input: ProofScriptInput) => {
        const [method = '', path = '', role = ''] = (input.opId ?? '').split(' ')
        const key = `cov1:${JSON.stringify([TARGET, method, path, role, input.oracle, EMPTY_SHAPE])}`
        proofs.push(`${method} ${input.oracle}`)
        const vulnerable =
          twin === 'vulnerable' && method === 'GET' && input.oracle === 'tenancy_read'
        // The confirming sibling is slow, so the other worker yields and parks before new work exists.
        if (vulnerable) await new Promise(r => setTimeout(r, 60))
        if (!vulnerable) {
          host.port.settle(key, 'enforced_control', 'denied', null)
          return { confirmed: false, oracle: input.oracle, round: 2 as const, reasonCode: 'denied' }
        }
        const receiptId = `r-${++receipts}`
        host.port.settle(key, 'confirmed', null, receiptId)
        return { confirmed: true, oracle: input.oracle, round: 2 as const, receiptId }
      }
      const llm = mockLlm(c => {
        const work = pendingAssignment(c.messages)
        const m =
          work && /\): (\S+) (\S+)\nas persona '([^']+)', oracle family '([^']+)'/.exec(work)
        if (!m) return resp('done')
        const op = `${m[1]} ${m[2]!.slice(TARGET.length)} ${m[3]}`
        return resp('prove', {
          command: `kovo-run --prove ${m[4]} --op "${op}"`,
          stdin: 'proof-script',
        })
      })
      const f = fakeRuntime(llm.port, host.port)
      const kernel = { ...f.rt.kernel, runProofScript, listOracles: () => ['tenancy_read'] }
      const result = await withWorkerConcurrency(3, () =>
        codingSwarmEngine.run({ ...f.rt, kernel }, { target: TARGET, budgetUsd: 1 }),
      )

      const summary = ledger.exportSummary()
      assert.equal(summary.frontier.pending.length + summary.frontier.blocked.length, 0)
      assert.equal(f.counter('coverage.obligations_seeded'), 2)
      assert.equal(f.counter('host.stop.coverage_converged'), 1)
      assert.equal(f.counter('host.stop.blocked_fixed_point'), undefined)
      // Phase 2 latches only after the last settle, and only once a worker had parked quiescent.
      const lastSettle = host.events.findLastIndex(e => e.kind === 'settle')
      const firstTerminal = host.events.findIndex(
        e => e.kind === 'decision' && e.decision === 'coverage_converged',
      )
      assert.ok(firstTerminal > lastSettle)
      const firstPark = host.events.findIndex(
        e => e.kind === 'decision' && e.decision === 'park_quiescent',
      )
      assert.ok(firstPark >= 0 && firstPark < firstTerminal)

      if (twin === 'clean') {
        assert.equal(result.confirmedCount, 0)
        assert.deepEqual(proofs.sort(), ['GET tenancy_read', 'PUT tenancy_write'])
        assert.equal(f.counter('coverage.wake.new_work'), undefined)
        assert.equal(summary.obligations, 2)
      } else {
        assert.equal(result.confirmedCount, 1)
        // The confirmation spawned the variant sweep (sibling PUT, same handler + family) and the host-declared
        // impact escalation, woke the parked workers, and both follow-ups were attempted before convergence.
        const kinds = ledger
          .exportSnapshot()
          .obligations.map(o => o.kind)
          .sort()
        assert.deepEqual(kinds, ['impact_escalation', 'route_ir', 'route_ir', 'variant_sweep'])
        assert.deepEqual(proofs.sort(), [
          'GET impact_followup',
          'GET tenancy_read',
          'PUT tenancy_read',
          'PUT tenancy_write',
        ])
        assert.ok(firstPark < lastSettle, 'a worker parked before the confirmation minted work')
        assert.ok((f.counter('coverage.wake.new_work') ?? 0) >= 1)
      }
      // A parked lane never ran an LLM turn while it waited: every call belongs to a worker holding work.
      assert.equal(result.turnsUsed, llm.calls.length)
      host.dispose()
    })
  }
})
